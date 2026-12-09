// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Authentication service for FIDO2/WebAuthn login.
//!
//! Implements:
//! - WebAuthn Level 2 Section 7.2 — Verifying an Authentication Assertion
//! - RFC 8176 — Authentication Method Reference Values
//! - RFC 9068 Section 2.2 — JWT Access Token claims (`amr`, `acr`)
//!
//! This module provides business logic for authenticating users via WebAuthn
//! discoverable credentials. It handles:
//! - Authentication method references (AMR) and assurance levels (ACR)
//! - Authenticator lookup and ownership verification
//! - WebAuthn assertion verification
//! - OAuth access token creation and storage
//!
//! The handlers remain thin, focusing on HTTP concerns.

use crate::AppState;
use crate::arrival::ArrivalTime;
use crate::assurance::{AuthMethod, HardwareVerification};
use crate::crypto::hash_token;
use crate::crypto::keys::OidcSigningKey;
use crate::crypto::validity::numeric_date;
use crate::crypto::webauthn_verify::{self, AuthTime, OriginPolicy};
use crate::db::store::DocumentStore;
use crate::db::{self, Authenticator, SessionPurpose, User};
use crate::services::oidc::mtls::CertThumbprint;
use crate::services::oidc::{CnfClaim, ScopeSet, ValidatedDpopProof};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::{Span, Timestamp};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto::jwt::{self, TokenValidationContext};
use crate::db::{
    AuthCodeClaim, ChallengeStateClaim, ClientType, DeviceCodeClaim, JwtAssertionJtiClaim,
    OAuthClient, OidcStateClaim,
};
use crate::error::{OAuthErrorCode, ServiceError, ServiceResult};
use crate::services::oidc::OAuthScope;
use crate::services::oidc::fapi::{self, SenderConstraints};
use crate::services::oidc::jwt_bearer::client_auth::JwtAuthSucceeded;
use crate::services::oidc::resource;
use crate::services::oidc::token::{ClientSecretVerification, MtlsCertVerification};
use vouch_common::agent::AgentAttribution;
use vouch_common::protocol;

/// A session that still authorizes requests, and the security key it was
/// established with.
pub(crate) struct ValidatedSession {
    pub(crate) session: std::sync::Arc<db::Session>,
    /// `None` for a session established without a security key (enrollment
    /// bootstrap, `client_credentials`).
    pub(crate) authenticator: Option<Authenticator>,
}

impl ValidatedSession {
    /// The live session behind `token_hash`, if any.
    ///
    /// Live means the row exists and is unexpired at `arrival` (the session
    /// cache's rule), and the security key it was established with still
    /// exists: deleting a key revokes the sessions it established. Every
    /// validator that turns an access token into a session goes through
    /// here, so a key deletion is enforced the same way at `/v1/*`, userinfo
    /// and authorize, introspection, and token exchange.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::Internal`] if the store fails.
    pub(crate) async fn lookup(
        state: &AppState,
        token_hash: &str,
        arrival: ArrivalTime,
    ) -> ServiceResult<Option<Self>> {
        let Some(session) = state
            .session_cache
            .get_session_by_token_hash(&state.store, token_hash, arrival)
            .await
            .map_err(|e| ServiceError::Internal(format!("Database error: {e}")))?
        else {
            return Ok(None);
        };
        let authenticator = match session.authenticator_id.as_deref() {
            Some(id) => match db::get_authenticator_by_id(&state.store, id)
                .await
                .map_err(|e| ServiceError::Internal(format!("Database error: {e}")))?
            {
                Some(authenticator) => Some(authenticator),
                None => return Ok(None),
            },
            None => None,
        };
        Ok(Some(Self {
            session,
            authenticator,
        }))
    }

    /// This session as one that may obtain credentials, or `None` when its
    /// purpose does not allow it.
    pub(crate) fn for_credentials(&self) -> Option<CredentialSession<'_>> {
        self.session
            .session_type
            .issues_credentials()
            .then_some(CredentialSession(&self.session))
    }
}

/// A live session whose purpose allows obtaining credentials. The field is
/// private, so the only source is [`ValidatedSession::for_credentials`].
pub(crate) struct CredentialSession<'a>(&'a db::Session);

impl CredentialSession<'_> {
    pub(crate) fn session(&self) -> &db::Session {
        self.0
    }
}

/// Parameters for verifying authenticator ownership.
pub(crate) struct AuthenticatorLookupParams<'a> {
    /// The credential ID from the WebAuthn assertion.
    pub credential_id: &'a [u8],
    /// The user ID from the user handle.
    pub user_id: Uuid,
}

/// Result of authenticator lookup and ownership verification.
pub(crate) struct AuthenticatorLookupResult {
    /// The verified authenticator.
    pub authenticator: Authenticator,
    /// The user who owns the authenticator.
    pub user: User,
}

/// Error from [`lookup_and_verify_authenticator`].
///
/// Refusals are separate variants so callers can audit each one. The lookup
/// runs before any assertion signature is checked, so no refusal proves who
/// is asking: the `user_handle` and credential ID are request-supplied, and a
/// credential ID is not a secret. WebAuthn Level 2 §14.6.3 (non-normative)
/// notes that a non-empty `allowCredentials` "exposes the user’s credential
/// IDs to an unauthenticated caller" (<https://www.w3.org/TR/webauthn-2/>). See
/// [`record_lookup_failure`] for how each variant is audited.
#[derive(Debug, thiserror::Error)]
pub(crate) enum LookupError {
    /// Credential or owning user row not found.
    #[error("not found: {0}")]
    NotFound(&'static str),

    /// The asserted `user_handle` is not the credential's owner. Carries the
    /// credential's authenticator id so the audit payload records which
    /// credential was presented; the refusal names no account and no email.
    #[error("forbidden: user_mismatch")]
    UserMismatch { authenticator_id: String },

    /// The credential's owner is deactivated. Carries the owner's email so the
    /// refusal audit row lands in the owner's org-scoped audit feed.
    #[error("forbidden: user_deactivated")]
    Deactivated {
        authenticator_id: String,
        email: String,
    },

    /// A storage or internal fault. Callers return it as a 5xx, not a refusal.
    #[error(transparent)]
    Service(#[from] ServiceError),
}

/// Record a `login_failed` audit event for a failed authenticator lookup.
///
/// `asserted` is the request's `user_handle`. Browser login and the FIDO2
/// assertion grant both call this, so a refusal leaves the same row on
/// either path.
///
/// No refusal here is attributed to a user: the row is written with
/// [`db::Principal::Unverified`], so its `user_id` column is NULL and
/// per-user temporal policies (`failed_login_burst`) never count it.
/// Otherwise anyone who knows a user's id, or holds one of their credential
/// IDs, could pin lockout-driving rows on them without a signature. The
/// asserted id stays in the payload for forensics.
///
/// [`LookupError::Service`] writes no row at all: a storage fault is an
/// operational incident, not an authentication refusal, and the call sites
/// log it at `error!`.
pub(crate) async fn record_lookup_failure(
    audit: &db::audit::AuditStore,
    client: db::ClientInfo,
    asserted: Uuid,
    error: &LookupError,
) {
    let (reason, authenticator_id, email) = match error {
        LookupError::NotFound(entity) => (format!("{entity}_not_found"), None, None),
        LookupError::UserMismatch { authenticator_id } => (
            "user_mismatch".to_string(),
            Some(authenticator_id.clone()),
            None,
        ),
        LookupError::Deactivated {
            authenticator_id,
            email,
        } => (
            "user_deactivated".to_string(),
            Some(authenticator_id.clone()),
            Some(email.clone()),
        ),
        LookupError::Service(_) => return,
    };
    let params = db::AuthEventParams {
        user_id: db::Principal::Unverified {
            asserted: Some(asserted.to_string()),
        },
        event_type: db::AuthEventType::LoginFailed,
        authenticator_id,
        success: false,
        failure_reason: Some(reason),
        client,
        client_id: None,
        idp_issuer: None,
    };
    db::record_auth_event(audit, params, email).await;
}

/// Look up an authenticator and verify it belongs to the specified user.
///
/// # Errors
///
/// Returns [`LookupError::NotFound`] if the credential or owning user is not
/// found; [`LookupError::UserMismatch`] if the credential doesn't belong to
/// the asserted user; or [`LookupError::Deactivated`] if the credential's
/// owner is deactivated (carrying the owner's email for the org audit feed).
pub(crate) async fn lookup_and_verify_authenticator(
    state: &AppState,
    params: AuthenticatorLookupParams<'_>,
) -> Result<AuthenticatorLookupResult, LookupError> {
    let row = db::get_authenticator_with_user_by_credential_id(&state.store, params.credential_id)
        .await
        .map_err(|e| ServiceError::Internal(e.to_string()))?
        .ok_or(LookupError::NotFound("credential"))?;

    let (authenticator, user) = (row.authenticator, row.user);

    // Verify authenticator belongs to this user (from user_handle)
    if authenticator.user_id != params.user_id.to_string() {
        return Err(LookupError::UserMismatch {
            authenticator_id: authenticator.id,
        });
    }

    if !user.active {
        return Err(LookupError::Deactivated {
            authenticator_id: authenticator.id,
            email: user.email,
        });
    }

    Ok(AuthenticatorLookupResult {
        authenticator,
        user,
    })
}

/// Parameters for verifying a WebAuthn login assertion.
pub(crate) struct LoginAssertionParams {
    /// Authenticator data from the assertion.
    pub authenticator_data: Vec<u8>,
    /// Client data JSON from the assertion.
    pub client_data_json: Vec<u8>,
    /// Signature from the assertion.
    pub signature: Vec<u8>,
    /// Public key of the authenticator.
    pub public_key: Vec<u8>,
    /// Relying party ID.
    pub rp_id: String,
    /// Expected `clientDataJSON.origin`. Browsers set this to the calling
    /// page's origin (the server's `base_url`); CLI flows construct it as
    /// `https://{rp_id}`. Deriving it from `rp_id` here would reject valid
    /// browser logins when `base_url`'s host is a subdomain of `rp_id`
    /// (a configuration `webauthn-rs` accepts at startup).
    pub expected_origin: String,
    /// Expected challenge (raw bytes).
    pub challenge: Vec<u8>,
    /// Current counter value from the database.
    pub stored_counter: u32,
    /// Whether to tolerate loopback origin variations (development only).
    /// Set to `false` whenever TLS is configured so a production deployment
    /// never weakens origin binding, even with a loopback `rp_id`.
    pub origin_policy: OriginPolicy,
}

/// Result of WebAuthn assertion verification.
pub(crate) struct LoginAssertionResult {
    /// New counter value to store.
    pub new_counter: u32,
    /// Whether user verification was performed.
    pub user_verified: bool,
    /// When this assertion verified — the `auth_time` any token or device
    /// approval resting on this ceremony must report.
    pub verified_at: AuthTime,
}

/// Why a WebAuthn login assertion was not accepted.
#[derive(Debug, thiserror::Error)]
pub(crate) enum AssertionFailure {
    /// The verifier rejected the assertion.
    #[error("WebAuthn verification failed: {0}")]
    Rejected(#[from] webauthn_verify::VerifyError),
    /// The blocking verification task failed to complete (panicked or was
    /// cancelled). Nothing was decided about the assertion.
    #[error("WebAuthn verification task failed")]
    TaskFailed,
    /// The authenticator was deleted after it was looked up, so the
    /// assertion no longer names a registered key.
    #[error("the security key was deleted during sign-in")]
    KeyDeleted,
    /// Committing the signature counter failed. The signature already
    /// verified at this point, so this is a post-verification server fault:
    /// nothing was committed, but the ceremony authenticated the owner.
    #[error("failed to commit the signature counter: {0}")]
    Storage(anyhow::Error),
}

impl AssertionFailure {
    /// The principal a `login_failed` row for this failure names, given the
    /// owner of the credential the assertion claimed to come from — or
    /// `None` when the failure is not a failed login and writes no row.
    ///
    /// A counter regression is reported only after the signature verified
    /// against that credential's public key (WebAuthn Level 2 §7.2 steps 20
    /// then 21), so a registered key signed it: clone detection is a real
    /// signal about that owner and is attributed to them. Every other
    /// rejection happened before or at the signature, so the credential ID
    /// and `user_handle` are still only request-supplied.
    ///
    /// A verification task that did not complete is a server fault that
    /// decided nothing about the assertion. It is handled like a storage
    /// fault during the credential lookup ([`LookupError::Service`]): no
    /// `login_failed` row, and the caller answers with a server error.
    /// `Principal::ServerFault` would not fit — it records a user the server
    /// *verified*, and here nothing was.
    ///
    /// A failed counter commit ([`Self::Storage`]) is different: it fires
    /// only after the signature already verified (the `spawn_blocking` task
    /// returned `Ok`), so a registered key signed the assertion and the owner
    /// was cryptographically authenticated. The server then failed to persist
    /// the bookkeeping, so the row records the fault against the verified
    /// owner as a [`Principal::ServerFault`] — the variant designed for
    /// exactly this case — so the verified ceremony never vanishes from
    /// `AuthEvents`. The `user_id` column stays NULL, so a storage outage
    /// cannot feed `failed_login_burst` and lock the user out. The caller
    /// still answers with a 500; a 401 would leak that the signature verified.
    ///
    /// A key deleted during the ceremony is not the owner's failed login, so
    /// its row stays unattributed and cannot feed `failed_login_burst`.
    #[must_use]
    pub(crate) fn principal(&self, owner_user_id: &str) -> Option<db::Principal> {
        match self {
            Self::Rejected(webauthn_verify::VerifyError::CounterNotIncreasing) => {
                Some(db::Principal::Verified(owner_user_id.to_string()))
            }
            Self::Rejected(_) | Self::KeyDeleted => Some(db::Principal::Unverified {
                asserted: Some(owner_user_id.to_string()),
            }),
            Self::Storage(_) => Some(db::Principal::ServerFault {
                verified: owner_user_id.to_string(),
            }),
            Self::TaskFailed => None,
        }
    }
}

/// Verify a WebAuthn login assertion (WebAuthn Level 2 Section 7.2).
///
/// Runs signature verification on a blocking thread as a fairness
/// optimization: on small (1-vCPU) instances, ECDSA/Ed25519
/// verification (~0.5-2 ms) would monopolize the single worker thread,
/// stalling all other I/O. Unlike the KMS SSH-CA path (which would
/// deadlock without `spawn_blocking`), this is purely about runtime
/// fairness — local crypto doesn't block on async I/O.
///
/// A verified assertion's signature counter is then committed to the
/// authenticator `authenticator_id` ([`db::commit_authenticator_counter`]),
/// so an `Ok` means the counter is stored: callers do not write it.
///
/// # Errors
///
/// Returns [`AssertionFailure::Rejected`] if verification fails or the
/// committed counter no longer admits the assertion's,
/// [`AssertionFailure::KeyDeleted`] if the authenticator is gone,
/// [`AssertionFailure::TaskFailed`] if the verification task did not run to
/// completion, and [`AssertionFailure::Storage`] if the commit failed.
pub(crate) async fn verify_login_assertion(
    store: &DocumentStore,
    authenticator_id: &str,
    params: LoginAssertionParams,
) -> Result<LoginAssertionResult, AssertionFailure> {
    let result = tokio::task::spawn_blocking(move || {
        let expected_challenge = URL_SAFE_NO_PAD.encode(&params.challenge);

        let result = webauthn_verify::verify_assertion(&webauthn_verify::AssertionParams {
            authenticator_data: &params.authenticator_data,
            client_data_json: &params.client_data_json,
            signature: &params.signature,
            public_key_cose: &params.public_key,
            expected_rp_id: &params.rp_id,
            expected_challenge: &expected_challenge,
            expected_origin: &params.expected_origin,
            stored_counter: params.stored_counter,
            require_user_verification: true,
            origin_policy: params.origin_policy,
        })?;

        Ok::<_, AssertionFailure>(LoginAssertionResult {
            new_counter: result.counter,
            user_verified: result.user_verified,
            verified_at: result.verified_at,
        })
    })
    .await
    .map_err(|e| {
        tracing::error!("WebAuthn verification task failed: {e}");
        AssertionFailure::TaskFailed
    })??;

    // The verifier judged the counter against the value read at lookup;
    // committing it re-judges against the row it writes, so of two
    // assertions with one counter only one stands, and a key deleted
    // meanwhile yields nothing.
    match db::commit_authenticator_counter(store, authenticator_id, result.new_counter)
        .await
        .map_err(AssertionFailure::Storage)?
    {
        db::CounterCommit::Committed => Ok(result),
        db::CounterCommit::NotIncreasing => Err(AssertionFailure::Rejected(
            webauthn_verify::VerifyError::CounterNotIncreasing,
        )),
        db::CounterCommit::KeyDeleted => Err(AssertionFailure::KeyDeleted),
    }
}

/// Actor claim for delegation chains (RFC 8693 Section 4.1).
///
/// Used in both token exchange responses and access token JWTs to
/// represent the acting party in a delegation chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ActorClaim {
    /// RFC 8693 Section 4.1: Subject identifier of the actor.
    pub sub: String,
    /// RFC 8693 Section 4.1: Nested actor (for multi-hop delegation).
    #[serde(rename = "act", skip_serializing_if = "Option::is_none")]
    pub actor: Option<Box<ActorClaim>>,
}

impl ActorClaim {
    /// Count the delegation depth of this actor chain.
    ///
    /// Returns 1 for a single actor, 2 for a nested actor, etc.
    /// Uses iterative traversal to prevent stack overflow from
    /// deeply nested (potentially malicious) actor chains.
    #[must_use]
    pub(crate) fn depth(&self) -> usize {
        let mut depth: usize = 1;
        let mut current = &self.actor;
        while let Some(inner) = current {
            depth = depth.saturating_add(1);
            current = &inner.actor;
        }
        depth
    }
}

/// Maximum allowed delegation depth for actor chains.
///
/// Prevents unbounded nesting in token exchange delegation chains.
pub(crate) const MAX_DELEGATION_DEPTH: usize = 5;

// ============================================================================
// Token Issuance Proof (single-use witness chokepoint)
// ============================================================================

/// Proof that a token-issuance request has consumed its replay-prevention
/// primitives. Required parameter to [`create_oauth_access_token`].
///
/// The presence of a `TokenIssuanceProof` value is compile-time evidence that
/// the caller has consumed the relevant grant-level and client-authentication
/// replay primitives, in the correct order, before invoking the chokepoint.
/// The proof is constructed only at call sites that have already executed
/// those consume-once operations.
///
/// `TokenIssuanceProof` is not `Clone` — the proof represents a one-shot
/// authorization to issue a token and cannot be duplicated.
///
/// Every issuance must also supply a
/// [`SenderConstraintProof`], so minting an
/// unbound access token for a FAPI client is a compile error rather than a
/// per-grant check that a new grant can forget to call.
#[must_use = "the proof was constructed to authorize a single token issuance; \
              dropping it without calling create_oauth_access_token is a bug"]
#[derive(Debug)]
pub(crate) struct TokenIssuanceProof {
    pub(crate) grant: GrantProof,
    pub(crate) client_auth: ClientAuthProof,
    pub(crate) sender_constraint: SenderConstraintProof,
}

/// Witness for the grant-level replay primitive consumed during token issuance.
///
/// Every variant either carries a sealed claim witness produced by an
/// atomic consume-once operation, or is explicitly a no-replay-primitive
/// variant (`ClientCredentials`, `TokenExchange` — protected via
/// `ClientAuthProof`; `CertificationBypass` — gated by env-var; and
/// `TestingOnly` — `cfg`-gated to test builds).
#[derive(Debug)]
pub(crate) enum GrantProof {
    /// `authorization_code` grant. Carries a [`crate::db::AuthCodeClaim`]
    /// witness — proof that the authorization code was atomically consumed
    /// before this token issuance.
    AuthorizationCode(AuthCodeClaim),

    /// `client_credentials` grant — no grant-level replay primitive; the
    /// single-use guarantee is enforced entirely via [`ClientAuthProof`].
    ClientCredentials,

    /// `urn:ietf:params:oauth:grant-type:token-exchange` — RFC 8693 does not
    /// require single-use of the subject token; replay protection is via
    /// [`ClientAuthProof`]. Carries the subject session's purpose, which the
    /// issued session inherits.
    TokenExchange(SessionPurpose),

    /// FIDO2 assertion grant. Carries a [`crate::db::ChallengeStateClaim`]
    /// witness — proof that the challenge state JWT was atomically marked
    /// consumed before this token issuance.
    Fido2Assertion(ChallengeStateClaim),

    /// Device authorization grant (RFC 8628). Carries a [`crate::db::DeviceCodeClaim`]
    /// witness — proof that the device code was atomically transitioned to
    /// `Consumed` before this token issuance.
    DeviceCode(DeviceCodeClaim),

    /// Enrollment bootstrap session — issued post-IdP authentication and
    /// pre-FIDO2 registration. `hardware_verified` is false here. Carries
    /// an [`crate::db::OidcStateClaim`] witness — proof that the OIDC
    /// state record was atomically transitioned to `consumed_at = Some(_)`
    /// before this token issuance, closing the read-vs-consume TOCTOU
    /// window that existed when callers used `get_oidc_state` +
    /// `delete_oidc_state` as separate steps.
    EnrollmentBootstrap(OidcStateClaim),

    /// Enrollment complete session — issued after WebAuthn registration.
    /// Carries a [`crate::db::ChallengeStateClaim`] witness — proof that
    /// the registration state JWT was atomically marked consumed before
    /// this token issuance.
    EnrollmentComplete(ChallengeStateClaim),

    /// Browser WebAuthn login. Carries a [`crate::db::ChallengeStateClaim`]
    /// witness — proof that the authentication state JWT was atomically
    /// marked consumed before this token issuance.
    BrowserLogin(ChallengeStateClaim),

    /// Certification test bypass (only available when
    /// `VOUCH_CERTIFICATION_TEST_TOKEN` is configured). Deliberately does
    /// not consume the pending authorization — the authorize endpoint
    /// handles consumption on the subsequent redirect.
    CertificationBypass,

    /// Test-only variant used by `test_utils` session helpers. Gated by
    /// the same `cfg` as the `test_utils` module so it cannot appear in
    /// production builds.
    #[cfg(any(test, feature = "test-utils"))]
    TestingOnly(SessionPurpose),
}

impl GrantProof {
    /// The purpose of the session this grant issues.
    ///
    /// A session can obtain credentials only when the user performed the key
    /// ceremony for the client that holds the token. The FIDO2 assertion and
    /// device grants are that ceremony. The `authorization_code` grant is not:
    /// it issues from a browser session, to whichever client the browser was
    /// sent to. The match has no wildcard arm so a new grant must choose.
    fn session_purpose(&self) -> SessionPurpose {
        match self {
            Self::Fido2Assertion(_) | Self::DeviceCode(_) => SessionPurpose::CredentialIssuance,
            Self::AuthorizationCode(_)
            | Self::EnrollmentBootstrap(_)
            | Self::EnrollmentComplete(_)
            | Self::BrowserLogin(_)
            | Self::CertificationBypass => SessionPurpose::OAuthAccessToken,
            Self::ClientCredentials => SessionPurpose::M2MAccessToken,
            Self::TokenExchange(purpose) => *purpose,
            #[cfg(any(test, feature = "test-utils"))]
            Self::TestingOnly(purpose) => *purpose,
        }
    }
}

/// Witness bundle for a `private_key_jwt` (RFC 7523) client authentication.
///
/// Composes the two independent invariants:
/// - **auth** — RFC 7523 §3 validation passed (signature, audience, timing,
///   `iss == sub == client_id`, client configured for `private_key_jwt`).
///   Constructible only by
///   [`crate::services::oidc::jwt_bearer::client_auth::authenticate_client_jwt`].
/// - **jti** — present when the assertion carried a `jti` claim and the atomic
///   replay-prevention insert succeeded. `None` is valid for non-FAPI clients
///   (RFC 7523 §3 makes `jti` OPTIONAL); FAPI 2.0 §5.3.2.1 enforces presence
///   upstream so a FAPI client reaching this struct cannot have `jti: None`.
///
/// Fields are private; construction goes through [`Self::new`] so callers
/// must supply both witnesses. Witnesses are consumed by drop.
#[derive(Debug)]
pub(crate) struct JwtClientAuthProof {
    _auth: JwtAuthSucceeded,
    _jti: Option<JwtAssertionJtiClaim>,
}

impl JwtClientAuthProof {
    pub(crate) fn new(auth: JwtAuthSucceeded, jti: Option<JwtAssertionJtiClaim>) -> Self {
        Self {
            _auth: auth,
            _jti: jti,
        }
    }
}

/// Witness that every sender-constraint requirement applying to an issuance
/// was checked.
///
/// Requiring this on [`TokenIssuanceProof`] means a grant cannot mint a token
/// without deciding which case it is in — the enforcement is not a call a new
/// grant can forget. Both constructors are named for the case they assert, so
/// the choice is visible at the call site and in review.
#[derive(Debug)]
pub(crate) struct SenderConstraintProof {
    _private: (),
}

impl SenderConstraintProof {
    /// Check every sender-constraint requirement registered for `client`.
    ///
    /// Three independent requirements, all enforced here so that no grant
    /// enforces a different subset:
    /// - FAPI 2.0 Section 5.3.2.1 — a FAPI client's tokens must be
    ///   sender-constrained by DPoP or mTLS.
    /// - RFC 9449 Section 5 — a client that registered
    ///   `dpop_bound_access_tokens` must present a DPoP proof. mTLS does not
    ///   substitute: the client asked for a `cnf.jkt` binding specifically.
    /// - RFC 8705 Section 3 — a client that registered
    ///   `tls_client_certificate_bound_access_tokens` must present a
    ///   certificate, with DPoP accepted as an alternative constraint.
    ///
    /// # Errors
    ///
    /// Returns `ServiceError::OAuth` with `invalid_request` if a registered
    /// requirement is unmet.
    pub(crate) fn validate(
        client: &db::OAuthClient,
        constraints: SenderConstraints<'_>,
    ) -> ServiceResult<Self> {
        fapi::validate_fapi_token_request(client, constraints)?;

        if client.dpop_bound_access_tokens && constraints.dpop.is_none() {
            return Err(ServiceError::oauth(
                OAuthErrorCode::InvalidRequest,
                "Client requires DPoP-bound access tokens \
                 but no DPoP proof was provided",
            ));
        }

        if client.tls_client_certificate_bound_access_tokens
            && constraints.mtls_cert.is_none()
            && constraints.dpop.is_none()
        {
            return Err(ServiceError::oauth(
                OAuthErrorCode::InvalidRequest,
                "Client requires certificate-bound access tokens \
                 but no client certificate was presented",
            ));
        }

        Ok(Self { _private: () })
    }

    /// There is no registered OAuth client whose registration could constrain
    /// this issuance.
    ///
    /// Browser sessions, enrollment bootstrap/completion, and the
    /// certification-test bypass mint tokens for a user rather than for a
    /// client.
    pub(crate) fn no_registered_client() -> Self {
        Self { _private: () }
    }
}

/// Witness for the client-authentication replay primitive consumed during
/// token issuance.
#[derive(Debug)]
pub(crate) enum ClientAuthProof {
    /// `private_key_jwt` (RFC 7523). Carries the auth-succeeded witness plus
    /// an optional JTI replay-prevention claim — see [`JwtClientAuthProof`].
    #[expect(
        dead_code,
        reason = "witness payload is consumed by drop, not by field access"
    )]
    PrivateKeyJwt(JwtClientAuthProof),

    /// `client_secret_basic` / `client_secret_post` (RFC 6749 §2.3.1).
    /// Carries the verification witness from
    /// [`crate::services::oidc::token::authenticate_client`].
    ClientSecret(ClientSecretVerification),

    /// `tls_client_auth` / `self_signed_tls_client_auth` (RFC 8705 §2).
    /// Carries the verification witness from
    /// [`crate::services::oidc::token::authenticate_client_mtls`].
    MutualTls(MtlsCertVerification),

    /// No external client authentication was performed. Carries a
    /// [`NoClientAuth`] witness whose two named constructors document
    /// why client auth is absent — either the client is a registered
    /// public OAuth client (RFC 6749 §2.1), or the request originates
    /// from an internal flow where the server is both issuer and client
    /// (browser login, enrollment, certification bypass).
    NoAuth(NoClientAuth),
}

/// Witness justifying a [`ClientAuthProof::NoAuth`] variant. The two
/// named constructors split the legitimate cases:
///
/// - [`Self::for_public_client`] — the request carries a `client_id`
///   for a registered OAuth client whose `token_endpoint_auth_method`
///   is `None` (public client, RFC 6749 §2.1).
/// - [`Self::internal_endpoint`] — the request originates from a
///   server-internal endpoint (browser login, enrollment callbacks,
///   certification bypass) where there is no external OAuth client and
///   the server itself is the client.
///
/// A confidential client's grant arm cannot accidentally satisfy the
/// chokepoint with this witness — `for_public_client` rejects clients
/// registered with a non-`None` auth method, and `internal_endpoint`
/// is a grep-auditable explicit choice. Future grant arms for
/// confidential clients must construct `PrivateKeyJwt`, `ClientSecret`,
/// or `MutualTls` instead.
#[derive(Debug)]
pub(crate) struct NoClientAuth {
    _private: (),
}

impl NoClientAuth {
    /// Construct evidence that the request is for a public OAuth client
    /// (RFC 6749 §2.1 — `token_endpoint_auth_method = None`). Returns
    /// `Err` if the client is registered as confidential; in that case
    /// the caller must produce a real verification witness instead.
    pub(crate) fn for_public_client(client: &OAuthClient) -> Result<Self, ServiceError> {
        if client.client_type() == ClientType::Public {
            Ok(Self { _private: () })
        } else {
            Err(ServiceError::oauth(
                OAuthErrorCode::InvalidClient,
                "client authentication required",
            ))
        }
    }

    /// Construct evidence that the request originates from a
    /// server-internal endpoint where there is no external OAuth client.
    ///
    /// Use **only** for endpoints where the server is acting as both
    /// issuer and client — browser login, enrollment callbacks,
    /// certification test bypass. Adding new call sites is an
    /// audit-relevant decision: grep for this constructor before merging
    /// any change that introduces a new caller.
    pub(crate) fn internal_endpoint() -> Self {
        Self { _private: () }
    }
}

/// Proof that a PAR (RFC 9126) creation request has consumed its
/// client-authentication replay primitive. Required parameter to
/// [`crate::db::create_pushed_authorization_request`].
///
/// PAR does not issue an access token, so the [`TokenIssuanceProof`]
/// chokepoint does not fit. `ParCreationProof` is the analog for the
/// PAR-storage chokepoint: a caller must construct one before persisting
/// a PAR record, and the only path to a `ClientAuthProof::PrivateKeyJwt`
/// is via a committed [`crate::db::JwtAssertionJtiClaim`].
#[must_use = "the proof was constructed to authorize a single PAR creation; \
              dropping it without calling create_pushed_authorization_request \
              is a bug"]
#[derive(Debug)]
pub(crate) struct ParCreationProof {
    pub(crate) client_auth: ClientAuthProof,
}

/// JWT Access Token claims per RFC 9068 Section 2.2.
///
/// These claims are included in OAuth 2.0 access tokens signed with ES256.
/// The JWT header MUST have `typ: "at+jwt"` (RFC 9068 Section 2.1).
///
/// Note: `authenticator_id` is intentionally excluded from the JWT to
/// prevent information leakage. It is stored server-side in the sessions
/// table and looked up via the token hash.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct AccessTokenClaims {
    /// RFC 9068 Section 2.2: REQUIRED. Issuer identifier (base_url).
    pub iss: String,
    /// RFC 9068 Section 2.2: REQUIRED. Subject identifier (user ID).
    pub sub: String,
    /// RFC 9068 Section 2.2: REQUIRED. Audience (client_id or target resource).
    pub aud: String,
    /// RFC 9068 Section 2.2: REQUIRED. Expiration time (Unix timestamp).
    #[serde(with = "numeric_date")]
    pub exp: Timestamp,
    /// RFC 9068 Section 2.2: REQUIRED. Issued at time (Unix timestamp).
    #[serde(with = "numeric_date")]
    pub iat: Timestamp,
    /// RFC 8725 §3.4: Not before time (set to iat).
    #[serde(
        default,
        with = "numeric_date::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub nbf: Option<Timestamp>,
    /// RFC 9068 Section 2.2: REQUIRED. Unique token identifier.
    pub jti: String,
    /// RFC 9068 Section 2.2: REQUIRED. OAuth client that requested this token.
    pub client_id: String,
    /// RFC 6749 Section 3.3: Granted scope (space-separated in JWT).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<ScopeSet>,
    /// OIDC Core Section 5.1: User email (included when email scope is granted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// OIDC Core Section 5.1: Whether email has been verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    /// Custom claim: FIDO2 hardware verification proof.
    #[serde(default)]
    pub hardware_verified: bool,
    /// RFC 9449 Section 6: DPoP confirmation (sender-constrained token binding).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cnf: Option<CnfClaim>,
    /// RFC 9068 Section 2.2.1: "auth_time OPTIONAL - as defined in Section 2
    /// of [OpenID.Core]", i.e. "Time when the End-User authentication
    /// occurred" — the instant the FIDO2 ceremony verified, not when the
    /// token carrying it was issued. OIDC Core Section 2 makes it REQUIRED
    /// when `max_age` is requested or `auth_time` is an Essential Claim, and
    /// OPTIONAL otherwise.
    #[serde(
        default,
        with = "numeric_date::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub auth_time: Option<Timestamp>,
    /// RFC 8693 Section 4.1: Actor claim for delegation chains.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<ActorClaim>,
    /// RFC 9068 Section 2.2 / RFC 8176: Authentication methods used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amr: Option<Vec<AuthMethod>>,
    /// RFC 9068 Section 2.2: Authentication context class reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
}

impl AccessTokenClaims {
    /// Whether the token was narrowed to a resource (RFC 8707 `resource`, or
    /// an RFC 8693 `audience`) instead of carrying its client's default
    /// audience, `aud == client_id`, which every Vouch resource accepts.
    pub(crate) fn is_narrowed(&self) -> bool {
        self.aud != self.client_id
    }

    /// Whether this deployment's resource at `path` may accept the token
    /// (RFC 8725 §3.9): a default-audience token everywhere, a narrowed one
    /// only where its audience covers the path.
    pub(crate) fn audience_covers(&self, base_url: &str, path: &str) -> bool {
        !self.is_narrowed() || resource::audience_covers_resource(&self.aud, base_url, path)
    }

    /// Whether the token is a Vouch browser session: issued to this
    /// deployment itself (`client_id == base_url`, as browser sign-in,
    /// enrollment, and certification mint it), with an audience covering the
    /// whole deployment, and unbound, since a cookie carries no proof of
    /// possession. Only such a token may stand in the session cookie; an
    /// access token issued to another client, or narrowed to a single
    /// resource, is not a sign-in to Vouch.
    pub(crate) fn is_browser_session(&self, base_url: &str) -> bool {
        self.client_id == base_url && self.audience_covers(base_url, "") && self.cnf.is_none()
    }

    /// The audience of a token exchanged from this subject token (RFC 8693)
    /// for `client_id`, given the `requested` one.
    ///
    /// A default-audience subject may be re-scoped to any audience, falling
    /// back to the client's default. A narrowed subject keeps its narrowing,
    /// as a bound subject keeps its binding: without a request the issued
    /// token carries the subject's audience, and a requested audience that
    /// Vouch itself would accept, the client's default or a resource on
    /// this deployment, is refused unless it is the subject's own. Otherwise
    /// exchange would turn a token that "can only be spent at the external
    /// service it names" back into one Vouch's endpoints accept.
    ///
    /// # Errors
    ///
    /// `invalid_request` (RFC 8693 §2.2.2: a subject token "unacceptable
    /// based on policy") when the requested audience would widen a narrowed
    /// subject.
    pub(crate) fn exchanged_audience<'a>(
        &'a self,
        requested: Option<&'a str>,
        client_id: &str,
        base_url: &str,
    ) -> ServiceResult<Option<&'a str>> {
        if !self.is_narrowed() {
            return Ok(requested);
        }
        let Some(requested) = requested else {
            return Ok(Some(self.aud.as_str()));
        };
        if requested != self.aud
            && (requested == client_id || resource::audience_names_deployment(requested, base_url))
        {
            return Err(ServiceError::oauth(
                OAuthErrorCode::InvalidRequest,
                "The subject token is narrowed to another resource; \
                 the exchanged token cannot name this server or its client",
            ));
        }
        Ok(Some(requested))
    }
}

/// Parameters for creating an OAuth access token (RFC 9068).
pub(crate) struct CreateOAuthTokenParams<'a> {
    /// User ID (stored as `sub` claim).
    pub user_id: &'a str,
    /// User email (included when email scope is granted).
    pub email: &'a str,
    /// Authenticator ID (stored server-side in session, NOT in the JWT).
    pub authenticator_id: Option<&'a str>,
    /// OAuth client_id that requested this token.
    pub client_id: &'a str,
    /// Granted OAuth scope.
    pub scope: Option<ScopeSet>,
    /// How this token is bound to its holder (RFC 9449 §6 / RFC 8705 §3).
    /// Taking the DPoP witness rather than a bare thumbprint means a
    /// sender-constrained token cannot be minted from a string that never
    /// passed signature, `htm`/`htu`, nonce, and replay validation.
    pub binding: TokenBinding<'a>,
    /// Actor claim for delegation chains (token exchange).
    pub act: Option<ActorClaim>,
    /// Optional audience override (for token exchange with explicit audience).
    /// When `None`, defaults to `client_id`.
    pub audience: Option<&'a str>,
    /// Ceiling on the issued token's lifetime, in seconds. When `Some(secs)`,
    /// the JWT `exp` claim and the `sessions.expires_at` row are stamped
    /// `now + secs` instead of `now + session_hours*3600`. Used by RFC 8693
    /// token exchange to cap the issued token by the subject token's
    /// remaining TTL — `expires_in` reported to the client (RFC 8693 §2.2.1)
    /// then describes the token it accompanies. `None` for every grant that
    /// is not token exchange; those keep the full `session_hours` lifetime.
    pub max_lifetime_secs: Option<u64>,
    /// Authentication assurance level — bundles `hardware_verified`,
    /// `auth_time`, `amr`, and `acr` to prevent inconsistent combinations.
    /// The `auth_time` claim is derived from this field, so a token issued
    /// without a FIDO2 assertion cannot claim one.
    pub hardware_verification: HardwareVerification,
    /// RFC 9396: Rich authorization details (JSON array, stored in session).
    pub authorization_details: Option<&'a serde_json::Value>,
    /// AAGUID of the authenticator establishing this session (snapshot for
    /// federation claims). `None` for M2M and pre-FIDO2 enrollment sessions.
    pub hardware_aaguid: Option<&'a str>,
    /// Organization domain (`hd` claim) at session creation time.
    pub org_domain: Option<&'a str>,
    /// Hash of the single-use grant code that sourced this token. `None` for
    /// grants with no single-use code (FIDO2, client_credentials, token
    /// exchange, browser login, enrollment); `Some` for the authorization-code
    /// and device-code grants. Recorded on the session so that replay
    /// detection (RFC 6749 §10.5) can revoke only the tokens issued from the
    /// replayed code rather than every session for the user.
    pub source_code_hash: Option<&'a str>,
}

/// How an issued token is bound to the party that may present it.
///
/// One value decides both halves of sender-constraining: the `cnf` claim
/// stamped into the token and the `token_type` advertised for it. Deriving
/// them separately is what let the two disagree — six call sites each spelled
/// `if dpop.is_some() { DPoP } else { Bearer }` while `cnf` was built from a
/// different pair of options a layer away.
///
/// DPoP wins when a request carries both: the proof is per-request evidence of
/// possession, so it is the stronger statement about who holds this token, and
/// `cnf` has room for only one confirmation method (RFC 7800 §3.1).
#[derive(Debug, Clone, Copy)]
pub enum TokenBinding<'a> {
    /// RFC 9449 §6: bound to the DPoP proof's key, confirmed by `cnf.jkt`.
    Dpop(&'a ValidatedDpopProof),
    /// RFC 8705 §3: bound to the client certificate, confirmed by
    /// `cnf.x5t#S256`.
    MutualTls(&'a CertThumbprint),
    /// A bearer token: whoever holds it may present it.
    Bearer,
}

impl<'a> TokenBinding<'a> {
    /// Resolve the binding from the two things a request can carry. Both
    /// absent is a bearer token; both present is DPoP.
    #[must_use]
    pub fn new(
        dpop_proof: Option<&'a ValidatedDpopProof>,
        mtls_cert_thumbprint: Option<&'a CertThumbprint>,
    ) -> Self {
        match (dpop_proof, mtls_cert_thumbprint) {
            (Some(proof), _) => Self::Dpop(proof),
            (None, Some(thumbprint)) => Self::MutualTls(thumbprint),
            (None, None) => Self::Bearer,
        }
    }

    /// The confirmation claim this binding stamps into the token.
    #[must_use]
    pub fn cnf(self) -> Option<CnfClaim> {
        match self {
            Self::Dpop(proof) => Some(CnfClaim {
                jkt: Some(proof.jkt.clone()),
                x5t_s256: None,
            }),
            Self::MutualTls(thumbprint) => Some(CnfClaim {
                jkt: None,
                x5t_s256: Some(thumbprint.as_str().to_string()),
            }),
            Self::Bearer => None,
        }
    }

    /// The `token_type` advertised for a token carrying this binding, derived
    /// from the same `cnf` the token will carry.
    #[must_use]
    pub fn token_type(self) -> &'static str {
        self.cnf()
            .as_ref()
            .map_or(protocol::ACCESS_TOKEN_TYPE_BEARER, CnfClaim::token_type)
    }

    /// The DPoP proof, when this binding is one. Callers that record the
    /// binding server-side (session rows, introspection) need the thumbprint
    /// rather than the claim.
    #[must_use]
    pub fn dpop_proof(self) -> Option<&'a ValidatedDpopProof> {
        match self {
            Self::Dpop(proof) => Some(proof),
            Self::MutualTls(_) | Self::Bearer => None,
        }
    }
}

/// Result of creating a session token.
pub(crate) struct CreateSessionResult {
    /// The JWT token.
    pub token: SecretString,
    /// Token lifetime in seconds (the value the caller should report as
    /// RFC 8693 §2.2.1 `expires_in`, and which matches the JWT `exp - iat`).
    pub expires_in: u64,
    /// The absolute expiration timestamp stamped into the JWT `exp` claim
    /// and the `sessions.expires_at` row. Callers that record an audit row
    /// for the issued token should use this directly so the audit row, the
    /// `sessions` row, and the JWT `exp` claim all record the same lifetime
    /// for one token (rather than re-deriving it from a separately-stamped
    /// `now` that can drift from the mint-time `now`).
    pub expires_at: Timestamp,
    /// RFC 6749 §5.1 `token_type`, derived from the binding stamped into the
    /// token so the advertisement cannot contradict the `cnf` claim.
    pub token_type: &'static str,
}

/// Create an OAuth 2.0 access token per RFC 9068.
///
/// Signs the token with ES256 using the OIDC signing key, making it
/// verifiable via the JWKS endpoint by third-party resource servers.
/// The `authenticator_id` is stored server-side in the session record
/// and NOT included in the JWT to prevent information leakage.
///
/// The `proof` parameter is a compile-time witness that the caller has
/// consumed the relevant single-use replay-prevention primitives in the
/// correct order. It is dropped immediately on entry — its only purpose
/// is to make the chokepoint unforgeable from outside the crate.
///
/// # Errors
///
/// Returns `ServiceError::Internal` if token signing or database operations fail.
pub(crate) async fn create_oauth_access_token(
    state: &AppState,
    params: CreateOAuthTokenParams<'_>,
    proof: TokenIssuanceProof,
    arrival: ArrivalTime,
) -> ServiceResult<CreateSessionResult> {
    // Consume the witness. Its presence is the structural guarantee that the
    // caller has consumed the required replay primitives — once consumed
    // here, the proof cannot be reused for another token issuance.
    //
    // `JwtAssertionJtiClaim` holds only `_private: ()` — the JTI string is
    // not retained in the witness, so the Debug log cannot leak it.
    let TokenIssuanceProof {
        grant,
        client_auth,
        sender_constraint,
    } = proof;
    tracing::debug!(
        ?grant,
        ?client_auth,
        ?sender_constraint,
        "token issuance proof consumed"
    );
    let session_type = grant.session_purpose();

    // The issued `exp` is measured from the request's arrival, the same
    // instant any caller-supplied `max_lifetime_secs` was computed against.
    // RFC 8693 exchange derives that ceiling from the subject token's
    // remaining TTL; measuring it here from a second, later reading would
    // let the exchanged token outlive its subject by the gap between the two.
    let now = arrival.timestamp();
    // The lifetime in seconds is the configured `session_hours * 3600` unless
    // the caller supplied a ceiling (RFC 8693 token exchange caps the issued
    // token by the subject token's remaining TTL). The same value drives the
    // JWT `exp` claim and the `sessions.expires_at` row, and is returned as
    // `expires_in` so the value the client receives describes the token it
    // accompanies (RFC 8693 §2.2.1).
    let session_secs = params
        .max_lifetime_secs
        .unwrap_or_else(|| state.config().session_hours.saturating_mul(3600));
    let session_secs_i64 = i64::try_from(session_secs)
        .map_err(|_| ServiceError::Internal("Invalid session lifetime".to_string()))?;
    let duration = Span::new().seconds(session_secs_i64);
    let expires = now
        .checked_add(duration)
        .map_err(|_| ServiceError::Internal("Time overflow".to_string()))?;

    // RFC 9068 Section 2.2: jti MUST be a unique identifier
    let jti = Uuid::now_v7().to_string();

    // Determine audience: explicit audience (token exchange) or client_id
    let aud = params.audience.unwrap_or(params.client_id).to_string();

    // Include email claims when email scope is granted
    let has_email_scope = params
        .scope
        .as_ref()
        .is_some_and(|s| s.contains(OAuthScope::Email));

    // RFC 9449 / RFC 8705: the binding decides the confirmation claim and the
    // advertised token type together.
    let cnf = params.binding.cnf();

    let claims = AccessTokenClaims {
        iss: state.config().base_url.to_string(),
        sub: params.user_id.to_string(),
        aud,
        exp: numeric_date::whole_second(expires),
        iat: numeric_date::whole_second(now),
        nbf: Some(numeric_date::whole_second(now)),
        jti,
        client_id: params.client_id.to_string(),
        scope: params.scope.clone(),
        email: if has_email_scope {
            Some(params.email.to_string())
        } else {
            None
        },
        email_verified: if has_email_scope { Some(true) } else { None },
        hardware_verified: params.hardware_verification.hardware_verified(),
        cnf,
        auth_time: params.hardware_verification.auth_time(),
        act: params.act,
        amr: params.hardware_verification.amr(),
        acr: params.hardware_verification.acr(),
    };

    let token = state
        .oidc_key
        .sign_access_token_jwt(&claims)
        .await
        .map_err(|e| ServiceError::Internal(format!("Access token signing failed: {e}")))?;

    // Store session in database (authenticator_id is server-side only)
    let token_hash = hash_token(&token);
    db::create_session(
        &state.store,
        &db::CreateSessionParams {
            user_id: params.user_id,
            user_email: params.email,
            token_hash: &token_hash,
            authenticator_id: params.authenticator_id,
            expires_at: expires,
            session_type,
            authorization_details: params.authorization_details,
            hardware_aaguid: params.hardware_aaguid,
            org_domain: params.org_domain,
            client_id: Some(params.client_id),
            source_code_hash: params.source_code_hash,
            authenticated_at: params.hardware_verification.authenticated_at(),
        },
    )
    .await
    .map_err(|e| ServiceError::Internal(format!("Failed to store session: {e}")))?;

    let expires_in = session_secs;

    Ok(CreateSessionResult {
        token_type: params.binding.token_type(),
        token: SecretString::from(token),
        expires_in,
        expires_at: expires,
    })
}

/// Decoded JWT token — an RFC 9068 OAuth access token (ES256, `at+jwt`).
pub(crate) enum DecodedToken {
    /// OAuth 2.0 access token (ES256, RFC 9068).
    AccessToken(AccessTokenClaims),
}

impl DecodedToken {
    /// RFC 7519 Section 4.1.2: Subject claim.
    #[must_use]
    pub(crate) fn sub(&self) -> &str {
        match self {
            Self::AccessToken(c) => &c.sub,
        }
    }

    /// User email. Returns `None` for access tokens without email scope.
    #[must_use]
    pub(crate) fn email(&self) -> Option<&str> {
        match self {
            Self::AccessToken(c) => c.email.as_deref(),
        }
    }

    /// RFC 6749 Section 3.3: Granted scope.
    #[must_use]
    pub(crate) fn scope(&self) -> Option<&ScopeSet> {
        match self {
            Self::AccessToken(c) => c.scope.as_ref(),
        }
    }

    /// DPoP confirmation claim (None for non-DPoP tokens).
    #[must_use]
    pub(crate) fn cnf(&self) -> Option<&CnfClaim> {
        match self {
            Self::AccessToken(c) => c.cnf.as_ref(),
        }
    }

    /// RFC 7519 Section 4.1.4: Expiration time.
    #[must_use]
    pub(crate) fn exp(&self) -> Option<Timestamp> {
        match self {
            Self::AccessToken(c) => Some(c.exp),
        }
    }

    /// RFC 8693 Section 4.1: Actor claim for delegation chains.
    /// Only present in access tokens that resulted from token exchange.
    #[must_use]
    pub(crate) fn act(&self) -> Option<&ActorClaim> {
        match self {
            Self::AccessToken(c) => c.act.as_ref(),
        }
    }

    /// Reconstruct the hardware verification level from token claims.
    ///
    /// `auth_time` is dropped while `amr` and `acr` are carried over, which is
    /// a deliberate deviation from RFC 9068 Section 2.2.1. That section groups
    /// all three as Authentication Information Claims and says their "values
    /// are fixed and remain the same across all access tokens that derive from
    /// a given authorization response ... or after one or more token exchanges
    /// (e.g., ... exchanging one access token for another via [RFC8693]
    /// procedures)". Read strictly, an exchanged token should carry the
    /// subject's original `auth_time` unchanged.
    ///
    /// We drop it because `auth_time` is load-bearing for the step-up gate on
    /// key deletion, and propagating it would let a token obtained by exchange
    /// satisfy a freshness requirement on a ceremony the exchange did not
    /// perform. Dropping it fails closed: such a token reads as epoch and is
    /// challenged. Revisit if a resource server ever needs the exchanged
    /// token's `auth_time` for its own decisions.
    #[must_use]
    pub(crate) fn hardware_verification(&self) -> HardwareVerification {
        match self {
            Self::AccessToken(c) if c.hardware_verified => {
                HardwareVerification::Verified { auth_time: None }
            }
            Self::AccessToken(_) => HardwareVerification::NotVerified,
        }
    }
}

/// Validated OAuth resource token information.
///
/// Produced by the HTTP-side extractors in `handlers::session`
/// (`extract_resource_token` and friends) after ES256 `at+jwt` decoding,
/// session lookup, and DPoP validation; consumed by handlers and by
/// integrations that read the federation snapshot (e.g. AWS WIF).
#[derive(Debug)]
#[allow(dead_code, reason = "fields populated for diagnostic / future use")]
pub(crate) struct ValidatedResourceToken {
    /// User ID (`sub` claim from the access token).
    pub sub: String,
    /// User email (from `email` claim if present, or DB lookup).
    pub email: Option<String>,
    /// OAuth client_id from the access token.
    pub client_id: String,
    /// Audience (`aud` claim) from the access token. Equals `client_id`
    /// for un-narrowed tokens; a resource URI for tokens narrowed via
    /// RFC 8707 `resource` or RFC 8693 `audience`. Audience coverage has
    /// already been enforced by `extract_resource_token`.
    pub aud: String,
    /// Granted OAuth scope.
    pub scope: Option<ScopeSet>,
    /// Authenticator ID from the server-side session record (not in JWT).
    ///
    /// Presence merely means a key is registered to the user — it does
    /// **not** prove the current session was hardware-verified. For that,
    /// gate on [`Self::hardware_verified`] instead.
    pub authenticator_id: Option<String>,
    /// FIDO2 hardware-verification claim from the access token. `true`
    /// only when the session was minted via the FIDO2 grant; `false` for
    /// bootstrap/enrollment sessions. Used to gate credential issuance
    /// that asserts hardware verification downstream (e.g. AWS WIF).
    pub hardware_verified: bool,
    /// Purpose of the server-side session record (not in the JWT). Credential
    /// issuance gates on [`SessionPurpose::issues_credentials`].
    pub session_purpose: SessionPurpose,
    /// Authentication time (`auth_time` claim).
    pub auth_time: Option<Timestamp>,
    /// RFC 7519 §4.1.4 expiration time (`exp` claim).
    pub exp: Timestamp,
    /// SHA-256 hash of the access token (for DB lookups/revocation).
    pub token_hash: String,
    /// AI coding agent attribution from the DPoP proof's custom claims.
    pub dpop_source: Option<AgentAttribution>,
    /// AAGUID snapshot from the session record (federation claim).
    pub hardware_aaguid: Option<String>,
    /// Organization domain snapshot from the session record (`hd` claim).
    pub org_domain: Option<String>,
}

/// Decode a JWT as an RFC 9068 ES256 access token.
///
/// This is a convenience wrapper around
/// [`crate::crypto::jwt::decode_es256_token`] that constructs a
/// [`TokenValidationContext`] and instantiates the [`AccessTokenClaims`]
/// schema.
///
/// Validates `typ` and `iss` per RFC 8725.
///
/// `exp` is judged at `arrival`, so every decode of a token serving one
/// request agrees, however long the awaits between them take.
///
/// Returns `None` for invalid, expired, or unsupported tokens.
pub(crate) fn decode_token(
    token: &str,
    oidc_key: &OidcSigningKey,
    expected_issuer: &str,
    arrival: ArrivalTime,
) -> Option<DecodedToken> {
    let ctx = TokenValidationContext::new(oidc_key, expected_issuer);
    let claims: AccessTokenClaims = jwt::decode_es256_token(token, &ctx, arrival.timestamp())?;
    Some(DecodedToken::AccessToken(claims))
}

/// Revoke every credential that lets a user keep acting after their access is
/// withdrawn: active sessions, issued SSH certificates, and the stored GitHub
/// refresh token.
///
/// Every write propagates. A caller that reports the withdrawal as successful
/// while one of these failed tells the operator (or the IdP) that access is
/// gone when it is not: an unrevoked certificate appears on no KRL, and
/// `revoke_all_ssh_certificates_for_user` is the only server-side lever there
/// is. Returning an error lets the caller surface a 5xx so the request is
/// retried.
///
/// `reason` and `revoked_by` are recorded on the revocation records.
///
/// # Errors
///
/// Returns [`ServiceError`] if any of the three writes fails. Earlier writes
/// are not rolled back; each is individually idempotent, so retrying the whole
/// operation converges.
pub(crate) async fn revoke_user_access(
    state: &AppState,
    user_id: &str,
    reason: &str,
    revoked_by: &str,
) -> Result<(), ServiceError> {
    state
        .session_cache
        .delete_for_user(&state.store, user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to delete sessions for {user_id}: {e}");
            ServiceError::Internal("failed to delete sessions".to_string())
        })?;

    db::revoke_user_credentials(&state.store, user_id, Some(reason), Some(revoked_by))
        .await
        .map_err(|e| {
            tracing::error!("Failed to revoke credentials for {user_id}: {e}");
            ServiceError::Internal("failed to revoke user credentials".to_string())
        })?;

    Ok(())
}

/// Which step of [`revoke_then_persist`] failed.
pub(crate) enum DeactivationError<E> {
    /// [`revoke_user_access`] failed; the caller's state change was **not**
    /// persisted, so the user is left active and the operation is safe to retry.
    Revoke(ServiceError),
    /// Revocation succeeded but persisting the state change failed afterward.
    Persist(E),
}

/// Revoke a user's live credentials, then persist a deactivation — in that
/// order, and only persisting if revocation succeeded.
///
/// Deactivating a user must withdraw sessions and certificates **before** the
/// `active = false` write commits. If the write landed first and revocation
/// then failed, the user would be marked inactive while previously-issued SSH
/// certificates stayed valid until they expire — and, on the SCIM path, the
/// deactivation transition gate would not fire again on retry, so no retry
/// would re-attempt revocation (issue #1116). Revoking first means a revocation
/// failure leaves the user active and recoverable by an IdP or admin retry.
///
/// `persist` runs exactly when [`revoke_user_access`] returns `Ok`; a caller
/// therefore cannot persist the state change ahead of revocation.
///
/// # Errors
///
/// Returns [`DeactivationError::Revoke`] if revocation fails (in which case
/// `persist` does not run), or [`DeactivationError::Persist`] if the state
/// change fails after a successful revocation.
pub(crate) async fn revoke_then_persist<T, E, F, Fut>(
    state: &AppState,
    user_id: &str,
    reason: &str,
    revoked_by: &str,
    persist: F,
) -> Result<T, DeactivationError<E>>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<T, E>>,
{
    revoke_user_access(state, user_id, reason, revoked_by)
        .await
        .map_err(DeactivationError::Revoke)?;
    persist().await.map_err(DeactivationError::Persist)
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test code: panic on assertion failure is acceptable"
)]
mod tests {
    use super::*;
    use crate::db;
    use crate::test_utils::{at_second, test_arrival};

    // WebAuthn L2 §7.2: the signCount check (step 21) runs only after the
    // signature verified (step 20), so a counter regression — and only a
    // counter regression — is attributable to the credential's owner.
    // A verification task that never finished decided nothing: like a
    // storage fault during the credential lookup, it writes no login_failed
    // row. A failed counter commit, by contrast, fires only after the
    // signature verified, so the owner was authenticated and the row records
    // a `ServerFault` against them — a verified ceremony must never vanish
    // from AuthEvents.
    #[test]
    fn assertion_task_failure_writes_no_login_failed_row() {
        assert!(AssertionFailure::TaskFailed.principal("user-1").is_none());
    }

    #[test]
    fn assertion_failure_attributes_only_counter_regression() {
        use webauthn_verify::VerifyError;
        let owner = "user-1";
        assert!(matches!(
            AssertionFailure::Rejected(VerifyError::CounterNotIncreasing).principal(owner),
            Some(db::Principal::Verified(ref id)) if id == owner
        ));
        for failure in [
            AssertionFailure::Rejected(VerifyError::SignatureInvalid),
            AssertionFailure::Rejected(VerifyError::ChallengeMismatch),
            AssertionFailure::Rejected(VerifyError::UserNotVerified),
        ] {
            assert!(
                matches!(
                    failure.principal(owner),
                    Some(db::Principal::Unverified { asserted: Some(ref id) }) if id == owner
                ),
                "{failure} must stay unattributed"
            );
        }
    }

    // A key deleted during the ceremony is not the owner's failed login, so
    // its row stays unattributed.
    #[test]
    fn assertion_key_deleted_writes_unattributed_row() {
        let owner = "user-1";
        assert!(matches!(
            AssertionFailure::KeyDeleted.principal(owner),
            Some(db::Principal::Unverified { asserted: Some(ref id) }) if id == owner
        ));
    }

    // A failed counter commit fires only after the signature verified, so
    // the owner was authenticated: the row records a `ServerFault` against
    // the verified owner, not `None`. The `user_id` column stays NULL (so a
    // storage outage cannot feed `failed_login_burst`), and the payload
    // carries the verified id as `fault_user_id`.
    #[test]
    fn assertion_storage_fault_writes_server_fault_row() {
        let owner = "user-1";
        assert!(matches!(
            AssertionFailure::Storage(anyhow::anyhow!("db unavailable")).principal(owner),
            Some(db::Principal::ServerFault { ref verified }) if verified == owner
        ));
    }
    use crate::test_utils::{
        TEST_ISSUER, TestSigningAuthenticator, authenticator_version_bump_hook,
        create_test_signing_authenticator, create_test_user, make_test_access_token,
        make_test_oidc_key, remove_test_authenticator, test_app, test_app_state,
    };

    #[tokio::test]
    async fn revoke_then_persist_revokes_before_running_persist() {
        // #1116: `revoke_then_persist` must withdraw the user's live
        // credentials before the caller's persist step runs, so a deactivation
        // is never committed while credentials are still valid. The persist
        // closure observes an already-revoked certificate.
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let (_app, state) = test_app().await;
        let user = create_test_user(&state.store, "revoke-order@example.com").await;

        let expires_at = jiff::Timestamp::now()
            .checked_add(jiff::Span::new().hours(8))
            .expect("future timestamp");
        db::record_ssh_certificate_issuance(
            &state.store,
            42_000_002,
            &user.id,
            &user.email,
            &["user".to_string()],
            expires_at,
        )
        .await
        .expect("record issuance");

        let revoked_at_persist = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&revoked_at_persist);
        let state_ref = &state;
        let outcome: Result<(), ()> =
            revoke_then_persist(&state, &user.id, "test", "test", || async {
                let revoked = db::get_revoked_ssh_certificates(&state_ref.store)
                    .await
                    .expect("list revoked");
                flag.store(!revoked.is_empty(), Ordering::SeqCst);
                Ok::<(), ()>(())
            })
            .await
            .map_err(|_| ());

        assert!(outcome.is_ok(), "revocation and persist both succeed");
        assert!(
            revoked_at_persist.load(Ordering::SeqCst),
            "the certificate must already be revoked when persist runs"
        );
    }

    #[tokio::test]
    async fn test_decode_token_routes_es256_to_access_token() {
        let key = make_test_oidc_key();
        let token = make_test_access_token(&key).await;

        let decoded = decode_token(&token, &key, TEST_ISSUER, test_arrival());
        assert!(decoded.is_some());
        match decoded.unwrap() {
            DecodedToken::AccessToken(c) => {
                assert_eq!(c.sub, "user-123");
                assert_eq!(c.client_id, "client-abc");
                assert_eq!(c.email.as_deref(), Some("test@example.com"));
            }
        }
    }

    // RFC 9701 Section 8.1: "Resource servers MUST therefore check the typ JWT header value of
    // received JWT-encoded access tokens and ensure all minimally required claims for a valid
    // access token are present."
    #[tokio::test]
    async fn test_decode_token_rejects_id_token_without_at_jwt_typ() {
        // An ES256 JWT signed with the OIDC key but with typ: "JWT" (ID token)
        // should NOT be decoded as an access token.
        let key = make_test_oidc_key();

        let claims = AccessTokenClaims {
            iss: TEST_ISSUER.to_string(),
            sub: "user-123".to_string(),
            aud: "client-abc".to_string(),
            exp: at_second(9_999_999_999),
            iat: at_second(1_000_000_000),
            nbf: None,
            jti: "jti-1".to_string(),
            client_id: "client-abc".to_string(),
            scope: None,
            email: None,
            email_verified: None,
            hardware_verified: false,
            cnf: None,
            auth_time: None,
            act: None,
            amr: None,
            acr: None,
        };

        // Sign as ID token (typ: "JWT", no "at+jwt")
        let token = key.sign_jwt(&claims).await.expect("sign");

        let decoded = decode_token(&token, &key, TEST_ISSUER, test_arrival());
        assert!(decoded.is_none(), "ID token should be rejected");
    }

    #[test]
    fn test_decode_token_rejects_garbage() {
        let key = make_test_oidc_key();
        assert!(decode_token("not.a.jwt", &key, TEST_ISSUER, test_arrival()).is_none());
        assert!(decode_token("", &key, TEST_ISSUER, test_arrival()).is_none());
        assert!(decode_token("abc123", &key, TEST_ISSUER, test_arrival()).is_none());
    }

    // RFC 6749 Section 7: "The resource server MUST validate the access token and ensure that
    // it has not expired and that its scope covers the requested resource."
    #[tokio::test]
    async fn test_decode_token_rejects_expired_access_token() {
        let key = make_test_oidc_key();

        let claims = AccessTokenClaims {
            iss: TEST_ISSUER.to_string(),
            sub: "user-123".to_string(),
            aud: "client-abc".to_string(),
            exp: at_second(1), // Expired in 1970
            iat: at_second(0),
            nbf: None,
            jti: "jti-1".to_string(),
            client_id: "client-abc".to_string(),
            scope: None,
            email: None,
            email_verified: None,
            hardware_verified: false,
            cnf: None,
            auth_time: None,
            act: None,
            amr: None,
            acr: None,
        };

        let token = key.sign_access_token_jwt(&claims).await.expect("sign");
        let decoded = decode_token(&token, &key, TEST_ISSUER, test_arrival());
        assert!(decoded.is_none(), "Expired token should be rejected");
    }

    #[tokio::test]
    async fn test_decoded_token_accessors() {
        let key = make_test_oidc_key();
        let token = make_test_access_token(&key).await;
        let decoded = decode_token(&token, &key, TEST_ISSUER, test_arrival()).unwrap();

        assert_eq!(decoded.sub(), "user-123");
        assert_eq!(decoded.email(), Some("test@example.com"));
        assert!(decoded.scope().is_some());
        assert!(decoded.cnf().is_none());
        assert!(decoded.act().is_none());
    }

    #[test]
    fn test_actor_claim_depth() {
        let single = ActorClaim {
            sub: "a@example.com".to_string(),
            actor: None,
        };
        assert_eq!(single.depth(), 1);

        let nested = ActorClaim {
            sub: "b@example.com".to_string(),
            actor: Some(Box::new(ActorClaim {
                sub: "a@example.com".to_string(),
                actor: None,
            })),
        };
        assert_eq!(nested.depth(), 2);

        let deep = ActorClaim {
            sub: "c@example.com".to_string(),
            actor: Some(Box::new(ActorClaim {
                sub: "b@example.com".to_string(),
                actor: Some(Box::new(ActorClaim {
                    sub: "a@example.com".to_string(),
                    actor: None,
                })),
            })),
        };
        assert_eq!(deep.depth(), 3);
    }

    #[test]
    fn test_actor_claim_depth_exceeds_max() {
        // Build a chain of MAX_DELEGATION_DEPTH + 1
        let mut actor = ActorClaim {
            sub: "leaf@example.com".to_string(),
            actor: None,
        };
        for i in 0..MAX_DELEGATION_DEPTH {
            actor = ActorClaim {
                sub: format!("actor-{i}@example.com"),
                actor: Some(Box::new(actor)),
            };
        }
        assert!(actor.depth() > MAX_DELEGATION_DEPTH);
    }

    #[test]
    fn test_access_token_claims_optional_fields_omitted() {
        let claims = AccessTokenClaims {
            iss: "https://example.com".to_string(),
            sub: "user-123".to_string(),
            aud: "client-abc".to_string(),
            exp: at_second(9_999_999_999),
            iat: at_second(1_000_000_000),
            nbf: None,
            jti: "jti-1".to_string(),
            client_id: "client-abc".to_string(),
            scope: None,
            email: None,
            email_verified: None,
            hardware_verified: false,
            cnf: None,
            auth_time: None,
            act: None,
            amr: None,
            acr: None,
        };

        let json = serde_json::to_string(&claims).expect("serialize");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("parse");

        // Optional None fields should not be present
        assert!(parsed.get("scope").is_none());
        assert!(parsed.get("email").is_none());
        assert!(parsed.get("email_verified").is_none());
        assert!(parsed.get("cnf").is_none());
        assert!(parsed.get("auth_time").is_none());
        assert!(parsed.get("act").is_none());
        assert!(parsed.get("amr").is_none());
        assert!(parsed.get("acr").is_none());
        // Required fields should be present
        assert_eq!(parsed["iss"], "https://example.com");
        assert_eq!(parsed["sub"], "user-123");
    }

    // Regression for #392: `verify_login_assertion` must honor the
    // caller-supplied `expected_origin` rather than deriving it from
    // `rp_id`. This matters when `base_url` is a subdomain of `rp_id`
    // (e.g. `https://idp.example.com` for `rp_id=example.com`), a
    // configuration `webauthn-rs` accepts and browsers report as the
    // page origin in `clientDataJSON.origin`.
    #[tokio::test]
    async fn test_verify_login_assertion_honors_expected_origin_subdomain() {
        use aws_lc_rs::digest::{SHA256, digest};

        let rp_id = "example.com";
        let expected_origin = "https://idp.example.com";
        let challenge: Vec<u8> = b"regression-test-challenge".to_vec();

        // Minimal valid authData: rpIdHash || flags(UP|UV) || counter
        let rp_id_hash = digest(&SHA256, rp_id.as_bytes());
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(rp_id_hash.as_ref());
        auth_data.push(0x05); // UP + UV
        auth_data.extend_from_slice(&[0, 0, 0, 1]); // counter = 1

        let challenge_b64 = URL_SAFE_NO_PAD.encode(&challenge);
        let client_data_json = serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge_b64,
            "origin": expected_origin,
        })
        .to_string()
        .into_bytes();

        let params = LoginAssertionParams {
            authenticator_data: auth_data,
            client_data_json,
            signature: vec![0u8; 64],
            // Bogus 32-byte COSE key — signature verification will fail,
            // but only AFTER the origin check, which is what we're testing.
            public_key: vec![0u8; 32],
            rp_id: rp_id.to_string(),
            expected_origin: expected_origin.to_string(),
            challenge,
            stored_counter: 0,
            // Exact-match origins here; relaxation is irrelevant to this test.
            origin_policy: OriginPolicy::Strict,
        };

        let state = test_app_state().await;
        let err = verify_login_assertion(&state.store, "no-such-key", params)
            .await
            .err()
            .expect("expected error — signature is bogus");
        let description = match &err {
            AssertionFailure::Rejected(e) => e.to_string(),
            other => format!("unexpected error variant: {other}"),
        };
        assert!(
            !description.contains("Invalid origin"),
            "origin must not be rejected for valid subdomain config; got: {description}"
        );
    }

    // ========================================================================
    // verify_login_assertion commits the signature counter
    // ========================================================================

    const COUNTER_RP_ID: &str = "counter.example.com";
    const COUNTER_ORIGIN: &str = "https://counter.example.com";

    /// A registered Ed25519 security key and the id of its stored
    /// authenticator, whose counter starts at `stored`.
    async fn registered_key(
        state: &crate::AppState,
        email: &str,
        stored: u32,
    ) -> (TestSigningAuthenticator, String) {
        let user = create_test_user(&state.store, email).await;
        let key =
            create_test_signing_authenticator(&state.store, &user.id, email.as_bytes(), stored)
                .await;
        let authenticator_id = key.authenticator_id.clone();
        (key, authenticator_id)
    }

    /// An assertion signed by `key` reporting `counter`, checked against a
    /// stored counter of `stored` as read at lookup.
    fn signed_assertion(
        key: &TestSigningAuthenticator,
        counter: u32,
        stored: u32,
    ) -> LoginAssertionParams {
        let challenge = b"counter-commit-challenge".to_vec();
        let assertion = key.sign_assertion(COUNTER_RP_ID, COUNTER_ORIGIN, &challenge, counter);
        LoginAssertionParams {
            authenticator_data: assertion.authenticator_data,
            client_data_json: assertion.client_data_json,
            signature: assertion.signature,
            public_key: Vec::new(),
            rp_id: COUNTER_RP_ID.to_string(),
            expected_origin: COUNTER_ORIGIN.to_string(),
            challenge,
            stored_counter: stored,
            origin_policy: OriginPolicy::Strict,
        }
    }

    // Two copies of one credential report the same signCount, and both
    // assertions are verified against the counter read before either
    // committed. Only the first commits; the second is refused as a counter
    // that does not increase, which is what clone detection exists to catch.
    #[tokio::test]
    async fn two_assertions_with_one_counter_commit_only_once() {
        let state = test_app_state().await;
        let (key, authenticator_id) = registered_key(&state, "clone@example.com", 4).await;
        let public_key = db::get_authenticator_by_id(&state.store, &authenticator_id)
            .await
            .unwrap()
            .unwrap()
            .public_key;

        let mut first = signed_assertion(&key, 5, 4);
        first.public_key.clone_from(&public_key);
        let mut second = signed_assertion(&key, 5, 4);
        second.public_key = public_key;

        let result = verify_login_assertion(&state.store, &authenticator_id, first)
            .await
            .expect("the first assertion verifies and commits");
        assert_eq!(result.new_counter, 5);

        let err = verify_login_assertion(&state.store, &authenticator_id, second)
            .await
            .err()
            .expect("the second assertion with the same counter is refused");
        assert!(matches!(
            err,
            AssertionFailure::Rejected(webauthn_verify::VerifyError::CounterNotIncreasing)
        ));
    }

    // A key deleted after the grant looked it up yields no login: the
    // counter commit finds no authenticator, and nothing is issued for it.
    #[tokio::test]
    async fn an_assertion_for_a_key_deleted_during_sign_in_is_refused() {
        let state = test_app_state().await;
        let (key, authenticator_id) = registered_key(&state, "deleted@example.com", 4).await;
        let mut params = signed_assertion(&key, 5, 4);
        params.public_key = db::get_authenticator_by_id(&state.store, &authenticator_id)
            .await
            .unwrap()
            .unwrap()
            .public_key;

        remove_test_authenticator(&state.store, &state.session_cache, &authenticator_id).await;

        let err = verify_login_assertion(&state.store, &authenticator_id, params)
            .await
            .err()
            .expect("a deleted key yields no login");
        assert!(matches!(err, AssertionFailure::KeyDeleted));
    }

    // A verified assertion whose counter commit fails at the storage layer
    // surfaces `AssertionFailure::Storage`, and `principal` names the
    // verified owner as a `ServerFault`, so the ceremony stays in AuthEvents.
    #[tokio::test]
    async fn a_storage_fault_after_a_verified_assertion_names_the_owner() {
        let state = test_app_state().await;
        let (key, authenticator_id) = registered_key(&state, "storage-fault@example.com", 4).await;
        let mut params = signed_assertion(&key, 5, 4);
        let stored = db::get_authenticator_by_id(&state.store, &authenticator_id)
            .await
            .unwrap()
            .unwrap();
        params.public_key = stored.public_key;
        let owner_id = stored.user_id;

        // The hooked clone drives the commit; the hook bumps the version
        // through the unhooked store. Both share the in-memory pool.
        let mut hooked = state.store.clone();
        hooked.set_modify_test_hook(authenticator_version_bump_hook(
            state.store.clone(),
            std::sync::Arc::new(std::sync::Mutex::new(Some(authenticator_id.clone()))),
        ));

        let err = verify_login_assertion(&hooked, &authenticator_id, params)
            .await
            .err()
            .expect("a storage fault during the counter commit");
        assert!(
            matches!(err, AssertionFailure::Storage(_)),
            "expected Storage, got {err:?}"
        );
        assert!(
            matches!(
                err.principal(&owner_id),
                Some(db::Principal::ServerFault { ref verified }) if verified == &owner_id
            ),
            "a storage fault after verification names the verified owner"
        );

        // The auth failed — `verify_login_assertion` returned `Err` — so the
        // stored counter must still hold the original value (the commit
        // never succeeded, despite the hook's name bumps).
        let after = db::get_authenticator_by_id(&state.store, &authenticator_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.counter, 4);
    }
}
