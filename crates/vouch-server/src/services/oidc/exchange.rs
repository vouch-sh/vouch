// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Token exchange operations (RFC 8693).
//!
//! Implements:
//! - RFC 8693 - OAuth 2.0 Token Exchange

use crate::AppState;
use crate::arrival::ArrivalTime;
use crate::crypto::hash_token;
use crate::db;
use crate::db::OAuthClient;
use crate::error::{OAuthErrorCode, ServiceError, ServiceResult};
use crate::infra::metrics;
use crate::redact_email;
use crate::services::auth::ValidatedSession;
use crate::services::auth::{
    ActorClaim, ClientAuthProof, CreateOAuthTokenParams, CredentialSession, DecodedToken,
    GrantProof, MAX_DELEGATION_DEPTH, SenderConstraintProof, TokenBinding, TokenIssuanceProof,
    create_oauth_access_token, decode_token,
};
use crate::services::oidc::ScopeSet;
use crate::services::oidc::authorization_details::AuthorizationDetails;
use crate::services::oidc::claims::{OidcIdTokenClaimsBuilder, PossessionError};
use crate::services::oidc::fapi::SenderConstraints;
use crate::services::oidc::validated_client::ValidatedOAuthClient;
use crate::services::policy;
use jiff::Timestamp;
use secrecy::{ExposeSecret, SecretString};
use std::sync::Arc;
use vouch_common::protocol;

/// An RFC 8693 §3 token type identifier this server accepts.
///
/// The URN spellings live in [`vouch_common::protocol`] so the CLI's exchange
/// requests are spelled from the same constants the server matches on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenType {
    /// [`protocol::TOKEN_TYPE_ACCESS_TOKEN`].
    AccessToken,
    /// [`protocol::TOKEN_TYPE_ID_TOKEN`].
    IdToken,
    /// [`protocol::TOKEN_TYPE_JWT`].
    Jwt,
}

impl TokenType {
    /// The RFC 8693 §3 URN identifying this type on the wire.
    #[must_use]
    pub fn as_urn(self) -> &'static str {
        match self {
            Self::AccessToken => protocol::TOKEN_TYPE_ACCESS_TOKEN,
            Self::IdToken => protocol::TOKEN_TYPE_ID_TOKEN,
            Self::Jwt => protocol::TOKEN_TYPE_JWT,
        }
    }

    /// Parse an RFC 8693 §3 URN, or `None` for a type this server neither
    /// accepts nor issues (`saml1`, `saml2`, `refresh_token`).
    #[must_use]
    pub fn parse(urn: &str) -> Option<Self> {
        match urn {
            protocol::TOKEN_TYPE_ACCESS_TOKEN => Some(Self::AccessToken),
            protocol::TOKEN_TYPE_ID_TOKEN => Some(Self::IdToken),
            protocol::TOKEN_TYPE_JWT => Some(Self::Jwt),
            _ => None,
        }
    }
}

/// RFC 8693 §2.1 `subject_token` with the `subject_token_type` declared for it.
/// Both parameters are REQUIRED, so they are one value: a request missing
/// either cannot be turned into [`TokenExchangeParams`].
///
/// Every [`TokenType`] is accepted here. All three URNs denote a JWT this
/// server issued, and [`decode_token`] does not branch on the declared type.
///
/// The token stays wrapped in [`SecretString`] so that [`TokenExchangeParams`],
/// which derives `Debug`, cannot print a bearer credential.
#[derive(Debug)]
pub struct SubjectToken<'a> {
    /// The token representing the party the exchange is performed for.
    pub token: &'a SecretString,
    /// The type the client declared for it.
    pub token_type: TokenType,
}

impl<'a> SubjectToken<'a> {
    /// Pair the token with its declared type. Both parameters are REQUIRED,
    /// so the caller resolves their presence and this takes them by value.
    ///
    /// # Errors
    ///
    /// `invalid_request` when the declared type is one this server does not
    /// accept.
    pub fn new(token: &'a SecretString, urn: &str) -> ServiceResult<Self> {
        let token_type = TokenType::parse(urn).ok_or_else(|| {
            ServiceError::oauth(
                OAuthErrorCode::InvalidRequest,
                "Unsupported subject_token_type",
            )
        })?;
        Ok(Self { token, token_type })
    }
}

/// RFC 8693 §2.1 `actor_token` with the `actor_token_type` declared for it:
///
/// > actor_token_type
/// >    An identifier, as described in Section 3, that indicates the type
/// >    of the security token in the "actor_token" parameter.  This is
/// >    REQUIRED when the "actor_token" parameter is present in the
/// >    request but MUST NOT be included otherwise.
///
/// Carrying both in one value is what stops the two parameters from existing
/// independently. The variants are the accepted `actor_token_type` subset:
/// [`TokenType::IdToken`] has none because an ID token asserts who a user is,
/// not who is acting, so admitting it would take a new variant here rather
/// than an edit to a list shared with the other two parameters.
///
/// As with [`SubjectToken`], the token stays wrapped in [`SecretString`].
#[derive(Debug)]
pub enum ActorToken<'a> {
    /// `actor_token_type=urn:ietf:params:oauth:token-type:access_token`.
    AccessToken(&'a SecretString),
    /// `actor_token_type=urn:ietf:params:oauth:token-type:jwt`.
    Jwt(&'a SecretString),
}

impl<'a> ActorToken<'a> {
    /// The `actor_token` value.
    #[must_use]
    pub fn token(&self) -> &'a SecretString {
        match *self {
            Self::AccessToken(token) | Self::Jwt(token) => token,
        }
    }

    /// Pair the two wire parameters, or `None` when the request carries
    /// neither and is therefore not a delegation.
    ///
    /// # Errors
    ///
    /// `invalid_request` when only one of the pair is present, or when the
    /// declared type is outside the subset above. RFC 8693 §2.1 addresses the
    /// lone `actor_token_type` to the client rather than to us, so rejecting
    /// it is our choice, taken under RFC 6749 §5.2 — `invalid_request` covers
    /// a request that "is otherwise malformed". Accepting and dropping it
    /// would hide the client bug that produced it.
    pub fn from_params(
        token: Option<&'a SecretString>,
        token_type: Option<&str>,
    ) -> ServiceResult<Option<Self>> {
        match (token, token_type) {
            (None, None) => Ok(None),
            (Some(token), Some(urn)) => match TokenType::parse(urn) {
                Some(TokenType::AccessToken) => Ok(Some(Self::AccessToken(token))),
                Some(TokenType::Jwt) => Ok(Some(Self::Jwt(token))),
                Some(TokenType::IdToken) | None => Err(ServiceError::oauth(
                    OAuthErrorCode::InvalidRequest,
                    "Invalid actor_token_type",
                )),
            },
            (Some(_), None) => Err(ServiceError::oauth(
                OAuthErrorCode::InvalidRequest,
                "actor_token_type is required when actor_token is present",
            )),
            (None, Some(_)) => Err(ServiceError::oauth(
                OAuthErrorCode::InvalidRequest,
                "actor_token_type must not be present without actor_token",
            )),
        }
    }
}

/// RFC 8693 §2.1 `requested_token_type`: the subset of [`TokenType`] this
/// server will issue. [`TokenType::Jwt`] has no variant because the server
/// never issues a token it would label with the generic `jwt` URN — RFC 8693
/// §2.2.1 requires `issued_token_type` to name what was actually issued, and
/// every issued token is either an access token or an ID token. `jwt` remains
/// a valid `subject_token_type` and `actor_token_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestedTokenType {
    /// `requested_token_type=urn:ietf:params:oauth:token-type:access_token`.
    AccessToken,
    /// `requested_token_type=urn:ietf:params:oauth:token-type:id_token`.
    IdToken,
}

impl RequestedTokenType {
    /// Parse the OPTIONAL `requested_token_type` parameter, or `None` when
    /// the request omits it (the issued type is then at the server's
    /// discretion per RFC 8693 §2.1 — this server issues an access token).
    ///
    /// # Errors
    ///
    /// `invalid_request` when the declared type is one this server does not
    /// issue.
    pub fn from_param(urn: Option<&str>) -> ServiceResult<Option<Self>> {
        let Some(urn) = urn else {
            return Ok(None);
        };
        match TokenType::parse(urn) {
            Some(TokenType::AccessToken) => Ok(Some(Self::AccessToken)),
            Some(TokenType::IdToken) => Ok(Some(Self::IdToken)),
            Some(TokenType::Jwt) | None => Err(ServiceError::oauth(
                OAuthErrorCode::InvalidRequest,
                "Unsupported requested_token_type",
            )),
        }
    }
}

/// Default lifetime for an exchanged OIDC ID token
/// (`requested_token_type=id_token`). Short because the token is presented
/// immediately as a federation assertion (Kubernetes, Claude/OpenAI WIF) and
/// then discarded. The effective lifetime is further capped by the subject
/// token's remaining TTL, so this is only a ceiling.
const DEFAULT_ID_TOKEN_EXPIRES_SECS: u64 = 600;

/// Parameters for token exchange (RFC 8693 Section 2.1).
#[derive(Debug)]
pub struct TokenExchangeParams<'a> {
    /// RFC 8693 Section 2.1: The subject token and its declared type (REQUIRED).
    pub subject: SubjectToken<'a>,
    /// RFC 8693 Section 2.1: The actor token and its declared type, for
    /// delegation chains (OPTIONAL).
    pub actor: Option<ActorToken<'a>>,
    /// RFC 8693 Section 2.1: The logical name of the target service (OPTIONAL).
    pub audience: Option<&'a str>,
    /// RFC 8693 Section 2.1: The requested scope for the new token (OPTIONAL).
    pub scope: Option<&'a str>,
    /// RFC 8693 Section 2.1: The desired type of the requested security token (OPTIONAL).
    pub requested_token_type: Option<RequestedTokenType>,
    /// The requesting client, checked for the token-exchange grant.
    pub client: &'a ValidatedOAuthClient,
    /// The keys the request proved possession of. A sender-constrained
    /// subject or actor token is accepted only with the key its `cnf` names,
    /// and the issued token is bound only to a proven key: the witnesses
    /// travel instead of their thumbprints.
    pub presented: SenderConstraints<'a>,
    /// The request's transport metadata, from the `ClientInfo` extractor:
    /// the client IP feeds the exchange policies (e.g. IP consistency), and
    /// the IP and User-Agent are recorded on the token-exchange audit row,
    /// whose `client_ip` later becomes the history event's `input.ip`.
    pub client_info: &'a db::ClientInfo,
    /// RFC 9396 Section 6: Authorization details for narrowing.
    pub authorization_details: Option<&'a str>,
}

/// Result of a token exchange (RFC 8693 Section 2.2).
pub struct TokenExchangeResult {
    /// The security token issued by the authorization server.
    pub access_token: secrecy::SecretString,
    /// RFC 8693 Section 2.2.1: The type of the issued security token.
    pub issued_token_type: String,
    /// RFC 6749 Section 7.1: The type of the token issued (e.g.
    /// [`protocol::ACCESS_TOKEN_TYPE_BEARER`]).
    pub token_type: String,
    /// The lifetime in seconds of the access token.
    pub expires_in: u64,
    /// RFC 8693 Section 2.2: Granted scope (may be subset of requested).
    pub scope: Option<ScopeSet>,
    /// RFC 9396: Rich authorization details (inherited from subject token).
    pub authorization_details: Option<AuthorizationDetails>,
}

// Custom Debug that redacts access_token to prevent accidental log exposure of
// bearer credentials. The `access_token` field may hold either an RFC 9068
// access token or an OIDC ID token (when `requested_token_type=id_token`).
impl std::fmt::Debug for TokenExchangeResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenExchangeResult")
            .field("access_token", &"[REDACTED]")
            .field("issued_token_type", &self.issued_token_type)
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("scope", &self.scope)
            .field("authorization_details", &self.authorization_details)
            .finish()
    }
}

/// Exchange a token for a new token (RFC 8693).
///
/// Supports both HS256 FIDO2 session tokens and ES256 OAuth access tokens
/// as subject tokens via the dual-decode helper.
///
/// # Arguments
/// * `state` - Application state
/// * `params` - Exchange parameters
///
/// # Returns
/// The exchanged token response.
///
/// # Errors
/// Returns `ServiceError` for invalid requests.
#[expect(
    clippy::too_many_lines,
    reason = "RFC 8693 token exchange: validate all params, resolve subject, issue tokens"
)]
pub(crate) async fn exchange_token(
    state: &Arc<AppState>,
    params: TokenExchangeParams<'_>,
    client_auth: ClientAuthProof,
    sender_constraint: SenderConstraintProof,
    arrival: ArrivalTime,
) -> ServiceResult<TokenExchangeResult> {
    // Reject `actor_token` with `requested_token_type=id_token`. The ID-token
    // path issues a clean OIDC claim set and does not carry the `act` claim,
    // so honoring `actor_token` here would silently drop the delegation chain.
    // Refuse the combination explicitly rather than ignore the input.
    if params.requested_token_type == Some(RequestedTokenType::IdToken) && params.actor.is_some() {
        return Err(ServiceError::oauth(
            OAuthErrorCode::InvalidRequest,
            "actor_token is not supported with requested_token_type=id_token",
        ));
    }

    // RFC 8693 §2.2.1: `scope` is "OPTIONAL if the scope of the issued
    // security token is identical to the scope requested by the client;
    // otherwise, it is REQUIRED." An ID token carries no scope, so no
    // requested scope can be issued or reported: RFC 6749 §5.2
    // `invalid_scope`.
    if params.requested_token_type == Some(RequestedTokenType::IdToken) && params.scope.is_some() {
        return Err(ServiceError::oauth(
            OAuthErrorCode::InvalidScope,
            "scope is not supported with requested_token_type=id_token",
        ));
    }

    // An ID token carries only the standard OIDC claim set and no
    // authorization_details, so a requested set can be neither honored nor
    // reported. Refuse the combination explicitly rather than ignore the
    // input, matching the `actor_token` and `scope` refusals above. RFC 9396
    // §6 names `invalid_authorization_details` for a request that "the
    // authorization server ... refuses" (similar to `invalid_scope` for
    // scope). Without this guard the ID-token fork returns before the RFC
    // 9396 inheritance/narrowing block below, so the parameter would be
    // silently discarded — and even an unknown authorization details type
    // would be accepted here, bypassing the RFC 9396 §5 "The AS MUST refuse
    // to process any unknown authorization details type" gate that the
    // access-token fork enforces.
    if params.requested_token_type == Some(RequestedTokenType::IdToken)
        && params.authorization_details.is_some()
    {
        return Err(ServiceError::oauth(
            OAuthErrorCode::InvalidAuthorizationDetails,
            "authorization_details is not supported with requested_token_type=id_token",
        ));
    }

    // Decode and validate the subject token (supports both HS256 and ES256)
    let config = state.config();
    let subject_token = params.subject.token.expose_secret();
    let subject_decoded = decode_token(subject_token, &state.oidc_key, &config.base_url, arrival)
        .ok_or_else(|| {
        // RFC 8693 §2.2.2: "If the request itself is not valid or if
        // either the 'subject_token' or 'actor_token' are invalid for any
        // reason, or are unacceptable based on policy, the authorization
        // server MUST construct an error response, as specified in
        // Section 5.2 of [RFC6749]. The value of the 'error' parameter
        // MUST be the 'invalid_request' error code."
        ServiceError::oauth(
            OAuthErrorCode::InvalidRequest,
            "Invalid or expired subject token",
        )
    })?;

    // A sender-constrained subject token is accepted only from the holder of
    // its key, and the issued token stays bound to that key. Otherwise
    // anyone holding a stolen DPoP-bound token could exchange it for a
    // bearer token, or rebind it to a key of their own. RFC 8693 §1 leaves
    // proof-of-possession to deployment policy; this applies the key match
    // of the RFC 9449 §7.1 resource-server check. A token-endpoint proof
    // carries no `ath`, so it is not tied to the subject token itself.
    //
    // In delegation the requester is the actor, which does not hold the
    // subject's key. RFC 8693 §4.4 `may_act` is the claim that would
    // authorize it, and Vouch does not implement `may_act`, so a
    // sender-constrained subject token cannot be delegated.
    let subject_binding = match subject_decoded.cnf() {
        Some(_) if params.actor.is_some() => {
            return Err(ServiceError::oauth(
                OAuthErrorCode::InvalidRequest,
                "subject_token: a sender-constrained subject token cannot be delegated",
            ));
        }
        Some(cnf) => cnf
            .confirmed_binding(params.presented)
            .map_err(|e| e.for_exchange("subject_token"))?,
        None => None,
    };

    // The subject token's session must be live (its security key not deleted)
    let subject_token_hash = hash_token(subject_token);
    let subject = ValidatedSession::lookup(state, &subject_token_hash, arrival)
        .await?
        .ok_or_else(|| {
            ServiceError::oauth(
                OAuthErrorCode::InvalidRequest,
                "Subject token session not found",
            )
        })?;
    let subject_session = &subject.session;

    // Look up the user to get the email for the exchanged token. For access
    // tokens, the email may not be in the JWT (e.g., when only "openid" scope
    // was granted), so we always use the canonical email from the user record.
    let subject_user = db::get_user_by_id(&state.store, &subject_session.user_id)
        .await
        .map_err(|e| ServiceError::Internal(format!("Database error: {e}")))?
        .ok_or_else(|| {
            ServiceError::oauth(
                OAuthErrorCode::InvalidRequest,
                "Subject token user not found",
            )
        })?;

    if !subject_user.active {
        return Err(ServiceError::oauth(
            OAuthErrorCode::InvalidRequest,
            "User account is deactivated",
        ));
    }

    // RFC 9068: the audience is the explicit audience param (target resource
    // server), falling back to client_id if no audience is specified.
    //
    // The audience the chosen fork grants. The policy gate judges this value
    // because it is what that fork's audit row records, and history replays
    // the row as `input.audience`. The ID-token fork federates with external
    // relying parties and grants the requested audience as is. The
    // access-token fork keeps a narrowed subject narrowed, as a bound one
    // keeps its binding, so exchange cannot widen it back to a token Vouch
    // accepts.
    let DecodedToken::AccessToken(ref subject_claims) = subject_decoded;
    let audience = if params.requested_token_type == Some(RequestedTokenType::IdToken) {
        params.audience
    } else {
        subject_claims.exchanged_audience(
            params.audience,
            &params.client.client_id,
            &config.base_url,
        )?
    };
    // `resolve_token_audience` already checked a requested audience, so
    // only an audience inherited from a narrowed subject token can fail here.
    // RFC 8693 §2.2.2: a subject token "unacceptable based on policy" gets
    // "the "invalid_request" error code"; `invalid_target` is for targets
    // "indicated by the "resource" or "audience" parameters", and none was.
    if let Some(aud) = audience
        && !params.client.is_valid_resource_uri(aud)
    {
        return Err(ServiceError::oauth(
            OAuthErrorCode::InvalidRequest,
            "No audience was requested, and the inherited audience is not \
             registered for this client",
        ));
    }

    // Temporal policy gate (WIF/agent credential path): active exchange
    // policies — step-up recency, IP consistency, logout-invalidates —
    // are enforced here, before any token is minted.
    if let Some(ref org_id) = subject_user.org_id {
        policy::evaluate_exchange_policies(
            state,
            org_id,
            &subject_user.id,
            &subject_user.email,
            params.client_info.client_ip(),
            &params.client.client_id,
            audience,
            arrival,
        )
        .await
        // RFC 8693 §2.2.2: a subject token "unacceptable based on policy"
        // MUST be reported with the invalid_request error code. The policy
        // engine answers access_denied for every decision point (the login
        // path keeps that code), so remap here, at the only exchange caller,
        // preserving the policy name and remediation in the description.
        .map_err(|e| match e {
            ServiceError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description,
            } => ServiceError::oauth(OAuthErrorCode::InvalidRequest, description),
            other => other,
        })?;
    }

    let subject_email = &subject_user.email;

    // Handle actor token if present (for delegation chains)
    let (actor_claim, actor_user_id, actor_binding) = if let Some(actor) = params.actor {
        let actor_token = actor.token().expose_secret();

        // Decode actor token (supports both HS256 and ES256)
        let actor_decoded = decode_token(actor_token, &state.oidc_key, &config.base_url, arrival)
            .ok_or_else(|| {
            ServiceError::oauth(OAuthErrorCode::InvalidRequest, "Invalid actor token")
        })?;
        let actor_binding = actor_decoded
            .cnf()
            .map(|cnf| cnf.confirmed_binding(params.presented))
            .transpose()
            .map_err(|e| e.for_exchange("actor_token"))?
            .flatten();

        // Block self-delegation: actor and subject must be different users
        if actor_decoded.sub() == subject_decoded.sub() {
            return Err(ServiceError::oauth(
                OAuthErrorCode::InvalidRequest,
                "Self-delegation is not permitted",
            ));
        }

        // The actor token's session must be live (its security key not deleted)
        let actor_token_hash = hash_token(actor_token);
        let _actor_session = ValidatedSession::lookup(state, &actor_token_hash, arrival)
            .await?
            .ok_or_else(|| {
                ServiceError::oauth(
                    OAuthErrorCode::InvalidRequest,
                    "Actor token session not found or revoked",
                )
            })?;

        // Always load the actor user to check the active flag (#550).
        // Also use the canonical email from the DB when it is absent from the JWT.
        let actor_user = db::get_user_by_id(&state.store, actor_decoded.sub())
            .await
            .map_err(|e| ServiceError::Internal(format!("Database error: {e}")))?
            .ok_or_else(|| {
                ServiceError::oauth(OAuthErrorCode::InvalidRequest, "Actor token user not found")
            })?;
        if !actor_user.active {
            return Err(ServiceError::oauth(
                OAuthErrorCode::InvalidRequest,
                "User account is deactivated",
            ));
        }
        // Delegation stays inside one tenant (#1617): an actor from another
        // org would otherwise be recorded as a foreign principal in `act`.
        // RFC 8693 is silent on tenancy; the boundary is ours. A user with no
        // org pairs only with another user with no org.
        // RFC 8693 §2.2.2: an actor_token "unacceptable based on policy" is
        // reported as `invalid_request`.
        if actor_user.org_id != subject_user.org_id {
            return Err(ServiceError::oauth(
                OAuthErrorCode::InvalidRequest,
                "Actor and subject must belong to the same organization",
            ));
        }
        // Temporal policy gate for the actor principal: evaluate only
        // `logout_invalidates_exchange`, not the full `evaluate_exchange_policies`
        // set. The other ExchangeToken policies reason about the *request*
        // (IP consistency, step-up recency) or the *subject's* history (rate
        // limit), so applying them to the actor would ban cross-IP delegations
        // and require the actor to have logged in within 15m. Only
        // `logout_invalidates_exchange` — "a token issued before logout being
        // exchanged for credentials" — maps onto the actor, closing the
        // temporal half of #550 that the structural `user.active` mirroring
        // left open. A browser-only logout records `Logout` but deletes only
        // the cookie session row, so the actor's access-token row — and the
        // `Logout` audit event — survive `get_session_by_token_hash` and the
        // `active` check.
        if let Some(ref actor_org_id) = actor_user.org_id {
            policy::evaluate_actor_logout_policy(
                state,
                actor_org_id,
                &actor_user.id,
                &actor_user.email,
                arrival,
            )
            .await
            // RFC 8693 §2.2.2: an actor token "unacceptable based on policy"
            // MUST be reported with the `invalid_request` error code. The
            // policy engine answers access_denied, so remap here, preserving
            // the policy name and remediation in the description.
            .map_err(|e| match e {
                ServiceError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description,
                } => ServiceError::oauth(OAuthErrorCode::InvalidRequest, description),
                other => other,
            })?;
        }
        let actor_user_id = actor_user.id.clone();
        let actor_email = actor_decoded
            .email()
            .map(str::to_string)
            .unwrap_or(actor_user.email);
        // Preserve the existing actor chain from the subject token (if any)
        // to correctly track multi-hop delegation. The new actor wraps the
        // existing chain from the subject token's `act` claim.
        let existing_chain = subject_decoded.act().cloned().map(Box::new);

        let actor = ActorClaim {
            sub: actor_email,
            actor: existing_chain,
        };

        // Check delegation depth limit
        if actor.depth() > MAX_DELEGATION_DEPTH {
            return Err(ServiceError::oauth(
                OAuthErrorCode::InvalidRequest,
                "Delegation chain exceeds maximum depth",
            ));
        }

        (Some(actor), Some(actor_user_id), actor_binding)
    } else {
        (None, None, None)
    };

    // The issued token is bound to the key of the party that uses it: the
    // actor when one is present (RFC 8693 §2.1: the actor "will be the party
    // that is authorized to use the requested security token"), otherwise the
    // subject. With neither bound, the client's own proof binds it, and a
    // certificate binds it only when the client opted in (RFC 8705 §3).
    let inherited = subject_binding
        .map(|binding| ("subject_token", binding))
        .or(actor_binding.map(|binding| ("actor_token", binding)));
    // RFC 9449 §5: a client registered with `dpop_bound_access_tokens` gets
    // only DPoP-bound tokens, so it cannot take over a certificate binding.
    if let Some((parameter, TokenBinding::MutualTls(_))) = inherited
        && params.client.dpop_bound_access_tokens
    {
        return Err(PossessionError::DpopRequired.for_exchange(parameter));
    }
    let binding = inherited.map_or_else(
        || {
            TokenBinding::new(
                params.presented.dpop,
                params
                    .presented
                    .mtls_cert
                    .filter(|_| params.client.tls_client_certificate_bound_access_tokens),
            )
        },
        |(_, binding)| binding,
    );

    // Calculate granted scope (intersection of requested and available).
    let granted_scope = calculate_granted_scope(params.scope, subject_decoded.scope())?;

    // Cap exchanged-token lifetime by subject token's remaining TTL. RFC 8693
    // §2.2.1 defines `expires_in` as "The validity lifetime, in seconds, of
    // the token issued by the authorization server." The spec does not
    // mandate capping that by the subject token's TTL; bounding the issued
    // token by the subject's remaining TTL is this server's design decision
    // (mirrored by the ID-token branch). The cap is applied unconditionally —
    // including when the subject's integer-second remaining TTL is 0 — so an
    // exchanged access token never outlives its subject token (see
    // [`cap_lifetime_by_subject_ttl`]).
    // The cap is measured from the request's arrival, and
    // `create_oauth_access_token` stamps the issued `exp` from that same
    // instant, so `exp_issued = arrival + min(session, subject_exp - arrival)`
    // can never exceed `subject_exp`.
    let expires_in = cap_lifetime_by_subject_ttl(
        state.config().session_hours.saturating_mul(3600),
        subject_decoded.exp(),
        arrival.timestamp(),
    );

    // Get authenticator_id from the session record (server-side, not from JWT)
    let authenticator_id = subject_session.authenticator_id.as_deref();

    // RFC 8693 Section 2.1: When the client requests an ID token
    // (`requested_token_type=urn:ietf:params:oauth:token-type:id_token`), mint
    // a clean OIDC ID token for federation with an external relying party
    // (Kubernetes API server, Claude/OpenAI Workload Identity Federation)
    // instead of an RFC 9068 access token. The ID token carries only the
    // standard OIDC claim set, is never persisted as a session, and is
    // short-lived. `expires_in` is already capped by the subject token's
    // remaining TTL at this point; `issue_id_token`
    // additionally caps it at `DEFAULT_ID_TOKEN_EXPIRES_SECS` (600s), so the
    // value passed in is an upper bound that the federation ceiling will
    // tighten further if needed — never bypassable.
    //
    // The issued ID token claims `hardware_verified: true` unconditionally
    // (see `OidcIdTokenClaimsBuilder::build`). To prevent a non-hardware
    // subject token (e.g., an enrollment bootstrap session created after
    // upstream SSO but before FIDO2 registration) from minting a WIF
    // assertion that downstream relying parties trust as hardware-attested,
    // gate the fork on the subject token's hardware verification level.
    if params.requested_token_type == Some(RequestedTokenType::IdToken) {
        if !subject_decoded.hardware_verification().hardware_verified() {
            // RFC 8693 §2.2.2: a subject token "unacceptable based on policy"
            // MUST be reported with the invalid_request error code.
            return Err(ServiceError::oauth(
                OAuthErrorCode::InvalidRequest,
                "ID token exchange requires a hardware-verified subject token",
            ));
        }
        // The ID token is a federation credential, so the subject token must
        // be one that can obtain credentials: `hardware_verified` alone also
        // describes an `authorization_code` token issued from a browser
        // session to a client the ceremony was not performed for.
        let credential_subject = subject.for_credentials().ok_or_else(|| {
            ServiceError::oauth(
                OAuthErrorCode::InvalidRequest,
                "ID token exchange requires a subject token from 'vouch login'",
            )
        })?;
        return issue_id_token(
            state,
            IdTokenContext {
                subject: credential_subject,
                email: subject_email,
                subject_token_hash: &subject_token_hash,
                audience,
                expires_in,
                client: params.client,
                client_info: params.client_info,
            },
            arrival,
        )
        .await;
    }

    // RFC 9396: Inherit authorization_details from subject token session.
    let inherited_ad_value = subject_session.authorization_details.as_ref();
    let inherited_ad_parsed =
        inherited_ad_value.and_then(|v| AuthorizationDetails::try_from(v).ok());

    // RFC 9396 Section 6: If the exchange request includes
    // authorization_details, it must be a subset of the inherited set.
    let (effective_ad, effective_ad_value);
    if let Some(requested_raw) = params.authorization_details {
        let requested_ad = AuthorizationDetails::parse(requested_raw)?;
        match &inherited_ad_parsed {
            Some(inherited) => {
                if !requested_ad.is_subset_of(inherited) {
                    return Err(ServiceError::oauth(
                        OAuthErrorCode::InvalidAuthorizationDetails,
                        "Requested authorization_details is not a \
                         subset of the inherited authorization_details",
                    ));
                }
            }
            None => {
                return Err(ServiceError::oauth(
                    OAuthErrorCode::InvalidAuthorizationDetails,
                    "No authorization_details to narrow — \
                     subject token has none",
                ));
            }
        }
        effective_ad_value = Some(serde_json::Value::from(&requested_ad));
        effective_ad = Some(requested_ad);
    } else {
        effective_ad = inherited_ad_parsed;
        effective_ad_value = inherited_ad_value.cloned();
    }

    // Generate the exchanged token as an RFC 9068 access token (ES256)
    let session_result = create_oauth_access_token(
        state,
        CreateOAuthTokenParams {
            user_id: &subject_session.user_id,
            email: subject_email,
            authenticator_id,
            client_id: &params.client.client_id,
            scope: granted_scope.clone(),
            binding,
            act: actor_claim,
            audience,
            // Thread the subject-TTL cap into the issued token: `expires_in`
            // is already `min(session_hours*3600, subject_remaining)` above,
            // so passing it as `max_lifetime_secs` makes the JWT `exp` claim
            // and the `sessions.expires_at` row honor that cap — the value
            // reported to the client (RFC 8693 §2.2.1 `expires_in`) then
            // describes the token it accompanies.
            max_lifetime_secs: Some(expires_in),
            // Propagate hardware verification from the subject token so
            // non-FIDO2 tokens (e.g., JWT bearer) cannot be laundered into
            // hardware-verified tokens via exchange. The reconstruction drops
            // `auth_time` — the exchange runs no ceremony of its own.
            hardware_verification: subject_decoded.hardware_verification(),
            authorization_details: effective_ad_value.as_ref(),
            // Propagate the subject session's federation snapshot so the
            // exchanged session reports the original authenticator/org even
            // after the user rotates keys or changes orgs.
            hardware_aaguid: subject_session.hardware_aaguid.as_deref(),
            org_domain: subject_session.org_domain.as_deref(),
            // RFC 6749 Section 10.5 asks the server to revoke "all access
            // tokens already granted based on the compromised authorization
            // code". An exchanged token derives its authority from the subject
            // token, so it inherits the subject's code and is revoked with it;
            // inheriting rather than clearing also keeps a chain of exchanges
            // linked back to the code that started it.
            source_code_hash: subject_session.source_code_hash.as_deref(),
        },
        TokenIssuanceProof {
            grant: GrantProof::TokenExchange(subject_session.session_type),
            client_auth,
            sender_constraint,
        },
        arrival,
    )
    .await?;

    // Log the token exchange for audit (best-effort — failures are non-fatal).
    // The audit row's `expires_at` is taken from the minted token's actual
    // expiration (`session_result.expires_at`) so the `token_exchange` audit
    // row, the `sessions` row, and the JWT `exp` claim all record the same
    // lifetime for one token — re-deriving it from a separately-stamped `now`
    // would let the audit row drift from the mint-time value.
    let issued_token_hash = hash_token(session_result.token.expose_secret());
    let scope_string = granted_scope.as_ref().map(|s| s.to_space_separated());
    let expires_at = session_result.expires_at;
    if let Err(e) = db::insert_token_exchange(
        &state.store,
        &db::InsertTokenExchangeParams {
            subject_user_id: &subject_session.user_id,
            subject_token_hash: &subject_token_hash,
            actor_user_id: actor_user_id.as_deref(),
            issued_token_hash: &issued_token_hash,
            requested_audience: params.audience,
            granted_scope: scope_string.as_deref(),
            expires_at,
        },
    )
    .await
    {
        tracing::warn!("Failed to log token exchange: {e}");
    }
    state
        .audit
        .log_credential_event(
            &subject_session.user_id,
            subject_email,
            db::CredentialAuditEnvelope {
                client_attested: Some(params.client.is_attested()),
                ..db::CredentialAuditEnvelope::succeeded(db::TOKEN_ISSUED, params.client_info)
            },
            &db::TokenExchangeDetails {
                client_id: params.client.client_id.clone(),
                audience: audience.map(String::from),
                scope: scope_string.clone(),
                issued_token_type: TokenType::AccessToken.as_urn().to_string(),
                token_expires_at: Some(expires_at.to_string()),
            },
        )
        .await;

    tracing::info!(
        "Token exchanged for user {} (audience: {:?})",
        redact_email(subject_email),
        audience
    );

    Ok(TokenExchangeResult {
        access_token: session_result.token.clone(),
        issued_token_type: TokenType::AccessToken.as_urn().to_string(),
        token_type: session_result.token_type.to_string(),
        expires_in: session_result.expires_in,
        scope: granted_scope,
        authorization_details: effective_ad,
    })
}

/// Inputs for issuing an exchanged OIDC ID token ([`issue_id_token`]).
struct IdTokenContext<'a> {
    /// The subject token's session. Supplies the user ID for the audit record
    /// and the `hardware_aaguid` / `hd` claim snapshots. The type admits only
    /// a session that may obtain credentials.
    subject: CredentialSession<'a>,
    /// Subject user's canonical email (`sub`/`email` claims).
    email: &'a str,
    /// Hash of the subject token, for the audit record.
    subject_token_hash: &'a str,
    /// Requested audience (`aud` claim); falls back to the issuer URL.
    audience: Option<&'a str>,
    /// Lifetime ceiling in seconds, already capped by subject TTL and policy.
    expires_in: u64,
    /// OAuth client performing the exchange: its registered resources bound
    /// the default audience, and its id goes in the audit event.
    client: &'a OAuthClient,
    /// The request's transport metadata, for the audit event.
    client_info: &'a db::ClientInfo,
}

/// Mint a clean OIDC ID token (ES256) for an RFC 8693 exchange where the
/// client requested `requested_token_type=id_token`.
///
/// The token carries only the standard OIDC claim set (no AWS tags, no
/// `authorization_details`) and is never persisted as a session — it is
/// meant to be presented immediately to an external relying party.
///
/// [`IdTokenContext`] carries no [`TokenBinding`], which is the rule rather
/// than an omission: an ID token is bound when it goes to the party that
/// proved the key, and this one is minted as an assertion for a third party
/// (Kubernetes, Vault, AWS/GCP/Azure workload identity) that cannot check a
/// confirmation — there is no DPoP proof in this exchange for a consumer to
/// verify a thumbprint against. What protects it is its TTL, its audience,
/// and TLS. Having no binding to pass is what keeps that decision from
/// drifting.
async fn issue_id_token(
    state: &Arc<AppState>,
    ctx: IdTokenContext<'_>,
    arrival: ArrivalTime,
) -> ServiceResult<TokenExchangeResult> {
    let config = state.config();
    let subject_session = ctx.subject.session();

    // Resolve the caller's org so the exchanged token uses the org's issuer and
    // its own signing key when a subdomain is claimed — giving every OIDC
    // federation consumer (GCP/Azure workload identity, Kubernetes, Vault, any
    // RP) the same per-tenant isolation as the AWS path.
    let user = db::get_user_by_id(&state.store, &subject_session.user_id)
        .await
        .map_err(|e| ServiceError::Internal(format!("load user for token exchange: {e}")))?;
    let org = match user.and_then(|u| u.org_id) {
        Some(org_id) => db::get_organization(&state.store, &org_id)
            .await
            .map_err(|e| ServiceError::Internal(format!("load org for token exchange: {e}")))?,
        None => None,
    };
    let issuer = super::org_keys::org_issuer_or_base(&config, org.as_ref())?;
    let audience = ctx.audience.unwrap_or(&issuer);
    // A requested audience was checked against the client's registered
    // resources with the request; the issuer default is checked here, where it
    // is known, so omitting `audience` cannot step around the allowlist.
    if ctx.audience.is_none() && !ctx.client.is_valid_resource_uri(audience) {
        return Err(ServiceError::oauth(
            OAuthErrorCode::InvalidTarget,
            "No audience was requested, and the default audience (the issuer) is not \
             registered for this client",
        ));
    }
    let expires_in = ctx.expires_in.min(DEFAULT_ID_TOKEN_EXPIRES_SECS);

    // Stamp the arrival instant once and use it for every temporal claim of
    // this response. The ID token's `iat`/`exp` (built by the claims builder)
    // and the audit record's `expires_at` both read this same `now`, so the
    // signed JWT's `exp` and the audit row cannot disagree by the latency
    // between the two mints — see `arrival.rs` for the contract.
    let now = arrival.timestamp();

    // `hardware_aaguid` and `hd` are session-time snapshots — they reflect the
    // authenticator/org state at session creation and survive later rotations
    // of the user's keys or organization membership.
    let claims = OidcIdTokenClaimsBuilder::for_audience(&issuer, ctx.email, audience)
        .hardware_aaguid(subject_session.hardware_aaguid.clone())
        .hd(subject_session.org_domain.clone())
        .valid_for_seconds(expires_in)
        .issued_at(now)
        .build()
        .map_err(|e| ServiceError::Internal(format!("Failed to build ID token claims: {e}")))?;

    let org_keys = super::org_keys::resolve_org_keys(state, org.as_ref())
        .await
        .map_err(|e| ServiceError::Internal(format!("Failed to resolve org signing key: {e}")))?;
    let signing_key = org_keys
        .as_deref()
        .map_or(&state.oidc_key, |k| &k.signers.es256);
    let id_token = signing_key
        .sign_jwt(&claims)
        .await
        .map_err(|e| ServiceError::Internal(format!("Failed to sign ID token: {e}")))?;

    // Log the exchange for audit (best-effort — failures are non-fatal). The
    // audit's `expires_at` is derived from the same `now` (the request's
    // arrival instant) the claims builder stamped onto the JWT's `exp`, so
    // the row and the signed token agree on the lifetime of one token.
    let issued_token_hash = hash_token(&id_token);
    let expires_at = i64::try_from(expires_in)
        .ok()
        .and_then(|s| now.as_second().checked_add(s))
        .and_then(|s| Timestamp::from_second(s).ok())
        .unwrap_or_else(|| {
            tracing::warn!(
                "ID token audit: expires_at overflow ({expires_in}s from {}), \
                 recording `now` instead",
                now.as_second()
            );
            now
        });
    if let Err(e) = db::insert_token_exchange(
        &state.store,
        &db::InsertTokenExchangeParams {
            subject_user_id: &subject_session.user_id,
            subject_token_hash: ctx.subject_token_hash,
            // Always None: actor_token with requested_token_type=id_token is
            // rejected before this path is reached.
            actor_user_id: None,
            issued_token_hash: &issued_token_hash,
            requested_audience: ctx.audience,
            // ID tokens do not carry OAuth scope
            granted_scope: None,
            expires_at,
        },
    )
    .await
    {
        tracing::warn!("Failed to log ID token exchange: {e}");
    }
    state
        .audit
        .log_credential_event(
            &subject_session.user_id,
            ctx.email,
            db::CredentialAuditEnvelope {
                client_attested: Some(ctx.client.is_attested()),
                ..db::CredentialAuditEnvelope::succeeded(db::TOKEN_ISSUED, ctx.client_info)
            },
            &db::TokenExchangeDetails {
                client_id: ctx.client.client_id.to_string(),
                audience: ctx.audience.map(String::from),
                scope: None,
                issued_token_type: TokenType::IdToken.as_urn().to_string(),
                token_expires_at: Some(expires_at.to_string()),
            },
        )
        .await;

    metrics::record_credential_issuance("oidc");

    tracing::info!(
        "Issued OIDC ID token via exchange for {} (audience: {audience})",
        redact_email(ctx.email),
    );

    Ok(TokenExchangeResult {
        access_token: id_token.into(),
        issued_token_type: TokenType::IdToken.as_urn().to_string(),
        // RFC 8693 §2.2.1: "If the issued token is not an access token or
        // usable as an access token, then the "token_type" value "N_A" is
        // used". This token is a federation assertion presented to an external
        // relying party, not a credential the client presents here.
        token_type: protocol::TOKEN_TYPE_NOT_APPLICABLE.to_string(),
        expires_in,
        scope: None,
        authorization_details: None,
    })
}

/// Calculate the granted scope based on requested and available scopes.
///
/// A requested scope is intersected with the subject token's scope, or with
/// every supported scope for a FIDO2 session token, which carries none. With
/// no request, a scoped subject passes its scope through and an unscoped one
/// grants `openid` only, so an exchange never widens the subject's scope.
///
/// # Errors
///
/// Returns `invalid_scope` when a requested scope leaves nothing to grant
/// (see [`ScopeSet::into_requested_grant`]).
fn calculate_granted_scope(
    requested: Option<&str>,
    available: Option<&ScopeSet>,
) -> ServiceResult<Option<ScopeSet>> {
    let Some(requested) = requested else {
        return Ok(match available {
            None => Some(ScopeSet::parse("openid")),
            Some(set) if set.is_empty() => None,
            Some(set) => Some(set.clone()),
        });
    };
    let ceiling = available.cloned().unwrap_or_else(ScopeSet::all);
    ScopeSet::parse(requested)
        .intersection(&ceiling)
        .into_requested_grant()
        .map(Some)
}

/// Cap an exchanged access token's lifetime by the subject token's remaining
/// TTL.
///
/// RFC 8693 §2.2.1 defines `expires_in` as "The validity lifetime, in
/// seconds, of the token issued by the authorization server." The spec does
/// not mandate capping that lifetime by the subject token's TTL; bounding the
/// issued token by the subject's remaining TTL is this server's design
/// decision. The cap binds unconditionally, including at the `remaining == 0`
/// integer-second boundary where the subject token has reached its `exp`.
///
/// `session_secs` is the configured full session lifetime
/// (`session_hours * 3600`). When the subject token exposes an `exp` claim,
/// the returned lifetime is `min(session_secs, max(0, subject_exp - now))` —
/// so a subject token that has reached its integer-second `exp`
/// (`subject_exp == now`, i.e. zero remaining) caps the issued token to `0`
/// seconds rather than the full `session_secs`. A subject token whose `exp`
/// has already passed (negative remaining, only reachable when the JWT
/// validation gate's leeway admits it) likewise caps to `0` via
/// `saturating_sub` + `try_from(..).unwrap_or(0)`. When the subject token has
/// no `exp` claim, the configured `session_secs` is returned unchanged.
///
/// The remaining lifetime is the whole seconds from `now` to the subject's
/// `exp`; a partial second is not granted.
fn cap_lifetime_by_subject_ttl(
    session_secs: u64,
    subject_exp: Option<Timestamp>,
    now: Timestamp,
) -> u64 {
    let Some(subject_exp) = subject_exp else {
        return session_secs;
    };
    let remaining = subject_exp.duration_since(now);
    let remaining_u64 = u64::try_from(remaining.as_secs()).unwrap_or(0);
    session_secs.min(remaining_u64)
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "test code: panic on assertion failure is acceptable"
)]
mod tests {
    use super::*;
    use crate::arrival::ArrivalTime;
    use crate::crypto;
    use crate::db::ClientInfo;
    use crate::test_utils::at_second;

    #[test]
    fn test_calculate_granted_scope_with_available() {
        let available = ScopeSet::parse("openid email");
        let result = calculate_granted_scope(None, Some(&available)).expect("scope granted");
        assert_eq!(result, Some(ScopeSet::parse("openid email")));
    }

    #[test]
    fn test_calculate_granted_scope_subset() {
        let available = ScopeSet::parse("openid email profile");
        let result =
            calculate_granted_scope(Some("openid email"), Some(&available)).expect("scope granted");
        assert_eq!(result, Some(ScopeSet::parse("openid email")));
    }

    #[test]
    fn test_calculate_granted_scope_invalid() {
        let available = ScopeSet::parse("openid");
        // RFC 6749 §5.2 `invalid_scope`: an empty grant cannot be reported.
        let err = calculate_granted_scope(Some("admin superuser"), Some(&available))
            .expect_err("empty grant refused");
        assert!(
            matches!(
                err,
                ServiceError::OAuth {
                    code: OAuthErrorCode::InvalidScope,
                    ..
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn test_calculate_granted_scope_mixed() {
        let available = ScopeSet::parse("openid email");
        let result = calculate_granted_scope(Some("openid admin email"), Some(&available))
            .expect("scope granted");
        assert_eq!(result, Some(ScopeSet::parse("openid email")));
    }

    #[test]
    fn test_calculate_granted_scope_respects_available() {
        let available = ScopeSet::parse("openid");
        let result =
            calculate_granted_scope(Some("openid email"), Some(&available)).expect("scope granted");
        assert_eq!(result, Some(ScopeSet::parse("openid")));
    }

    #[test]
    fn test_calculate_granted_scope_no_request_uses_available() {
        let available = ScopeSet::parse("openid");
        let result = calculate_granted_scope(None, Some(&available)).expect("scope granted");
        assert_eq!(result, Some(ScopeSet::parse("openid")));
    }

    #[test]
    fn test_calculate_granted_scope_fido2_no_scope_defaults_openid() {
        // FIDO2 sessions have no scope — should default to openid
        let result = calculate_granted_scope(None, None).expect("scope granted");
        assert_eq!(result, Some(ScopeSet::parse("openid")));
    }

    #[test]
    fn test_calculate_granted_scope_fido2_with_explicit_request() {
        // FIDO2 sessions with explicit scope request
        let result = calculate_granted_scope(Some("openid email"), None).expect("scope granted");
        assert_eq!(result, Some(ScopeSet::parse("openid email")));
    }

    // ---- cap_lifetime_by_subject_ttl ----
    //
    // The default `session_hours` lifetime is 28800s (8h); the cap must bind
    // at every reachable value of `subject_exp - now`, including the
    // integer-second boundary where it is exactly 0.

    #[test]
    fn test_cap_lifetime_no_subject_exp_returns_full_session() {
        // No `exp` claim (e.g. opaque/bare JWT subject) — no cap applies.
        assert_eq!(
            cap_lifetime_by_subject_ttl(28_800, None, at_second(1_000_000)),
            28_800
        );
    }

    #[test]
    fn test_cap_lifetime_subject_far_future_returns_session_secs() {
        // Subject outlives the configured session — cap is the session lifetime.
        assert_eq!(
            cap_lifetime_by_subject_ttl(28_800, Some(at_second(5_000_000)), at_second(1_000_000)),
            28_800
        );
    }

    #[test]
    fn test_cap_lifetime_subject_shorter_than_session_caps_to_remaining() {
        // Subject has 60s left — issued token is capped to ~60s, not 28800s.
        assert_eq!(
            cap_lifetime_by_subject_ttl(28_800, Some(at_second(1_000_060)), at_second(1_000_000)),
            60
        );
    }

    #[test]
    fn test_cap_lifetime_subject_exp_equals_now_caps_to_zero() {
        // The regression: `subject_exp == now` means zero integer-second
        // remaining. The old `if remaining > 0` guard skipped the cap and
        // minted the full 28800s; the fix must clamp to 0.
        assert_eq!(
            cap_lifetime_by_subject_ttl(28_800, Some(at_second(1_000_000)), at_second(1_000_000)),
            0
        );
    }

    #[test]
    fn test_cap_lifetime_subject_exp_in_past_caps_to_zero() {
        // Defensive: a subject whose `exp` is already in the past (only
        // reachable if the JWT validation gate's leeway admitted it) must also
        // clamp to 0, never fall back to the full session lifetime.
        assert_eq!(
            cap_lifetime_by_subject_ttl(28_800, Some(at_second(999_999)), at_second(1_000_000)),
            0
        );
    }

    #[test]
    fn test_cap_lifetime_remaining_one_second_caps_to_one() {
        // Just above the boundary — 1s remaining yields a 1s token, proving
        // the boundary fix does not over-clamp the positive-remaining path.
        assert_eq!(
            cap_lifetime_by_subject_ttl(28_800, Some(at_second(1_000_001)), at_second(1_000_000)),
            1
        );
    }

    #[test]
    fn test_cap_lifetime_small_session_secs_preserves_floor_when_subject_longer() {
        // A tiny configured `session_secs` with a long-lived subject must
        // return `session_secs`, not the subject's longer remaining.
        assert_eq!(
            cap_lifetime_by_subject_ttl(30, Some(at_second(5_000_000)), at_second(1_000_000)),
            30
        );
    }

    /// Each [`TokenType`] must map to the matching `protocol` constant in both
    /// directions. Swapped match arms would still compile and would still
    /// carry the RFC 8693 §3 prefix, so the prefix alone proves nothing.
    #[test]
    fn test_token_type_urns_match_protocol_constants() {
        use vouch_common::protocol;

        assert_eq!(
            TokenType::AccessToken.as_urn(),
            protocol::TOKEN_TYPE_ACCESS_TOKEN
        );
        assert_eq!(TokenType::IdToken.as_urn(), protocol::TOKEN_TYPE_ID_TOKEN);
        assert_eq!(TokenType::Jwt.as_urn(), protocol::TOKEN_TYPE_JWT);

        assert_eq!(
            TokenType::parse(protocol::TOKEN_TYPE_ACCESS_TOKEN),
            Some(TokenType::AccessToken)
        );
        assert_eq!(
            TokenType::parse(protocol::TOKEN_TYPE_ID_TOKEN),
            Some(TokenType::IdToken)
        );
        assert_eq!(
            TokenType::parse(protocol::TOKEN_TYPE_JWT),
            Some(TokenType::Jwt)
        );
    }

    /// RFC 8693 §3 lists types this server does not accept; they must not
    /// parse into a [`TokenType`] at all.
    #[test]
    fn test_token_type_rejects_unsupported_urns() {
        for urn in [
            "urn:ietf:params:oauth:token-type:saml1",
            "urn:ietf:params:oauth:token-type:saml2",
            "urn:ietf:params:oauth:token-type:refresh_token",
            "",
            "access_token",
        ] {
            assert_eq!(TokenType::parse(urn), None, "{urn} must not parse");
        }
    }

    #[test]
    fn test_requested_token_type_accepts_issuable_types() {
        assert_eq!(
            RequestedTokenType::from_param(None).expect("absent param is valid"),
            None
        );
        assert_eq!(
            RequestedTokenType::from_param(Some(protocol::TOKEN_TYPE_ACCESS_TOKEN))
                .expect("access_token is issuable"),
            Some(RequestedTokenType::AccessToken)
        );
        assert_eq!(
            RequestedTokenType::from_param(Some(protocol::TOKEN_TYPE_ID_TOKEN))
                .expect("id_token is issuable"),
            Some(RequestedTokenType::IdToken)
        );
    }

    #[test]
    fn test_requested_token_type_rejects_types_the_server_never_issues() {
        // RFC 8693 §2.2.1: `issued_token_type` names what was actually issued,
        // and this server only issues access tokens and ID tokens — so `jwt`
        // is a valid subject/actor type but not a requested type.
        for urn in [
            protocol::TOKEN_TYPE_JWT,
            "urn:ietf:params:oauth:token-type:saml2",
            "urn:ietf:params:oauth:token-type:refresh_token",
            "",
        ] {
            assert!(
                RequestedTokenType::from_param(Some(urn)).is_err(),
                "{urn} must be rejected as a requested_token_type"
            );
        }
    }

    // =========================================================================
    // RFC 8693 §2.1 parameter pairing
    //
    // `actor_token_type` "is REQUIRED when the `actor_token` parameter is
    // present in the request but MUST NOT be included otherwise", so every
    // combination of the two has exactly one outcome.
    // =========================================================================

    #[test]
    fn test_actor_token_absent_is_not_a_delegation() {
        let actor = ActorToken::from_params(None, None).expect("neither parameter is valid");
        assert!(actor.is_none());
    }

    #[test]
    fn test_actor_token_pairs_with_declared_type() {
        let token = SecretString::from("tok");

        let actor = ActorToken::from_params(Some(&token), Some(protocol::TOKEN_TYPE_ACCESS_TOKEN))
            .expect("access_token is an accepted actor type")
            .expect("the pair is a delegation");
        assert!(matches!(actor, ActorToken::AccessToken(_)));
        assert_eq!(actor.token().expose_secret(), "tok");

        let actor = ActorToken::from_params(Some(&token), Some(protocol::TOKEN_TYPE_JWT))
            .expect("jwt is an accepted actor type")
            .expect("the pair is a delegation");
        assert!(matches!(actor, ActorToken::Jwt(_)));
        assert_eq!(actor.token().expose_secret(), "tok");
    }

    /// The subset that diverges from `subject_token_type`: an ID token asserts
    /// who a user is, not who is acting.
    #[test]
    fn test_actor_token_rejects_id_token_type() {
        let token = SecretString::from("tok");
        let err = ActorToken::from_params(Some(&token), Some(protocol::TOKEN_TYPE_ID_TOKEN))
            .expect_err("id_token is not an accepted actor type");
        assert!(
            format!("{err:?}").contains("Invalid actor_token_type"),
            "{err:?}"
        );
    }

    #[test]
    fn test_actor_token_without_type_is_rejected() {
        let token = SecretString::from("tok");
        ActorToken::from_params(Some(&token), None)
            .expect_err("actor_token_type is REQUIRED when actor_token is present");
    }

    /// The case this pairing exists to catch: before it, the type check lived
    /// inside `if let Some(actor_token)`, so a lone `actor_token_type` was
    /// accepted and dropped.
    #[test]
    fn test_actor_token_type_without_token_is_rejected() {
        ActorToken::from_params(None, Some(protocol::TOKEN_TYPE_ACCESS_TOKEN))
            .expect_err("actor_token_type MUST NOT be included without actor_token");
    }

    /// Every [`TokenType`] is accepted as a subject type — this is the subset
    /// that must stay wider than [`ActorToken`]'s.
    #[test]
    fn test_subject_token_accepts_every_token_type() {
        let token = SecretString::from("tok");
        for token_type in [TokenType::AccessToken, TokenType::IdToken, TokenType::Jwt] {
            let subject = SubjectToken::new(&token, token_type.as_urn())
                .expect("every token type is a valid subject type");
            assert_eq!(subject.token_type, token_type);
            assert_eq!(subject.token.expose_secret(), "tok");
        }
    }

    #[test]
    fn test_subject_token_rejects_unsupported_type() {
        let token = SecretString::from("tok");
        SubjectToken::new(&token, "urn:ietf:params:oauth:token-type:saml2")
            .expect_err("saml2 is not a subject type this server accepts");
    }

    /// [`TokenExchangeParams`] derives `Debug`; holding the tokens as
    /// [`SecretString`] is what keeps a bearer credential out of that output.
    #[test]
    fn test_subject_and_actor_tokens_are_redacted_in_debug() {
        let token = SecretString::from("exchange-secret-token");
        let subject =
            SubjectToken::new(&token, protocol::TOKEN_TYPE_JWT).expect("valid subject pair");
        let actor = ActorToken::from_params(Some(&token), Some(protocol::TOKEN_TYPE_JWT))
            .expect("valid actor pair");

        let debug = format!("{subject:?} {actor:?}");
        assert!(!debug.contains("exchange-secret-token"), "{debug}");
    }

    // =========================================================================
    // TokenExchangeResult Debug redaction
    //
    // access_token is a bearer credential (RFC 9068 access token or OIDC ID
    // token when requested_token_type=id_token) and must never appear in
    // `{:?}` output (defense in depth — matches AwsTokenResult).
    // =========================================================================

    #[test]
    fn test_token_exchange_result_debug_redacts_access_token() {
        let result = TokenExchangeResult {
            access_token: "eyJhbGciOiJFUzI1NiJ9.exchange-secret-token".into(),
            issued_token_type: TokenType::AccessToken.as_urn().to_string(),
            token_type: "Bearer".to_string(),
            expires_in: 3600,
            scope: Some(ScopeSet::parse("openid")),
            authorization_details: None,
        };
        let debug = format!("{result:?}");
        assert!(debug.contains("[REDACTED]"), "{debug}");
        assert!(!debug.contains("exchange-secret-token"), "{debug}");
        // Non-sensitive fields remain visible.
        assert!(debug.contains("Bearer"), "{debug}");
        assert!(debug.contains("3600"), "{debug}");
        assert!(debug.contains("TokenExchangeResult"), "{debug}");
    }

    // ========================================================================
    // issue_id_token — arrival anchoring
    //
    // Commit addbaecd threaded `arrival` into the audit record's `expires_at`
    // but left `OidcIdTokenClaimsBuilder::build` on `Timestamp::now()`. The
    // signed JWT's `exp` and the audit's `expires_at` were stamped from two
    // different clocks, so the row and the signed token could disagree on
    // one token's lifetime. The fix stamps both from a single arrival
    // instant; this test pins that contract by holding `arrival` fixed at a
    // deterministic past instant and asserting:
    //   * the ID token's `iat`/`exp` were stamped from `arrival`, not
    //     `Timestamp::now()` (which would have produced the wall clock at
    //     `iat`);
    //   * the audit's `expires_at` equals the ID token's `exp`.
    // ========================================================================

    /// Decode the middle segment of a JWT into a `serde_json::Value`. Used in
    /// tests to inspect claims without signature verification.
    fn decode_jwt_payload(token: &str) -> serde_json::Value {
        use base64::Engine;
        let mut parts = token.split('.');
        let _header = parts.next().expect("JWT header segment");
        let payload = parts.next().expect("JWT payload segment");
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .expect("base64 decode");
        serde_json::from_slice(&bytes).expect("JSON payload")
    }

    /// An OAuth client registered with `resource_uris`.
    async fn exchange_client(
        state: &AppState,
        user_id: &str,
        resource_uris: Vec<String>,
    ) -> OAuthClient {
        use crate::test_utils::{TestClientSpec, create_test_client};
        let created = create_test_client(
            &state.store,
            user_id,
            TestClientSpec {
                resource_uris,
                ..Default::default()
            },
        )
        .await;
        db::get_oauth_client_by_client_id(&state.store, &created.client_id)
            .await
            .expect("load client")
            .expect("client exists")
    }

    /// The live session of a command-line login by `user`, as an exchange
    /// would find it for the subject token.
    async fn command_line_subject(state: &AppState, user: &db::User) -> ValidatedSession {
        use crate::test_utils::{TestSessionSpec, create_test_session_with};

        let token = create_test_session_with(
            state,
            TestSessionSpec {
                user_id: &user.id,
                email: &user.email,
                ..Default::default()
            },
        )
        .await;
        ValidatedSession::lookup(
            state,
            &hash_token(&token),
            ArrivalTime::for_test_second(1_700_000_000),
        )
        .await
        .expect("session lookup")
        .expect("session is live")
    }

    /// An ID-token exchange with no `audience` defaults `aud` to the issuer,
    /// and a client that registered `resource_uris` must list it: omitting the
    /// parameter cannot step around the allowlist the request would face if it
    /// named the issuer.
    #[tokio::test]
    async fn test_issue_id_token_default_audience_respects_resource_allowlist() {
        use crate::test_utils::{create_test_user, test_app_state};

        let state = test_app_state().await;
        let user = create_test_user(&state.store, "id-token-allowlist@example.com").await;
        let issuer = super::super::org_keys::org_issuer_or_base(&state.config(), None)
            .expect("issuer")
            .to_string();
        let restricted =
            exchange_client(&state, &user.id, vec!["https://rp.example.com".to_string()]).await;
        let issuer_listed = exchange_client(&state, &user.id, vec![issuer]).await;

        let client_info = ClientInfo::default();
        let subject = command_line_subject(&state, &user).await;
        let issue = |client| {
            issue_id_token(
                &state,
                IdTokenContext {
                    subject: subject.for_credentials().expect("credential session"),
                    email: &user.email,
                    subject_token_hash: "subject-token-hash-test",
                    audience: None,
                    expires_in: 60,
                    client,
                    client_info: &client_info,
                },
                ArrivalTime::for_test_second(1_700_000_000),
            )
        };

        let err = issue(&restricted)
            .await
            .expect_err("issuer is not registered");
        assert!(
            matches!(
                err,
                ServiceError::OAuth {
                    code: OAuthErrorCode::InvalidTarget,
                    ..
                }
            ),
            "{err:?}"
        );
        issue(&issuer_listed)
            .await
            .expect("a client that registered the issuer gets the default audience");
    }

    /// A request for an exchanged ID token is anchored on a single arrival
    /// instant: the JWT's `iat`/`exp` and the audit's `expires_at` all read
    /// that instant, so the row and the signed token cannot disagree about
    /// one token's lifetime.
    #[tokio::test]
    async fn test_issue_id_token_anchors_jwt_exp_and_audit_expires_at_on_arrival() {
        use crate::db::documents::oauth::TokenExchangeDoc;
        use crate::test_utils::{create_test_user, test_app_state};

        let state = test_app_state().await;
        let user = create_test_user(&state.store, "id-token-arrival@example.com").await;
        let client = exchange_client(&state, &user.id, vec![]).await;
        // Far below `DEFAULT_ID_TOKEN_EXPIRES_SECS` (600s) so the federation
        // ceiling in `issue_id_token` does not clamp `expires_in`.
        let expires_in = 60;
        let arrival_seconds: i64 = 1_700_000_000;
        let arrival = ArrivalTime::for_test_second(arrival_seconds);

        let subject = command_line_subject(&state, &user).await;
        let result = issue_id_token(
            &state,
            IdTokenContext {
                subject: subject.for_credentials().expect("credential session"),
                email: &user.email,
                subject_token_hash: "subject-token-hash-test",
                audience: None,
                expires_in,
                client: &client,
                client_info: &ClientInfo::default(),
            },
            arrival,
        )
        .await
        .expect("issue_id_token should succeed");

        // The reported `expires_in` must match the requested ceiling because
        // it is below the federation default.
        assert_eq!(
            result.expires_in, expires_in,
            "the response's expires_in must be the capped lifetime"
        );

        let id_token = result.access_token.expose_secret();
        let claims = decode_jwt_payload(id_token);
        let iat = claims
            .get("iat")
            .and_then(|v| v.as_i64())
            .expect("iat present");
        let exp = claims
            .get("exp")
            .and_then(|v| v.as_i64())
            .expect("exp present");

        // The JWT itself was stamped from `arrival`, not from `Timestamp::now()`.
        // Before the fix `iat` was the wall clock, ~1_700_000_000 seconds later
        // than this fixed-past arrival.
        assert_eq!(
            iat, arrival_seconds,
            "ID token iat must be stamped from `arrival`, not an ambient `Timestamp::now()`"
        );
        assert_eq!(
            exp,
            arrival_seconds + i64::try_from(expires_in).expect("expires_in fits in i64"),
            "ID token exp must be `arrival.as_second() + expires_in`"
        );

        // The audit row's `expires_at` must equal the signed JWT's `exp` — the
        // row records the same lifetime as the token it describes.
        let issued_token_hash = crypto::hash_token(id_token);
        let audit_rows = state
            .store
            .find_all::<TokenExchangeDoc>("subject_user_id", &user.id)
            .await
            .expect("query token_exchange by subject_user_id");
        let audit_row = audit_rows
            .into_iter()
            .find(|d| d.data.issued_token_hash == issued_token_hash)
            .expect("a token_exchange audit row for the issued token must exist");
        assert_eq!(
            audit_row.data.expires_at.as_second(),
            exp,
            "token_exchange audit row expires_at ({}) must equal the issued ID \
             token's JWT exp ({exp}) — the audit row records the same lifetime \
             as the signed token, both anchored on `arrival`",
            audit_row.data.expires_at.as_second(),
        );
    }
}
