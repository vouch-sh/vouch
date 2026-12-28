// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Which `vouch` CLIs may register and get tokens, by the proof they give that
//! they are genuine.
//!
//! When `VOUCH_REQUIRE_APP_ATTEST` is set, a macOS CLI attests to its client
//! key with Apple App Attest when it registers; the wire format is in
//! [`vouch_common::client_attestation`]. When it is not set, the server asks
//! for no attestation, because a Mac on a closed network cannot reach Apple.
//! Linux and Windows have no equivalent, so a CLI there registers without
//! proof. The operating system is what the CLI says it is, so the setting alone
//! keeps no imitation out: the `client_attestation` policy does, for an
//! organization that enables it.

use crate::AppState;
use crate::arrival::ArrivalTime;
use crate::config::ServerConfig;
use crate::crypto::generate_challenge;
use crate::crypto::jwt::JwtType;
use crate::crypto::validity::numeric_date;
use crate::db::{self, ClientKeys, OAuthClient};
use crate::error::{OAuthErrorCode, ServiceError};
use crate::services::oidc::grant_type::OAuthGrantType;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use vouch_common::client_attestation::{
    AttestationRequired, ClientAttestation, ERROR_ATTESTATION_REQUIRED, client_data_hash,
};
use vouch_common::encoding::Raw;
use vouch_common::fido2_types::{Challenge, StateToken};
use vouch_common::posture::OperatingSystem;

/// How long a CLI has to answer a challenge.
const CHALLENGE_LIFETIME: SignedDuration = SignedDuration::from_mins(5);

/// Claims of a [`JwtType::ClientAttestationChallenge`] token.
#[derive(Debug, Serialize, Deserialize)]
struct ChallengeClaims {
    /// Makes each challenge unique, so using one does not use up another
    /// issued in the same second.
    nonce: Challenge<Raw>,
    #[serde(with = "numeric_date")]
    iat: Timestamp,
    #[serde(with = "numeric_date")]
    exp: Timestamp,
}

/// A challenge whose attestation has been verified.
struct AnsweredChallenge {
    token: StateToken,
    expires_at: Timestamp,
}

impl db::ChallengeState for AnsweredChallenge {
    fn state_jwt(&self) -> &str {
        self.token.as_str()
    }

    fn expires_at(&self) -> Timestamp {
        self.expires_at
    }
}

/// What a registration request said about the software making it.
pub(super) struct AttestationRequest<'a> {
    pub(super) os: Option<OperatingSystem>,
    pub(super) attestation: Option<&'a ClientAttestation>,
    pub(super) grant_types: &'a [String],
    pub(super) auth_method: db::TokenEndpointAuthMethod,
    pub(super) keys: Option<&'a ClientKeys>,
}

/// The answer to an [`AttestationRequest`] that broke no rule.
pub(super) enum AttestationOutcome {
    /// The client may register. Holds the thumbprint of its key if it
    /// attested to one.
    Accepted(Option<String>),
    /// The client must register again with an attestation over this challenge.
    Required(AttestationRequired),
}

fn refused(description: impl Into<String>) -> ServiceError {
    ServiceError::oauth(OAuthErrorCode::InvalidClientMetadata, description.into())
}

/// Decide whether a registration may go ahead.
///
/// Consumes the challenge of a valid attestation, so this must be the last
/// check before the client is created.
///
/// # Errors
///
/// `invalid_client_metadata` if the attestation is not acceptable, or the
/// server requires one and a client that uses the fido2-assertion grant names
/// no operating system.
pub(super) async fn check_registration(
    state: &AppState,
    request: AttestationRequest<'_>,
    arrival: ArrivalTime,
) -> Result<AttestationOutcome, ServiceError> {
    let os = match request.os {
        Some(os) => os,
        None if request.attestation.is_some() => {
            return Err(refused("vouch_attestation requires vouch_os"));
        }
        None if state.config().require_app_attest && uses_fido2_grant(request.grant_types) => {
            return Err(refused("vouch_os is required; upgrade vouch and try again"));
        }
        None => return Ok(AttestationOutcome::Accepted(None)),
    };
    match (os, request.attestation) {
        (OperatingSystem::Linux | OperatingSystem::Windows, None) => {
            Ok(AttestationOutcome::Accepted(None))
        }
        (OperatingSystem::Linux | OperatingSystem::Windows, Some(_)) => Err(refused(format!(
            "vouch_attestation is not supported on {os}"
        ))),
        (OperatingSystem::MacOs, None | Some(ClientAttestation::Unavailable))
            if !state.config().require_app_attest =>
        {
            Ok(AttestationOutcome::Accepted(None))
        }
        (OperatingSystem::MacOs, None) => {
            // Checked before the challenge is issued, so the CLI does not
            // attest to keys that can never be accepted.
            client_key_thumbprint(&request)?;
            Ok(AttestationOutcome::Required(issue_challenge(state).await?))
        }
        (OperatingSystem::MacOs, Some(ClientAttestation::Unavailable)) => Err(refused(
            "this server only accepts the signed vouch release on macOS",
        )),
        (OperatingSystem::MacOs, Some(ClientAttestation::AppleAppAttest { challenge, object })) => {
            let jkt = client_key_thumbprint(&request)?;
            let claims: ChallengeClaims = state
                .state_signer
                .decode_state_token(
                    challenge.as_str(),
                    JwtType::ClientAttestationChallenge,
                    arrival.timestamp(),
                )
                .await
                .map_err(|e| refused(format!("invalid or expired attestation challenge: {e}")))?;
            state
                .app_attest_trust
                .verify(
                    object.as_bytes(),
                    &client_data_hash(challenge, &jkt),
                    arrival.timestamp(),
                )
                .map_err(|e| {
                    tracing::warn!(target: "security", "Client attestation refused: {e}");
                    refused(format!("vouch_attestation was refused: {e}"))
                })?;
            let answered = AnsweredChallenge {
                token: challenge.clone(),
                expires_at: claims.exp,
            };
            match db::try_consume_challenge_state(&state.store, &answered).await {
                Ok(_claim) => Ok(AttestationOutcome::Accepted(Some(jkt))),
                Err(db::ClaimError::AlreadyConsumed) => {
                    Err(refused("attestation challenge has already been used"))
                }
                Err(e) => Err(ServiceError::Internal(format!(
                    "Failed to consume attestation challenge: {e}"
                ))),
            }
        }
    }
}

/// On a server that requires App Attest, refuse a registered client that
/// [`check_registration`] would not accept today: one registered by a `vouch`
/// too old to name its operating system, or a macOS one whose current key is not
/// attested.
///
/// `vouch login` registers again when it gets this error, so genuine clients
/// recover after an operator turns the requirement on.
///
/// # Errors
///
/// `unauthorized_client`.
pub(crate) fn check_registered(
    client: &OAuthClient,
    config: &ServerConfig,
) -> Result<(), ServiceError> {
    let refused = |description| {
        Err(ServiceError::oauth(
            OAuthErrorCode::UnauthorizedClient,
            description,
        ))
    };
    if !config.require_app_attest {
        return Ok(());
    }
    match client.os {
        None if uses_fido2_grant(client.grant_types.as_deref().unwrap_or_default()) => {
            refused("This version of vouch is too old. Upgrade it, then run: vouch login")
        }
        Some(OperatingSystem::MacOs) if !client.is_attested() => refused(
            "This server only accepts the signed vouch release on macOS. \
                 Install it, then run: vouch login",
        ),
        None | Some(_) => Ok(()),
    }
}

fn uses_fido2_grant(grant_types: &[String]) -> bool {
    grant_types
        .iter()
        .any(|grant| grant == OAuthGrantType::Fido2Assertion.as_str())
}

/// The thumbprint of the one key a macOS client registers.
///
/// The client must authenticate with that key. Otherwise an attestation could
/// name a key its sender does not hold, and vouch for a client that uses a
/// secret.
fn client_key_thumbprint(request: &AttestationRequest<'_>) -> Result<String, ServiceError> {
    if request.auth_method != db::TokenEndpointAuthMethod::PrivateKeyJwt {
        return Err(refused("a macOS client must use private_key_jwt"));
    }
    request
        .keys
        .and_then(ClientKeys::inline)
        .and_then(|jwks| match jwks.keys.as_slice() {
            [key] => key.thumbprint(),
            _ => None,
        })
        .ok_or_else(|| refused("a macOS client must register exactly one key, in jwks"))
}

#[expect(
    clippy::disallowed_methods,
    reason = "mints the attestation challenge's expiry"
)]
async fn issue_challenge(state: &AppState) -> Result<AttestationRequired, ServiceError> {
    let failed =
        |e: String| ServiceError::Internal(format!("Failed to create attestation challenge: {e}"));
    let iat = numeric_date::whole_second(Timestamp::now());
    let claims = ChallengeClaims {
        nonce: generate_challenge()
            .map_err(|e| failed(e.to_string()))?
            .into(),
        iat,
        exp: iat
            .checked_add(CHALLENGE_LIFETIME)
            .map_err(|e| failed(e.to_string()))?,
    };
    let token = state
        .state_signer
        .encode_state_token(&claims, JwtType::ClientAttestationChallenge)
        .await
        .map_err(|e| failed(e.to_string()))?;
    Ok(AttestationRequired {
        error: ERROR_ATTESTATION_REQUIRED.to_string(),
        error_description: "Register again with a vouch_attestation over \
                            vouch_attestation_challenge"
            .to_string(),
        vouch_attestation_challenge: token.into(),
    })
}
