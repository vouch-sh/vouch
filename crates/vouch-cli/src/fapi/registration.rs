// SPDX-License-Identifier: Apache-2.0 OR MIT
//! RFC 7591 Dynamic Client Registration for FAPI 2.0 clients.
//!
//! The CLI can register itself as a FAPI 2.0 confidential client either:
//! - Before enrollment (open registration — no auth token required), or
//! - After enrollment (with a Bearer token from the device code flow).
//!
//! The server accepts `POST /oauth/register` without authentication when
//! open registration is enabled (FAPI 2.0 open registration mode).

use crate::{tr, tr_args};
use anyhow::{Context, Result};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};

#[cfg(target_os = "macos")]
use super::app_attest;
use super::key::ClientKey;
use crate::server_url::ServerUrl;
#[cfg(target_os = "macos")]
use vouch_agent::code_signature;
use vouch_common::client_attestation::{
    AttestationRequired, ClientAttestation, ERROR_ATTESTATION_REQUIRED, client_data_hash,
};
use vouch_common::encoding::ConvertEncoding;
use vouch_common::fido2_types::AttestationObject;
use vouch_common::posture::OperatingSystem;
use vouch_common::protocol;

/// RFC 7591 client registration request body.
///
/// Only the fields needed for a FAPI 2.0 CLI client are included here.
/// Per RFC 7591 Section 2, the server ignores fields it does not understand.
#[derive(Debug, Serialize)]
struct RegistrationRequest {
    /// Authentication method — always `private_key_jwt` for FAPI 2.0.
    token_endpoint_auth_method: &'static str,
    /// Grant types this client will use.
    grant_types: Vec<&'static str>,
    /// Response types — `code` for authorization code flow.
    response_types: Vec<&'static str>,
    /// Whether access tokens must be DPoP-bound — true for FAPI 2.0.
    dpop_bound_access_tokens: bool,
    /// Client's public key set (inline JWKS).
    jwks: serde_json::Value,
    /// Human-readable client name.
    client_name: String,
    /// Unique identifier for the Vouch CLI software.
    software_id: &'static str,
    /// Version of the Vouch CLI.
    software_version: String,
    /// Operating system this build is for.
    vouch_platform: OperatingSystem,
    /// Proof that this is a genuine `vouch` build. See
    /// [`vouch_common::client_attestation`].
    #[serde(skip_serializing_if = "Option::is_none")]
    vouch_attestation: Option<ClientAttestation>,
}

/// RFC 7591 client registration response.
///
/// Contains the server-assigned `client_id` and the RFC 7592
/// `registration_access_token` for future management operations.
#[derive(Deserialize)]
struct RegistrationResponse {
    /// Server-assigned client identifier.
    client_id: String,
    /// Token for managing the registration (RFC 7592).
    #[serde(default)]
    registration_access_token: Option<secrecy::SecretString>,
    /// URI for reading/updating/deleting the registration (RFC 7592).
    #[serde(default)]
    registration_client_uri: Option<String>,
}

// Custom Debug that redacts registration_access_token to prevent accidental
// log exposure of the RFC 7592 management credential.
impl std::fmt::Debug for RegistrationResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistrationResponse")
            .field("client_id", &self.client_id)
            .field("registration_access_token", &"[REDACTED]")
            .field("registration_client_uri", &self.registration_client_uri)
            .finish()
    }
}

/// Grant types the FAPI CLI client declares during RFC 7591 registration.
///
/// The CLI authenticates as this single registered client for every grant it
/// exercises, so the server's RFC 6749 §5.2 `unauthorized_client` gate —
/// `OAuthClient::is_authorized_for_grant` (`vouch-server/src/db/oauth.rs`),
/// which reads the stored `grant_types` at request time — requires each one
/// to be listed here:
/// - [`protocol::GRANT_TYPE_DEVICE_CODE`] — `vouch login` device authorization.
/// - [`protocol::GRANT_TYPE_FIDO2_ASSERTION`] — `vouch login` step-up to
///   hardware verification.
/// - [`protocol::GRANT_TYPE_TOKEN_EXCHANGE`] — Workload Identity Federation
///   credential commands (`vouch credential openai|anthropic`) mint a
///   Vouch-issued ID-token assertion via RFC 8693 token exchange.
///
/// Omitting a grant the CLI uses makes the server reject that grant's requests
/// with `unauthorized_client`; commit `45b8de2d` added the
/// token-exchange gate that first exposed the missing `token-exchange` entry.
const REGISTERED_GRANT_TYPES: &[&str] = &[
    protocol::GRANT_TYPE_DEVICE_CODE,
    protocol::GRANT_TYPE_FIDO2_ASSERTION,
    protocol::GRANT_TYPE_TOKEN_EXCHANGE,
];

/// Register this CLI installation as a FAPI 2.0 client.
///
/// Calls `POST /oauth/register` with the generated ES256 public key.
/// When `token` is `Some`, the request includes an `Authorization: Bearer`
/// header (post-enrollment registration). When `token` is `None`, the
/// request is sent without authentication (open registration, pre-enrollment).
///
/// This is intended to be called once during enrollment. If registration
/// fails, the caller should warn the user but NOT fail the enrollment
/// (registration is an enhancement, not a requirement for basic operation).
///
/// # Arguments
///
/// * `http_client` - The raw reqwest client for making the HTTP request.
/// * `base_url` - The validated server base URL (e.g., `https://us.vouch.sh`).
/// * `token` - Optional Bearer token. Pass `None` for open registration.
/// * `key` - The generated ES256 client key.
///
/// # Errors
///
/// Returns an error if the registration request fails or the response
/// cannot be parsed.
pub async fn register_fapi_client(
    http_client: &reqwest::Client,
    base_url: &ServerUrl,
    token: Option<&str>,
    key: &ClientKey,
) -> Result<RegistrationResult> {
    register_with(
        http_client,
        base_url,
        token,
        key,
        declined_attestation(),
        attest,
    )
    .await
}

/// [`register_fapi_client`], sending `attestation` up front if there is one and
/// otherwise answering the server's challenge with `attest`.
async fn register_with(
    http_client: &reqwest::Client,
    base_url: &ServerUrl,
    token: Option<&str>,
    key: &ClientKey,
    attestation: Option<ClientAttestation>,
    attest: impl AsyncFnOnce([u8; 32]) -> Result<Vec<u8>>,
) -> Result<RegistrationResult> {
    let public_jwk = key
        .public_jwk()
        .context(tr!("err-failed-export-public-key-registration"))?;

    // Build JWKS with a single key (RFC 7517)
    let jwks = serde_json::json!({
        "keys": [public_jwk]
    });

    // Build a descriptive client name: vouch-cli/<hostname>
    let hostname = gethostname::gethostname()
        .to_str()
        .unwrap_or("unknown")
        .to_string();

    let mut request = RegistrationRequest {
        token_endpoint_auth_method: "private_key_jwt",
        grant_types: REGISTERED_GRANT_TYPES.to_vec(),
        response_types: vec![],
        dpop_bound_access_tokens: true,
        jwks,
        client_name: format!("vouch-cli/{hostname}"),
        software_id: "vouch-cli",
        software_version: env!("CARGO_PKG_VERSION").to_string(),
        vouch_platform: OperatingSystem::from_env(),
        vouch_attestation: attestation,
    };

    let mut response = send_registration(http_client, base_url, token, &request).await?;
    let mut status = response.status();
    if status == StatusCode::BAD_REQUEST && request.vouch_attestation.is_none() {
        let body = response.text().await.unwrap_or_default();
        let Some(required) = attestation_required(&body) else {
            anyhow::bail!(tr_args!(
                "err-client-registration-failed-http",
                status = status.to_string(),
                body = body
            ));
        };
        let challenge = required.vouch_attestation_challenge;
        let hash = client_data_hash(&challenge, key.kid());
        let object = attest(hash).await.context(tr!("err-failed-attest"))?;
        request.vouch_attestation = Some(ClientAttestation::AppleAppAttest {
            challenge,
            object: AttestationObject::from_raw(object).to_base64url(),
        });
        response = send_registration(http_client, base_url, token, &request).await?;
        status = response.status();
    }
    if !status.is_success() {
        let body = response.text().await.unwrap_or_default();
        anyhow::bail!(tr_args!(
            "err-client-registration-failed-http",
            status = status.to_string(),
            body = body
        ));
    }

    let reg_response: RegistrationResponse = response
        .json()
        .await
        .context(tr!("err-failed-parse-registration-response"))?;

    tracing::info!(
        "Registered as FAPI 2.0 client: client_id={}",
        reg_response.client_id
    );

    Ok(RegistrationResult {
        client_id: reg_response.client_id,
        registration_access_token: reg_response.registration_access_token,
        registration_client_uri: reg_response.registration_client_uri,
        dpop_key_id: key.kid().to_string(),
        platform: request.vouch_platform,
    })
}

/// Send `request`, with Bearer auth only when a token is provided.
async fn send_registration(
    http_client: &reqwest::Client,
    base_url: &ServerUrl,
    token: Option<&str>,
    request: &RegistrationRequest,
) -> Result<reqwest::Response> {
    let mut builder = http_client
        .post(format!("{}/oauth/register", base_url.as_str()))
        .json(request);
    if let Some(t) = token {
        builder = builder.bearer_auth(t);
    }
    builder
        .send()
        .await
        .context(tr!("err-failed-send-registration-request"))
}

/// The challenge in a registration error that asks for an attestation.
fn attestation_required(body: &str) -> Option<AttestationRequired> {
    serde_json::from_str::<AttestationRequired>(body)
        .ok()
        .filter(|required| required.error == ERROR_ATTESTATION_REQUIRED)
}

/// What a build that cannot attest says so with, up front. Apple attests only
/// to a build signed with Vouch's Developer ID, so a macOS source build is the
/// one that has to.
fn declined_attestation() -> Option<ClientAttestation> {
    #[cfg(target_os = "macos")]
    if !code_signature::self_is_release_build(code_signature::VOUCH_CLI) {
        return Some(ClientAttestation::Unavailable);
    }
    None
}

/// Attest to `client_data_hash` with Apple App Attest.
#[cfg(target_os = "macos")]
async fn attest(client_data_hash: [u8; 32]) -> Result<Vec<u8>> {
    tokio::task::spawn_blocking(move || app_attest::attest(&client_data_hash)).await?
}

/// Only macOS has an attestation, and the server asks no other platform.
#[cfg(not(target_os = "macos"))]
async fn attest(_client_data_hash: [u8; 32]) -> Result<Vec<u8>> {
    anyhow::bail!(tr!("err-app-attest-unsupported"))
}

/// Check whether a dynamic client registration is still active (RFC 7592).
///
/// Calls `GET {registration_client_uri}` with the registration access
/// token as a Bearer credential. Returns:
/// - `Ok(true)` if the server confirms the client is active (HTTP 200).
/// - `Ok(false)` if the server rejects the request (401, 404, etc.).
/// - `Err` on transport/network errors (server unreachable).
///
/// Callers should re-register on `Ok(false)` and gracefully degrade on
/// `Err` (the subsequent login will fail with a clearer message anyway).
///
/// `registration_client_uri` came from the server's registration response
/// and was stored in config; the token is sent to it only when it lies on
/// `server`. Any other URI is reported as not registered, which makes the
/// caller register again instead of sending the token elsewhere.
pub async fn is_client_registered(
    http_client: &reqwest::Client,
    server: &ServerUrl,
    registration_client_uri: &str,
    registration_access_token: &str,
) -> Result<bool, reqwest::Error> {
    if !server.contains(registration_client_uri) {
        return Ok(false);
    }
    let response = http_client
        .get(registration_client_uri)
        .bearer_auth(registration_access_token)
        .send()
        .await?;

    Ok(response.status().is_success())
}

/// Registration result containing the fields to save.
pub struct RegistrationResult {
    /// Server-assigned client identifier.
    pub client_id: String,
    /// Token for managing the registration (RFC 7592).
    pub registration_access_token: Option<secrecy::SecretString>,
    /// URI for reading/updating/deleting the registration (RFC 7592).
    pub registration_client_uri: Option<String>,
    /// Key ID of the DPoP key used for registration.
    pub dpop_key_id: String,
    /// Operating system the client registered with.
    pub platform: OperatingSystem,
}

// Custom Debug that redacts registration_access_token to prevent accidental
// log exposure of the RFC 7592 management credential.
impl std::fmt::Debug for RegistrationResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistrationResult")
            .field("client_id", &self.client_id)
            .field("registration_access_token", &"[REDACTED]")
            .field("registration_client_uri", &self.registration_client_uri)
            .field("dpop_key_id", &self.dpop_key_id)
            .field("platform", &self.platform)
            .finish()
    }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    clippy::unreachable,
    reason = "test code: panics are failures"
)]
mod tests {
    use super::*;

    /// The registration access token goes only to a `registration_client_uri`
    /// on the validated server. A URI elsewhere (for example, one edited into
    /// config) is reported as not registered before any request is sent, so
    /// the caller registers again instead of leaking the token. The port is
    /// closed, so reaching the network would yield `Err`, not `Ok(false)`.
    #[tokio::test]
    async fn is_client_registered_does_not_send_the_token_off_server() {
        let server =
            ServerUrl::parse("https://vouch.example.com", false).expect("valid server URL");
        let result = is_client_registered(
            &reqwest::Client::new(),
            &server,
            "https://127.0.0.1:9/oauth/register/abc",
            "registration-access-token",
        )
        .await;
        assert!(matches!(result, Ok(false)), "got {result:?}");
    }

    /// The CLI authenticates as a single registered FAPI client for every
    /// grant it exercises, so the server's RFC 6749 §5.2 `unauthorized_client`
    /// gate — `OAuthClient::is_authorized_for_grant`, which reads the stored
    /// `grant_types` at request time — requires each one to be listed in
    /// [`REGISTERED_GRANT_TYPES`]. Omitting one makes the server reject that
    /// grant's requests with `unauthorized_client`. Commit `45b8de2d`
    /// added the token-exchange gate that first exposed a missing
    /// `token-exchange` entry, breaking the WIF credential commands
    /// (`vouch credential openai|anthropic`). This pins the full contract so
    /// the omission cannot silently recur.
    #[test]
    fn registered_grant_types_declare_every_grant_the_cli_uses() {
        assert!(
            REGISTERED_GRANT_TYPES.contains(&protocol::GRANT_TYPE_DEVICE_CODE),
            "device_code grant is used by `vouch login`"
        );
        assert!(
            REGISTERED_GRANT_TYPES.contains(&protocol::GRANT_TYPE_FIDO2_ASSERTION),
            "fido2-assertion grant is used by `vouch login` step-up"
        );
        assert!(
            REGISTERED_GRANT_TYPES.contains(&protocol::GRANT_TYPE_TOKEN_EXCHANGE),
            "token-exchange grant is used by WIF credential commands \
             (`vouch credential openai|anthropic`)"
        );
    }

    async fn respond(server: &wiremock::MockServer, status: u16, body: serde_json::Value) {
        wiremock::Mock::given(wiremock::matchers::path("/oauth/register"))
            .respond_with(wiremock::ResponseTemplate::new(status).set_body_json(body))
            .up_to_n_times(1)
            .expect(1)
            .mount(server)
            .await;
    }

    fn challenge() -> serde_json::Value {
        serde_json::json!({
            "error": "vouch_attestation_required",
            "error_description": "Register again",
            "vouch_attestation_challenge": "a-challenge",
        })
    }

    /// Register against `server` with a fake attestation, as a build that has
    /// not declined to attest. Returns the result and the bodies sent.
    async fn register(
        server: &wiremock::MockServer,
        key: &ClientKey,
    ) -> (Result<RegistrationResult>, Vec<serde_json::Value>) {
        let base_url = ServerUrl::parse(&server.uri(), true).expect("valid server URL");
        let result = register_with(
            &reqwest::Client::new(),
            &base_url,
            None,
            key,
            None,
            async |hash| Ok(hash.to_vec()),
        )
        .await;
        let requests = server.received_requests().await.expect("recorded requests");
        let mut bodies = Vec::new();
        for request in requests {
            bodies.push(request.body_json().expect("JSON body"));
        }
        (result, bodies)
    }

    #[tokio::test]
    async fn answers_an_attestation_challenge() {
        let server = wiremock::MockServer::start().await;
        respond(&server, 400, challenge()).await;
        respond(&server, 201, serde_json::json!({ "client_id": "abc" })).await;
        let key = ClientKey::generate().expect("generate key");

        let (result, bodies) = register(&server, &key).await;
        assert_eq!(result.expect("registered").client_id, "abc");

        let [first, second] = bodies.as_slice() else {
            unreachable!("two requests, got {bodies:?}")
        };
        let platform = OperatingSystem::from_env();
        assert_eq!(first["vouch_platform"], platform.as_str());
        assert!(first.get("vouch_attestation").is_none());
        assert_eq!(second["vouch_platform"], platform.as_str());
        assert_eq!(second["jwks"], first["jwks"]);
        let hash = client_data_hash(&"a-challenge".to_string().into(), key.kid());
        let expected = ClientAttestation::AppleAppAttest {
            challenge: "a-challenge".to_string().into(),
            object: AttestationObject::from_raw(hash.to_vec()).to_base64url(),
        };
        assert_eq!(
            second["vouch_attestation"],
            serde_json::to_value(expected).expect("serialize")
        );
    }

    #[tokio::test]
    async fn does_not_retry_after_a_refused_attestation() {
        let server = wiremock::MockServer::start().await;
        respond(&server, 400, challenge()).await;
        respond(&server, 400, challenge()).await;
        let key = ClientKey::generate().expect("generate key");

        let (result, bodies) = register(&server, &key).await;
        assert!(result.is_err());
        assert_eq!(bodies.len(), 2);
    }

    #[tokio::test]
    async fn does_not_attest_after_another_error() {
        let server = wiremock::MockServer::start().await;
        let error = serde_json::json!({ "error": "invalid_client_metadata" });
        respond(&server, 400, error).await;
        let key = ClientKey::generate().expect("generate key");

        let (result, bodies) = register(&server, &key).await;
        let message = result.expect_err("refused").to_string();
        assert!(message.contains("invalid_client_metadata"), "{message}");
        assert_eq!(bodies.len(), 1);
    }
}
