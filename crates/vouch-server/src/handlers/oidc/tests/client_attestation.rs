// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Client attestation: registering a `vouch` CLI at `/oauth/register`, and
//! refusing clients that do not meet the rules at the endpoints they log in
//! with.

use super::helpers::*;
use crate::crypto::jwt::JwtType;
use jiff::Timestamp;
use vouch_common::client_attestation::client_data_hash;
use vouch_common::posture::OperatingSystem;

const FIDO2_GRANT: &str = "urn:ietf:params:oauth:grant-type:fido2-assertion";

/// A CLI installation: its key, and the server it talks to.
struct Cli {
    app: axum::Router,
    state: std::sync::Arc<crate::AppState>,
    pkcs8: Vec<u8>,
    jwk: serde_json::Value,
}

/// The parts of a response the tests look at.
type Response = (StatusCode, serde_json::Value);

impl Cli {
    /// A CLI talking to a server that requires App Attest.
    async fn new() -> Self {
        let (app, state) = test_app().await;
        let (pkcs8, jwk) = generate_es256_signing_key();
        let cli = Self {
            app,
            state,
            pkcs8,
            jwk,
        };
        cli.require_app_attest(true);
        cli
    }

    fn require_app_attest(&self, required: bool) {
        let mut config = (**self.state.config()).clone();
        config.require_app_attest = required;
        self.state.config.store(std::sync::Arc::new(config));
    }

    /// The members every CLI sends, plus `extra`.
    fn metadata(&self, extra: &serde_json::Value) -> serde_json::Value {
        let mut body = serde_json::json!({
            "token_endpoint_auth_method": "private_key_jwt",
            "grant_types": [FIDO2_GRANT],
            "response_types": [],
            "jwks": { "keys": [self.jwk] },
        });
        let members = body.as_object_mut().expect("object");
        members.extend(extra.as_object().expect("object").clone());
        body
    }

    async fn register(&self, extra: serde_json::Value) -> Response {
        let body = self.metadata(&extra).to_string();
        let (status, body) = http_post_json(&self.app, "/oauth/register", &body, &[]).await;
        (status, serde_json::from_str(&body).expect("valid JSON"))
    }

    /// Register as macOS without an attestation, for the challenge.
    async fn challenge(&self) -> String {
        let (status, body) = self
            .register(serde_json::json!({ "vouch_platform": "macos" }))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], "vouch_attestation_required");
        body["vouch_attestation_challenge"]
            .as_str()
            .expect("challenge")
            .to_string()
    }

    fn jkt(&self) -> String {
        serde_json::from_value::<db::JwkEntry>(self.jwk.clone())
            .expect("parse JWK")
            .thumbprint()
            .expect("thumbprint")
    }

    /// Register as macOS with an attestation over `challenge` and `jkt`.
    async fn attest(&self, challenge: &str, jkt: &str, spec: TestAppAttestSpec) -> Response {
        let hash = client_data_hash(&challenge.to_string().into(), jkt);
        let object = URL_SAFE_NO_PAD.encode(test_app_attest_ca().attest(&hash, spec));
        self.register(serde_json::json!({
            "vouch_platform": "macos",
            "vouch_attestation": {
                "format": "apple-appattest", "challenge": challenge, "object": object,
            },
        }))
        .await
    }

    /// Start a login, the first request a registered client makes.
    async fn log_in(&self, client_id: &str) -> Response {
        let assertion = build_client_assertion(
            client_id,
            "https://test.example.com/oauth/token",
            &self.pkcs8,
            None,
        );
        let body = format!(
            "client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer\
             &client_assertion={assertion}"
        );
        let (status, body) = http_post_form(&self.app, "/oauth/fido2/challenge", &body, &[]).await;
        (status, serde_json::from_str(&body).expect("valid JSON"))
    }

    async fn stored_client(&self, client_id: &str) -> db::OAuthClient {
        db::get_oauth_client_by_client_id(&self.state.store, client_id)
            .await
            .expect("query client")
            .expect("client exists")
    }
}

fn client_id(body: &serde_json::Value) -> &str {
    body["client_id"].as_str().expect("client_id")
}

fn assert_refused((status, body): &Response, description: &str) {
    assert_eq!(*status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_client_metadata", "{body}");
    let actual = body["error_description"].as_str().unwrap_or_default();
    assert!(actual.contains(description), "{body}");
}

#[tokio::test]
async fn attested_mac_registers_and_logs_in() {
    let cli = Cli::new().await;
    let challenge = cli.challenge().await;
    let (status, body) = cli
        .attest(&challenge, &cli.jkt(), TestAppAttestSpec::default())
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["vouch_platform"], "macos");
    assert!(body.get("vouch_attestation").is_none());
    assert!(cli.stored_client(client_id(&body)).await.is_attested());

    let (status, login) = cli.log_in(client_id(&body)).await;
    assert_eq!(status, StatusCode::OK, "{login}");

    let events = cli
        .state
        .audit
        .query_events(&db::AuditEventFilter {
            event_types: Some(vec!["oauth_client_registered".to_string()]),
            ..Default::default()
        })
        .await
        .expect("query audit events");
    assert_eq!(events.len(), 1);
    assert!(
        events[0].data.contains("platform: macos; attested: true"),
        "{}",
        events[0].data
    );
}

// RFC 7591 §3.2.2: a registration error is an HTTP 400 whose JSON body carries
// `error` and `error_description`.
#[tokio::test]
async fn challenge_response_is_a_registration_error() {
    let cli = Cli::new().await;
    let body = cli.metadata(&serde_json::json!({ "vouch_platform": "macos" }));
    let response = http_request_full(
        &cli.app,
        "POST",
        "/oauth/register",
        Some(body.to_string()),
        &[("Content-Type", "application/json")],
    )
    .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    let cache_control = response.headers.get("cache-control").expect("header");
    assert!(cache_control.to_str().expect("ASCII").contains("no-store"));
    let body: serde_json::Value = serde_json::from_str(&response.body).expect("valid JSON");
    assert_eq!(body["error"], "vouch_attestation_required");
    assert!(body["error_description"].is_string());
}

#[tokio::test]
async fn linux_and_windows_register_in_one_request() {
    for platform in ["linux", "windows"] {
        let cli = Cli::new().await;
        let (status, body) = cli
            .register(serde_json::json!({ "vouch_platform": platform }))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert!(!cli.stored_client(client_id(&body)).await.is_attested());
        let (status, login) = cli.log_in(client_id(&body)).await;
        assert_eq!(status, StatusCode::OK, "{login}");
    }
}

#[tokio::test]
async fn cli_that_names_no_platform_is_refused() {
    let cli = Cli::new().await;
    let refused = cli.register(serde_json::json!({})).await;
    assert_refused(&refused, "vouch_platform is required");

    let attestation = serde_json::json!({ "vouch_attestation": { "format": "none" } });
    assert_refused(&cli.register(attestation).await, "requires vouch_platform");
}

#[tokio::test]
async fn other_clients_need_no_platform() {
    let cli = Cli::new().await;
    let (status, body) = cli
        .register(serde_json::json!({ "grant_types": ["client_credentials"] }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(body.get("vouch_platform").is_none());
}

#[tokio::test]
async fn nothing_is_asked_of_vouch_unless_the_server_requires_app_attest() {
    let older_vouch = serde_json::json!({});
    let signed = serde_json::json!({ "vouch_platform": "macos" });
    let unsigned = serde_json::json!({
        "vouch_platform": "macos", "vouch_attestation": { "format": "none" },
    });
    let cli = Cli::new().await;
    assert_refused(
        &cli.register(unsigned.clone()).await,
        "only accepts the signed vouch release",
    );

    for request in [older_vouch, signed, unsigned] {
        let cli = Cli::new().await;
        cli.require_app_attest(false);
        let (status, body) = cli.register(request).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert!(!cli.stored_client(client_id(&body)).await.is_attested());
        let (status, login) = cli.log_in(client_id(&body)).await;
        assert_eq!(status, StatusCode::OK, "{login}");

        // Turning the requirement on applies to clients already registered.
        cli.require_app_attest(true);
        let (status, login) = cli.log_in(client_id(&body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{login}");
        assert_eq!(login["error"], "unauthorized_client");
    }
}

#[tokio::test]
async fn attestation_from_another_platform_is_refused() {
    let cli = Cli::new().await;
    let refused = cli
        .register(serde_json::json!({
            "vouch_platform": "linux", "vouch_attestation": { "format": "none" },
        }))
        .await;
    assert_refused(&refused, "not supported on linux");
}

#[tokio::test]
async fn attestation_that_fails_verification_is_refused() {
    let cli = Cli::new().await;
    let challenge = cli.challenge().await;
    let spec = TestAppAttestSpec {
        category: Some(8_u32.to_le_bytes()),
        ..Default::default()
    };
    let refused = cli.attest(&challenge, &cli.jkt(), spec).await;
    assert_refused(&refused, "vouch_attestation was refused");

    // A refused attestation does not use up the challenge.
    let (status, body) = cli
        .attest(&challenge, &cli.jkt(), TestAppAttestSpec::default())
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn attestation_for_another_key_is_refused() {
    let cli = Cli::new().await;
    let challenge = cli.challenge().await;
    let refused = cli
        .attest(&challenge, "another-key", TestAppAttestSpec::default())
        .await;
    assert_refused(&refused, "does not match the challenge and client key");
}

#[tokio::test]
async fn challenge_is_accepted_once() {
    let cli = Cli::new().await;
    let challenge = cli.challenge().await;
    let (status, body) = cli
        .attest(&challenge, &cli.jkt(), TestAppAttestSpec::default())
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let refused = cli
        .attest(&challenge, &cli.jkt(), TestAppAttestSpec::default())
        .await;
    assert_refused(&refused, "already been used");
}

#[tokio::test]
async fn challenge_must_be_one_this_server_issued_and_unexpired() {
    let cli = Cli::new().await;
    let now = Timestamp::now().as_second();
    let claims = serde_json::json!({ "nonce": "AAAA", "iat": now - 600, "exp": now - 300 });
    let mint = async |jwt_type| {
        cli.state
            .state_signer
            .encode_state_token(&claims, jwt_type)
            .await
            .expect("encode state token")
    };
    let expired = mint(JwtType::ClientAttestationChallenge).await;
    let other_type = mint(JwtType::Fido2ChallengeState).await;
    for challenge in ["not-a-token", &expired, &other_type] {
        let refused = cli
            .attest(challenge, &cli.jkt(), TestAppAttestSpec::default())
            .await;
        assert_refused(&refused, "invalid or expired attestation challenge");
    }
}

#[tokio::test]
async fn mac_must_register_exactly_one_inline_key() {
    let cli = Cli::new().await;
    let (_, other) = generate_es256_signing_key();
    let two_keys = cli
        .register(serde_json::json!({
            "vouch_platform": "macos", "jwks": { "keys": [cli.jwk, other] },
        }))
        .await;
    assert_refused(&two_keys, "exactly one key");
}

/// Send an RFC 7592 update restating the registration, with `extra` changes.
async fn update(cli: &Cli, registered: &serde_json::Value, extra: serde_json::Value) -> Response {
    let mut body = registered.clone();
    let members = body.as_object_mut().expect("object");
    members.remove("registration_access_token");
    members.extend(extra.as_object().expect("object").clone());
    let auth = format!(
        "Bearer {}",
        registered["registration_access_token"]
            .as_str()
            .expect("registration access token")
    );
    let uri = format!("/oauth/register/{}", client_id(registered));
    let headers = [("Authorization", auth.as_str())];
    let (status, body) = http_put_json(&cli.app, &uri, &body.to_string(), &headers).await;
    (status, serde_json::from_str(&body).expect("valid JSON"))
}

#[tokio::test]
async fn changing_the_client_key_ends_the_attestation() {
    let mut cli = Cli::new().await;
    let challenge = cli.challenge().await;
    let (_, registered) = cli
        .attest(&challenge, &cli.jkt(), TestAppAttestSpec::default())
        .await;

    let (pkcs8, jwk) = generate_es256_signing_key();
    let change = serde_json::json!({ "jwks": { "keys": [jwk] } });
    let (status, body) = update(&cli, &registered, change).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!cli.stored_client(client_id(&body)).await.is_attested());

    cli.pkcs8 = pkcs8;
    let (status, login) = cli.log_in(client_id(&body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{login}");
    assert_eq!(login["error"], "unauthorized_client");
}

#[tokio::test]
async fn platform_and_attestation_cannot_be_updated() {
    let cli = Cli::new().await;
    let (_, registered) = cli
        .register(serde_json::json!({ "vouch_platform": "linux" }))
        .await;

    let change = serde_json::json!({ "vouch_platform": "windows" });
    assert_refused(&update(&cli, &registered, change).await, "vouch_platform");
    let change = serde_json::json!({ "vouch_attestation": { "format": "none" } });
    assert_refused(
        &update(&cli, &registered, change).await,
        "only accepted when registering",
    );
}

/// Clients already in the database are held to the same rules.
#[tokio::test]
async fn stored_clients_that_do_not_qualify_cannot_log_in() {
    let cli = Cli::new().await;
    let user = create_test_user(&cli.state.store, "stored@example.com").await;
    let mut client_ids = Vec::new();
    for (platform, attested_jkt) in [
        (None, None),
        (Some(OperatingSystem::MacOs), None),
        (
            Some(OperatingSystem::MacOs),
            Some("another-key".to_string()),
        ),
        (Some(OperatingSystem::MacOs), Some(cli.jkt())),
    ] {
        let client = create_test_client(
            &cli.state.store,
            &user.id,
            TestClientSpec {
                token_endpoint_auth_method: Some(db::TokenEndpointAuthMethod::PrivateKeyJwt),
                jwks: TestJwks::Custom(serde_json::json!({ "keys": [cli.jwk] })),
                grant_types: Some(vec![FIDO2_GRANT.to_string()]),
                platform,
                attested_jkt,
                with_secret: false,
                ..Default::default()
            },
        )
        .await;
        client_ids.push(client.client_id);
    }
    let mut outcomes = Vec::new();
    for client_id in &client_ids {
        let (_, body) = cli.log_in(client_id).await;
        outcomes.push(body.get("error").cloned());
    }
    let refused = || Some("unauthorized_client".into());
    assert_eq!(outcomes, [refused(), refused(), refused(), None]);
}
