// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Tests for JARM (JWT Secured Authorization Response Mode) JWT construction
//! in `services/oidc/jarm.rs`.

#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test code: panicking on an assertion failure is the point"
)]

use crate::OAuthErrorCode;
use crate::crypto::alg::JwsAlgorithm;
use crate::db::{self, OAuthClient};
use crate::error::ErrorDescription;
use crate::services::oidc::jarm::{build_jarm_error_jwt, build_jarm_success_jwt};
use crate::test_utils;
use crate::test_utils::TestHarness;
use serde_json::Value;

async fn load_client(harness: &TestHarness, client_id: &str) -> OAuthClient {
    db::get_oauth_client_by_client_id(&harness.state.store, client_id)
        .await
        .expect("query oauth client")
        .expect("oauth client exists")
}

/// Decode a JWT's header and payload as JSON without verifying the signature.
fn decode_jwt_unverified(jwt: &str) -> (Value, Value) {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3, "JWT must have three parts: {jwt}");

    let header_bytes = URL_SAFE_NO_PAD.decode(parts[0]).expect("decode header");
    let payload_bytes = URL_SAFE_NO_PAD.decode(parts[1]).expect("decode payload");

    let header: Value = serde_json::from_slice(&header_bytes).expect("parse header json");
    let payload: Value = serde_json::from_slice(&payload_bytes).expect("parse payload json");

    (header, payload)
}

/// Build an OAuth client with the given JARM alg override.
async fn client_with_alg(
    harness: &TestHarness,
    user_id: &str,
    alg: Option<JwsAlgorithm>,
) -> OAuthClient {
    let tc = test_utils::create_test_oauth_client(&harness.state.store, user_id).await;
    let mut client = load_client(harness, &tc.client_id).await;
    client.authorization_signed_response_alg = alg;
    client
}

#[tokio::test]
async fn success_jwt_defaults_to_es256_when_alg_unset() {
    let harness = TestHarness::new().await;
    let user = harness
        .create_user("jarm-default@example.com")
        .await
        .expect("create user");
    let client = client_with_alg(&harness, &user.id, None).await;

    let jwt = build_jarm_success_jwt(&harness.state, &client, "auth-code-1", Some("xyzzy"))
        .await
        .expect("build success jwt");

    let (header, payload) = decode_jwt_unverified(&jwt);
    assert_eq!(header.get("alg").and_then(Value::as_str), Some("ES256"));
    assert_eq!(
        payload.get("iss").and_then(Value::as_str),
        Some(harness.state.config().base_url.as_str())
    );
    assert_eq!(
        payload.get("aud").and_then(Value::as_str),
        Some(client.client_id.as_str())
    );
    assert_eq!(
        payload.get("code").and_then(Value::as_str),
        Some("auth-code-1")
    );
    assert_eq!(payload.get("state").and_then(Value::as_str), Some("xyzzy"));
    assert!(payload.get("exp").and_then(Value::as_i64).is_some());
}

#[tokio::test]
async fn success_jwt_omits_state_when_none() {
    let harness = TestHarness::new().await;
    let user = harness
        .create_user("jarm-nostate@example.com")
        .await
        .expect("create user");
    let client = client_with_alg(&harness, &user.id, Some(JwsAlgorithm::Es256)).await;

    let jwt = build_jarm_success_jwt(&harness.state, &client, "auth-code-2", None)
        .await
        .expect("build success jwt");

    let (_header, payload) = decode_jwt_unverified(&jwt);
    assert!(payload.get("state").is_none(), "state should be absent");
}

#[tokio::test]
async fn rs256_without_rsa_key_returns_error() {
    // The default `TestHarness` builds `AppState` without an RSA signing key,
    // so any client that opts into RS256 JARM must surface a clear error.
    let harness = TestHarness::new().await;

    let user = harness
        .create_user("jarm-rs256@example.com")
        .await
        .expect("create user");
    let client = client_with_alg(&harness, &user.id, Some(JwsAlgorithm::Rs256)).await;

    let err = build_jarm_success_jwt(&harness.state, &client, "code", None)
        .await
        .expect_err("rs256 without rsa key must fail");
    assert!(
        err.to_string().contains("RSA"),
        "error should mention missing RSA key, got: {err}"
    );

    let err = build_jarm_error_jwt(
        &harness.state,
        &client,
        OAuthErrorCode::InvalidRequest,
        Some(&ErrorDescription::new("bad request")),
        None,
    )
    .await
    .expect_err("rs256 error path must also fail");
    assert!(err.to_string().contains("RSA"));
}

#[tokio::test]
async fn error_jwt_carries_error_claims() {
    let harness = TestHarness::new().await;
    let user = harness
        .create_user("jarm-err@example.com")
        .await
        .expect("create user");
    let client = client_with_alg(&harness, &user.id, None).await;

    let jwt = build_jarm_error_jwt(
        &harness.state,
        &client,
        OAuthErrorCode::InvalidGrant,
        Some(&ErrorDescription::new("unknown grant")),
        Some("abc"),
    )
    .await
    .expect("build error jwt");

    let (header, payload) = decode_jwt_unverified(&jwt);
    assert_eq!(header.get("alg").and_then(Value::as_str), Some("ES256"));
    assert_eq!(
        payload.get("error").and_then(Value::as_str),
        Some("invalid_grant")
    );
    assert_eq!(
        payload.get("error_description").and_then(Value::as_str),
        Some("unknown grant")
    );
    assert_eq!(payload.get("state").and_then(Value::as_str), Some("abc"));
}

#[tokio::test]
async fn error_jwt_omits_optional_fields() {
    let harness = TestHarness::new().await;
    let user = harness
        .create_user("jarm-err-min@example.com")
        .await
        .expect("create user");
    let client = client_with_alg(&harness, &user.id, None).await;

    let jwt = build_jarm_error_jwt(
        &harness.state,
        &client,
        OAuthErrorCode::AccessDenied,
        None,
        None,
    )
    .await
    .expect("build minimal error jwt");

    let (_header, payload) = decode_jwt_unverified(&jwt);
    assert_eq!(
        payload.get("error").and_then(Value::as_str),
        Some("access_denied")
    );
    assert!(payload.get("error_description").is_none());
    assert!(payload.get("state").is_none());
}

// JARM §6: "Authorization servers SHOULD publish the supported algorithms for
// signing and encrypting the JWT of an authorization response by utilizing
// OAuth 2.0 Authorization Server Metadata [RFC8414] parameters." and
// "Authorization servers SHOULD publish the supported response mode values
// utilizing the parameter response_modes_supported as defined in [RFC8414]."
// Vouch signs and does not encrypt authorization responses, so the signing
// list is published and the two encryption lists are not.
<<<<<<< HEAD
// FAPI 2.0 Message Signing Section 6.1: "In addition, to achieve greater interoperability, it
// is not recommended to use encryption in this case."
=======
>>>>>>> origin/main
#[tokio::test]
async fn test_jarm_metadata_publishes_signing_algorithms_and_jwt_response_modes() {
    use crate::db::ResponseMode;

    let (app, _state) = test_utils::test_app().await;

    for path in [
        "/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
    ] {
        let (status, body) = test_utils::http_get(&app, path, &[]).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{path}");
        let metadata: Value = serde_json::from_str(&body).expect("valid JSON");

        let algs: Vec<&str> = metadata["authorization_signing_alg_values_supported"]
            .as_array()
            .expect("authorization_signing_alg_values_supported is published")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(algs.contains(&"ES256"), "{path}: {algs:?}");
        assert!(
            !algs.contains(&"none"),
            "{path}: an unsigned response is not a JARM response: {algs:?}"
        );
        for encryption in [
            "authorization_encryption_alg_values_supported",
            "authorization_encryption_enc_values_supported",
        ] {
            assert!(
                metadata.get(encryption).is_none(),
                "{path}: {encryption} is published but responses are never encrypted"
            );
        }

        let modes: Vec<&str> = metadata["response_modes_supported"]
            .as_array()
            .expect("response_modes_supported is published")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        // The four values JARM §6 introduces: each is advertised exactly when
        // the authorization endpoint accepts it.
        let mut jwt_modes = 0_u8;
        for mode in ["query.jwt", "fragment.jwt", "form_post.jwt", "jwt"] {
            let accepted = ResponseMode::parse(mode).is_some();
            assert_eq!(
                modes.contains(&mode),
                accepted,
                "{path}: {mode} advertised={} accepted={accepted}",
                modes.contains(&mode)
            );
            jwt_modes = jwt_modes.saturating_add(u8::from(accepted));
        }
        assert!(jwt_modes > 0, "{path}: at least one JWT response mode");
    }
}
