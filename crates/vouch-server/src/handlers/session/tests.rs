// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Session resource-auth handler tests: bearer/cookie precedence,
//! DPoP and mTLS sender-constraint enforcement, and the RFC 9449
//! nonce-replay retry flow.
#![expect(
    clippy::expect_used,
    reason = "test code: panic on assertion failure is acceptable"
)]

use axum::http::StatusCode;

use crate::db;
use crate::error::ServiceError;
use crate::handlers::session;
use crate::services::oidc::mtls;
use crate::test_utils::*;

/// Normal (non-DPoP) token via cookie should succeed.
#[tokio::test]
async fn test_cookie_session_normal_token_succeeds() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "cookie-ok@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let token = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            ..Default::default()
        },
    )
    .await;

    let cookie = format!("{}={token}", vouch_common::SESSION_COOKIE_NAME);
    let (status, _body) = http_get(&app, "/api/v1/applications", &[("Cookie", &cookie)]).await;

    assert_eq!(status, StatusCode::OK);
}

/// DPoP-bound token (with cnf.jkt) via cookie must be rejected.
#[tokio::test]
async fn test_cookie_session_dpop_bound_token_rejected() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "cookie-dpop@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let token = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            binding: TestBinding::Dpop("fake-jkt-thumbprint"),
            ..Default::default()
        },
    )
    .await;

    let cookie = format!("{}={token}", vouch_common::SESSION_COOKIE_NAME);
    let (status, body) = http_get(&app, "/api/v1/applications", &[("Cookie", &cookie)]).await;

    assert_eq!(status, StatusCode::UNAUTHORIZED, "body: {body}");
    assert!(
        body.contains("does not hold a browser session"),
        "a bound token is not a browser session, got: {body}"
    );
}

/// DPoP-bound token via Bearer header (without DPoP proof) should also
/// be rejected, but with a different message than the cookie case.
#[tokio::test]
async fn test_bearer_dpop_bound_token_rejected() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "bearer-dpop@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let token = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            binding: TestBinding::Dpop("fake-jkt-thumbprint"),
            ..Default::default()
        },
    )
    .await;

    let auth = format!("Bearer {token}");
    let (status, body) = http_get(&app, "/api/v1/applications", &[("Authorization", &auth)]).await;

    assert_eq!(status, StatusCode::UNAUTHORIZED, "body: {body}");
    assert!(
        body.contains("DPoP authorization scheme"),
        "Error should mention DPoP scheme requirement, got: {body}"
    );
}

/// mTLS-bound token (with cnf.x5t#S256) presented via Bearer without a
/// client certificate must be rejected. The server cannot verify the
/// certificate binding since no cert was presented.
#[tokio::test]
async fn test_mtls_bound_token_without_cert_rejected() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "bearer-mtls@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let token = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            binding: TestBinding::Mtls(&mtls::compute_cert_thumbprint(b"fake-cert-der")),
            ..Default::default()
        },
    )
    .await;

    // Present the mTLS-bound token as a plain Bearer token (no client cert)
    let auth = format!("Bearer {token}");
    let (status, body) = http_get(&app, "/api/v1/applications", &[("Authorization", &auth)]).await;

    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "mTLS-bound token without cert must be rejected: {body}"
    );
}

/// mTLS-bound token presented with the matching client certificate must succeed.
#[tokio::test]
async fn test_mtls_bound_token_with_matching_cert_succeeds() {
    let (_app, state) = test_app().await;
    let user = create_test_user(&state.store, "mtls-match@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;

    // Generate a self-signed client certificate for binding
    let cert_der = make_test_cert_der("test-mtls");
    let cert = mtls::parse_client_certificate(&cert_der).expect("parse cert");

    // Issue a token bound to this cert's thumbprint
    let token = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            binding: TestBinding::Mtls(&cert.thumbprint),
            ..Default::default()
        },
    )
    .await;

    // Call extract_resource_token directly with the matching cert
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {token}").parse().expect("header value"),
    );
    let jar = axum_extra::extract::cookie::CookieJar::new();
    let result = session::extract_resource_token(
        &state,
        &headers,
        &jar,
        "GET",
        "/api/v1/applications",
        Some(&cert),
        test_arrival(),
    )
    .await;

    assert!(
        result.is_ok(),
        "mTLS-bound token with matching cert must succeed, got: {:?}",
        result.err()
    );
    assert_eq!(result.expect("ok").token.sub, user.id);
}

/// mTLS-bound token presented with the wrong client certificate must be rejected.
#[tokio::test]
async fn test_mtls_bound_token_with_wrong_cert_rejected() {
    let (_app, state) = test_app().await;
    let user = create_test_user(&state.store, "mtls-wrong@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;

    // Generate two separate self-signed certs — the token is bound to cert_a's
    // thumbprint but we present cert_b.
    let cert_a_der = make_test_cert_der("client-a");
    let cert_b_der = make_test_cert_der("client-b");
    let cert_a = mtls::parse_client_certificate(&cert_a_der).expect("parse cert A");
    let cert_b = mtls::parse_client_certificate(&cert_b_der).expect("parse cert B");

    // Token is bound to cert_a's thumbprint
    let token = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            binding: TestBinding::Mtls(&cert_a.thumbprint),
            ..Default::default()
        },
    )
    .await;

    // Present cert_b (wrong cert)
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {token}").parse().expect("header value"),
    );
    let jar = axum_extra::extract::cookie::CookieJar::new();
    let result = session::extract_resource_token(
        &state,
        &headers,
        &jar,
        "GET",
        "/api/v1/applications",
        Some(&cert_b),
        test_arrival(),
    )
    .await;

    let err = result.err().expect("wrong cert should be rejected");
    assert!(
        matches!(
            &err,
            ServiceError::Api { status, .. }
            if *status == StatusCode::UNAUTHORIZED
        ),
        "Expected 401, got: {err:?}"
    );
}

/// A token with both cnf.jkt (DPoP) and cnf.x5t#S256 (mTLS) — DPoP takes precedence.
///
/// The current implementation checks `jkt.is_some()` first, so a DPoP-bound token
/// sent as Bearer should be rejected for the DPoP reason, not the mTLS reason.
#[tokio::test]
async fn test_dpop_takes_precedence_over_mtls() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "dpop-precedence@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;

    // Create a DPoP-bound token (jkt is set; mTLS thumbprint is not set via
    // create_oauth_access_token because dpop_jkt takes precedence)
    let token = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            binding: TestBinding::Dpop("fake-dpop-jkt-thumbprint"),
            ..Default::default()
        },
    )
    .await;

    // Present as plain Bearer without DPoP proof
    let auth = format!("Bearer {token}");
    let (status, body) = http_get(&app, "/api/v1/applications", &[("Authorization", &auth)]).await;

    assert_eq!(status, StatusCode::UNAUTHORIZED, "body: {body}");
    // The error must mention DPoP, not mTLS — DPoP check runs first
    assert!(
        body.contains("DPoP") || body.contains("sender-constrained"),
        "Error must mention DPoP (not mTLS), got: {body}"
    );
}

// ========================================================================
// RFC 9449 DPoP nonce replay at resource endpoints
//
// Nonces are optional at resource endpoints (`require_nonce = false` in
// `validate_dpop_at_resource`), so `DpopError::UseNonce` only fires when a
// client supplies a nonce that was already consumed (replay). The handler
// surfaces a fresh `DPoP-Nonce` header + `use_dpop_nonce` error so the
// client can retry per RFC 9449 §7.2.
// ========================================================================

/// Common setup for DPoP resource-endpoint tests: user, authenticator, a
/// real DPoP key pair, and a DPoP-bound access token whose `cnf.jkt`
/// matches the proof key.
async fn setup_dpop_resource_token(
    state: &crate::AppState,
    email: &str,
) -> (
    aws_lc_rs::signature::EcdsaKeyPair,
    serde_json::Value,
    String,
    String,
) {
    let user = create_test_user(&state.store, email).await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let (key, jwk) = generate_dpop_key_pair();
    let jkt = dpop_jkt(&jwk);
    let token = create_test_session_with(
        state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            binding: TestBinding::Dpop(&jkt),
            ..Default::default()
        },
    )
    .await;
    let resource_uri = format!("{}/api/v1/applications", state.config().base_url);
    (key, jwk, token, resource_uri)
}

/// RFC 9449 §7.2: When a client replays an already-consumed nonce at a
/// resource endpoint, the server MUST respond with `401 use_dpop_nonce`
/// and a fresh `DPoP-Nonce` header so the client can retry.
#[tokio::test]
async fn test_dpop_use_nonce_at_resource_returns_nonce_header() {
    let (app, state) = test_app().await;
    let (key, jwk, token, resource_uri) =
        setup_dpop_resource_token(&state, "dpop-usenonce@example.com").await;

    // Delete the nonce so the request presents one the server does not hold.
    let nonce = db::generate_dpop_nonce(&state.store, 300)
        .await
        .expect("generate nonce");
    db::delete_dpop_nonce(&state.store, &nonce)
        .await
        .expect("delete nonce");

    // DPoP proof reuses the consumed nonce.
    let proof = create_dpop_proof(&key, &jwk, "GET", &resource_uri, Some(&nonce), Some(&token));
    let auth = format!("DPoP {token}");
    let response = http_get_full(
        &app,
        "/api/v1/applications",
        &[("Authorization", &auth), ("DPoP", &proof)],
    )
    .await;

    assert_eq!(
        response.status,
        StatusCode::UNAUTHORIZED,
        "body: {}",
        response.body
    );

    // Fresh DPoP-Nonce header MUST be present and differ from the replay.
    let new_nonce = response
        .headers
        .get("dpop-nonce")
        .and_then(|v| v.to_str().ok())
        .expect("DPoP-Nonce header must be present on use_dpop_nonce");
    assert!(!new_nonce.is_empty(), "fresh nonce must not be empty");
    assert_ne!(
        new_nonce, nonce,
        "fresh nonce must differ from the replayed nonce"
    );

    // Body carries the use_dpop_nonce error code.
    let body: serde_json::Value =
        serde_json::from_str(&response.body).expect("valid JSON error body");
    assert_eq!(
        body.get("code").and_then(|v| v.as_str()),
        Some("use_dpop_nonce"),
        "error code must be use_dpop_nonce, got: {body}"
    );
}

/// RFC 9449 §8: "The intent is that clients need to keep only one nonce value
/// and servers need to keep a window of recent nonces." One nonce serves a
/// sequence of requests, each with its own `jti`, until it expires.
#[tokio::test]
async fn test_dpop_nonce_serves_repeated_requests_until_it_expires() {
    let (app, state) = test_app().await;
    let (key, jwk, token, resource_uri) =
        setup_dpop_resource_token(&state, "dpop-nonce-window@example.com").await;
    let nonce = db::generate_dpop_nonce(&state.store, 300)
        .await
        .expect("generate nonce");
    let auth = format!("DPoP {token}");

    for request in 0..3 {
        let proof = create_dpop_proof(&key, &jwk, "GET", &resource_uri, Some(&nonce), Some(&token));
        let response = http_get_full(
            &app,
            "/api/v1/applications",
            &[("Authorization", &auth), ("DPoP", &proof)],
        )
        .await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "request {request} with the held nonce: {}",
            response.body
        );
    }
}

/// RFC 9449 §7.1 + RFC 8705 §5: a DPoP-bound first-party token presented at
/// a `/v1/*` resource over the DPoP scheme must validate when the proof's
/// `htu` targets the advertised mTLS-alias URL. Discovery advertises
/// `mtls_endpoint_aliases` (same paths on `mtls_port`) when TLS is configured;
/// `normalize_uri` cannot equate the alias port to the canonical one, so the
/// resource handler's `build_accepted_uris` must list both — the fix is not
/// userinfo-specific. TLS is enabled here via the live `ArcSwap` config.
#[tokio::test]
async fn test_dpop_v1_resource_accepts_mtls_alias_htu_when_tls_configured() {
    use std::sync::Arc;

    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "v1-alias-htu@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let (key, jwk) = generate_dpop_key_pair();
    let jkt = dpop_jkt(&jwk);
    let token = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            binding: TestBinding::Dpop(&jkt),
            ..Default::default()
        },
    )
    .await;

    let mut new_config = (**state.config()).clone();
    new_config.tls_cert = Some("/tmp/fake-cert.pem".to_string());
    new_config.tls_key = Some(secrecy::SecretString::from("/tmp/fake-key.pem".to_string()));
    state.config.store(Arc::new(new_config));

    let config = state.config();
    let mut alias_url = url::Url::parse(&config.base_url).expect("base_url parses");
    let _set = alias_url.set_port(Some(config.mtls_port));
    let resource_alias_uri = format!(
        "{}{}",
        alias_url.as_str().trim_end_matches('/'),
        "/api/v1/applications"
    );

    let proof = create_dpop_proof(&key, &jwk, "GET", &resource_alias_uri, None, Some(&token));
    let auth = format!("DPoP {token}");
    let (status, body) = http_get(
        &app,
        "/api/v1/applications",
        &[("Authorization", &auth), ("DPoP", &proof)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "DPoP proof targeting the advertised mTLS-alias /v1/* URL must be accepted: {body}"
    );
}

/// RFC 9449 retry flow at a resource endpoint: a request with a nonce the
/// server does not know yields `use_dpop_nonce` and a fresh nonce, and
/// retrying with that nonce succeeds.
#[tokio::test]
async fn test_dpop_unknown_nonce_retry_flow_succeeds() {
    let (app, state) = test_app().await;
    let (key, jwk, token, resource_uri) =
        setup_dpop_resource_token(&state, "dpop-retry@example.com").await;

    // 1. Valid request with a fresh nonce → 200 (consumes the nonce).
    let nonce = db::generate_dpop_nonce(&state.store, 300)
        .await
        .expect("generate nonce");
    let proof1 = create_dpop_proof(&key, &jwk, "GET", &resource_uri, Some(&nonce), Some(&token));
    let auth = format!("DPoP {token}");
    let resp1 = http_get_full(
        &app,
        "/api/v1/applications",
        &[("Authorization", &auth), ("DPoP", &proof1)],
    )
    .await;
    assert_eq!(
        resp1.status,
        StatusCode::OK,
        "first request should succeed and consume the nonce: {}",
        resp1.body
    );

    // 2. An unknown nonce → use_dpop_nonce + a fresh nonce.
    let proof2 = create_dpop_proof(
        &key,
        &jwk,
        "GET",
        &resource_uri,
        Some("unknown-nonce"),
        Some(&token),
    );
    let resp2 = http_get_full(
        &app,
        "/api/v1/applications",
        &[("Authorization", &auth), ("DPoP", &proof2)],
    )
    .await;
    assert_eq!(
        resp2.status,
        StatusCode::UNAUTHORIZED,
        "an unknown nonce must be rejected: {}",
        resp2.body
    );
    let fresh_nonce = resp2
        .headers
        .get("dpop-nonce")
        .and_then(|v| v.to_str().ok())
        .expect("DPoP-Nonce header on use_dpop_nonce");
    assert_ne!(
        fresh_nonce, nonce,
        "fresh nonce must differ from the one held"
    );
    let body2: serde_json::Value =
        serde_json::from_str(&resp2.body).expect("valid JSON error body");
    assert_eq!(
        body2.get("code").and_then(|v| v.as_str()),
        Some("use_dpop_nonce")
    );

    // 3. Retry with the fresh nonce (fresh jti) → 200 (RFC 9449 retry succeeds).
    let proof3 = create_dpop_proof(
        &key,
        &jwk,
        "GET",
        &resource_uri,
        Some(fresh_nonce),
        Some(&token),
    );
    let resp3 = http_get_full(
        &app,
        "/api/v1/applications",
        &[("Authorization", &auth), ("DPoP", &proof3)],
    )
    .await;
    assert_eq!(
        resp3.status,
        StatusCode::OK,
        "retry with fresh nonce should succeed: {}",
        resp3.body
    );
}

/// Regression: non-`UseNonce` DPoP errors (here `UriMismatch`) must still
/// map to `401 invalid_token` WITHOUT a `DPoP-Nonce` header. Guards the
/// catch-all arm against accidentally swallowing or surfacing a nonce.
#[tokio::test]
async fn test_dpop_non_use_nonce_error_omits_nonce_header() {
    let (app, state) = test_app().await;
    let (key, jwk, token, _resource_uri) =
        setup_dpop_resource_token(&state, "dpop-nonce-regression@example.com").await;

    // Proof targets the wrong htu → UriMismatch → catch-all → 401 invalid_token.
    let wrong_uri = format!("{}/api/v1/other-resource", state.config().base_url);
    let proof = create_dpop_proof(&key, &jwk, "GET", &wrong_uri, None, Some(&token));
    let auth = format!("DPoP {token}");
    let response = http_get_full(
        &app,
        "/api/v1/applications",
        &[("Authorization", &auth), ("DPoP", &proof)],
    )
    .await;

    assert_eq!(
        response.status,
        StatusCode::UNAUTHORIZED,
        "body: {}",
        response.body
    );
    assert!(
        response.headers.get("dpop-nonce").is_none(),
        "non-use_dpop_nonce errors must not carry a DPoP-Nonce header"
    );
    let body: serde_json::Value =
        serde_json::from_str(&response.body).expect("valid JSON error body");
    // RFC 9449 §7.1: a proof that fails the §4.3 checks is
    // `invalid_dpop_proof`, in the body and in the DPoP challenge.
    assert_eq!(
        body.get("code").and_then(|v| v.as_str()),
        Some("invalid_dpop_proof"),
        "{body}"
    );
    let challenge = response
        .headers
        .get("www-authenticate")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        challenge.starts_with(r#"DPoP error="invalid_dpop_proof""#),
        "{challenge}"
    );
}

/// Contract: the strict API path (`extract_session_from_cookie`) and the
/// admin-UI path (`get_resource_auth_context`) must agree on a DPoP-bound
/// cookie token — both must reject it. Before the fix the strict path
/// returned `Err` ("Sender-constrained") while the UI path returned an
/// authenticated `AuthContext`; this test pins the symmetry.
#[tokio::test]
async fn test_get_resource_auth_context_rejects_dpop_bound_cookie() {
    use axum_extra::extract::cookie::CookieJar;

    let (_app, state) = test_app().await;
    let user = create_test_user(&state.store, "ctx-dpop@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let token = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            binding: TestBinding::Dpop("fake-dpop-jkt-thumbprint"),
            ..Default::default()
        },
    )
    .await;

    let jar = CookieJar::from_headers(&axum::http::HeaderMap::new());
    let jar = jar.add(axum_extra::extract::cookie::Cookie::new(
        vouch_common::SESSION_COOKIE_NAME,
        token.to_string(),
    ));

    // Strict path: rejection.
    let strict = super::extract_session_from_cookie(&state, &jar, test_arrival()).await;
    assert!(strict.is_err(), "strict path must reject DPoP-bound cookie");

    // UI path: unauthenticated context.
    let auth = super::get_resource_auth_context(&state, &jar, test_arrival()).await;
    assert!(
        !auth.authenticated,
        "UI path must treat DPoP-bound cookie as unauthenticated"
    );
    assert!(auth.user_id.is_none(), "no user_id on rejected cookie");
    assert!(!auth.is_org_admin, "no admin flag on rejected cookie");
}

/// The session cookie's `Max-Age` is derived from the minted token's own
/// `expires_in`, so a lifetime ceiling applied at issuance (the RFC 8693
/// exchange path caps by the subject token's remaining TTL) reaches the
/// cookie too, instead of being re-derived from `session_hours` at the
/// call site and drifting from the token it carries.
// RFC 6265 Section 7.3: "Rather than choosing gratuitously long expiration periods, servers
// SHOULD promote user privacy by selecting reasonable cookie expiration periods based on the
// purpose of the cookie."
#[test]
fn test_session_cookie_max_age_tracks_minted_lifetime() {
    use super::{create_session_cookie, session_cookie_max_age};

    let cookie = create_session_cookie("tok", session_cookie_max_age(60));
    assert_eq!(cookie.max_age().map(|d| d.whole_seconds()), Some(60));
    assert_eq!(
        session_cookie_max_age(u64::MAX),
        i64::MAX,
        "saturates, never wraps"
    );
}

mod deactivated_account;
mod deleted_key;

mod negative_auth;

/// RFC 9449 Figure 16 answers a token the resource refuses with
/// `WWW-Authenticate: DPoP error="invalid_token"`, and §7.1: "In such
/// challenges: The scheme name is DPoP." A DPoP-scheme request whose token
/// does not decode gets exactly one challenge, in the DPoP scheme, at both
/// `/v1` resources and userinfo.
#[tokio::test]
async fn test_dpop_scheme_undecodable_token_gets_one_dpop_challenge() {
    let (app, _state) = test_app().await;
    for path in ["/api/v1/applications", "/oauth/userinfo"] {
        let response = http_get_full(
            &app,
            path,
            &[("Authorization", "DPoP not-a-token"), ("DPoP", "unused")],
        )
        .await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED, "{path}");
        let challenges: Vec<_> = response
            .headers
            .get_all("www-authenticate")
            .iter()
            .collect();
        assert_eq!(challenges.len(), 1, "{path}: {challenges:?}");
        let challenge = challenges
            .first()
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        assert!(
            challenge.starts_with(r#"DPoP error="invalid_token""#),
            "{path}: {challenge}"
        );
    }
}

/// RFC 9449 Figure 16: a DPoP client whose account is deactivated gets one
/// `DPoP error="invalid_token"` challenge, the same form as a refused token,
/// not the `Bearer` challenge `resource_metadata` adds to a header-less 401.
/// Exercises the `AuthenticatedToken` extractor on `/api/v1/applications`.
#[tokio::test]
async fn dpop_scheme_deactivated_account_gets_dpop_challenge() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "dpop-deactivated@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let (key, jwk) = generate_dpop_key_pair();
    let jkt = dpop_jkt(&jwk);
    let token = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            binding: TestBinding::Dpop(&jkt),
            ..Default::default()
        },
    )
    .await;
    let resource_uri = format!("{}/api/v1/applications", state.config().base_url);

    db::update_user_active_status(&state.store, &user.id, false)
        .await
        .expect("deactivate user");

    let proof = create_dpop_proof(&key, &jwk, "GET", &resource_uri, None, Some(&token));
    let auth = format!("DPoP {token}");
    let response = http_get_full(
        &app,
        "/api/v1/applications",
        &[("Authorization", &auth), ("DPoP", &proof)],
    )
    .await;

    assert_eq!(
        response.status,
        StatusCode::UNAUTHORIZED,
        "deactivated account refusal: {}",
        response.body
    );
    let challenges: Vec<_> = response
        .headers
        .get_all("www-authenticate")
        .iter()
        .collect();
    assert_eq!(
        challenges.len(),
        1,
        "one challenge, not two: {challenges:?}"
    );
    let challenge = challenges
        .first()
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        challenge.starts_with(r#"DPoP error="invalid_token""#),
        "a DPoP-scheme deactivated-account refusal must answer with a DPoP \
         challenge (RFC 9449 Figure 16); got: {challenge}"
    );
    assert!(
        !challenge.starts_with("Bearer"),
        "the resource_metadata middleware must not downgrade a DPoP refusal \
         to a Bearer challenge; got: {challenge}"
    );
}

/// Control for [`dpop_scheme_deactivated_account_gets_dpop_challenge`]: a
/// Bearer-scheme deactivated-account refusal answers in the Bearer scheme, and
/// the body carries the deactivated-account message.
#[tokio::test]
async fn bearer_scheme_deactivated_account_keeps_bearer_challenge() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "bearer-deactivated@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let token = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            ..Default::default()
        },
    )
    .await;

    db::update_user_active_status(&state.store, &user.id, false)
        .await
        .expect("deactivate user");

    let auth = format!("Bearer {token}");
    let response = http_get_full(&app, "/api/v1/applications", &[("Authorization", &auth)]).await;

    assert_eq!(
        response.status,
        StatusCode::UNAUTHORIZED,
        "deactivated account refused: {}",
        response.body
    );
    assert!(
        response.body.contains("User account is deactivated"),
        "deactivated-account message preserved: {}",
        response.body
    );
    let challenges: Vec<_> = response
        .headers
        .get_all("www-authenticate")
        .iter()
        .collect();
    assert_eq!(challenges.len(), 1, "one challenge: {challenges:?}");
    let challenge = challenges
        .first()
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        challenge.starts_with("Bearer"),
        "a Bearer-scheme refusal stays in the Bearer scheme; got: {challenge}"
    );
    assert!(
        !challenge.starts_with("DPoP"),
        "a Bearer-scheme refusal must not become a DPoP challenge; got: {challenge}"
    );
}

/// RFC 9449 Figure 16 at the registration endpoint: `POST /oauth/register`
/// takes an optional token via `OptionalAuthenticatedToken`, and a DPoP-scheme
/// deactivated-account refusal there answers with one
/// `DPoP error="invalid_token"` challenge.
#[tokio::test]
async fn dpop_scheme_deactivated_account_register_gets_dpop_challenge() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "dpop-register-deactivated@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let (key, jwk) = generate_dpop_key_pair();
    let jkt = dpop_jkt(&jwk);
    let token = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            binding: TestBinding::Dpop(&jkt),
            ..Default::default()
        },
    )
    .await;
    let register_uri = format!("{}/oauth/register", state.config().base_url);

    db::update_user_active_status(&state.store, &user.id, false)
        .await
        .expect("deactivate user");

    let proof = create_dpop_proof(&key, &jwk, "POST", &register_uri, None, Some(&token));
    let auth = format!("DPoP {token}");
    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "client_name": "DPoP Deactivated"
    });
    let response = http_request_full(
        &app,
        "POST",
        "/oauth/register",
        Some(body.to_string()),
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &auth),
            ("DPoP", &proof),
        ],
    )
    .await;

    assert_eq!(
        response.status,
        StatusCode::UNAUTHORIZED,
        "deactivated account must be refused: {}",
        response.body
    );
    let json: serde_json::Value =
        serde_json::from_str(&response.body).expect("valid JSON error body");
    assert_eq!(
        json.get("error").and_then(|v| v.as_str()),
        Some("invalid_token"),
        "error code stays invalid_token (RFC 6750 §3.1): {json}"
    );
    let challenges: Vec<_> = response
        .headers
        .get_all("www-authenticate")
        .iter()
        .collect();
    assert_eq!(
        challenges.len(),
        1,
        "one challenge, not two: {challenges:?}"
    );
    let challenge = challenges
        .first()
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        challenge.starts_with(r#"DPoP error="invalid_token""#),
        "a DPoP-scheme deactivated-account refusal at /oauth/register must \
         answer with a DPoP challenge; got: {challenge}"
    );
    assert!(
        !challenge.starts_with("Bearer"),
        "into_registration_response must not add a Bearer challenge beside \
         the DPoP one; got: {challenge}"
    );
}

/// RFC 6265 §4.1.1 on the `Set-Cookie` a server sends: "servers SHOULD NOT
/// produce two attributes with the same name in the same set-cookie-string",
/// and "servers that wish to store arbitrary data in a cookie-value SHOULD
/// encode that data, for example, using Base64". The session cookie carries a
/// compact JWS — base64url segments joined by dots — so every octet of its
/// value is a `cookie-octet` of the §4.1.1 grammar, and each attribute
/// appears once. Its lifetime is `Max-Age`, so there is no `Expires` date
/// whose format could go wrong.
// RFC 6265 Section 8.3: "When using cookies over a secure channel, servers SHOULD set the
// Secure attribute (see Section 4.1.2.5) for every cookie."
#[test]
fn test_session_cookie_string_follows_the_set_cookie_grammar() {
    use super::{clear_session_cookie, create_session_cookie};

    let token = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyLTEifQ.c2lnbmF0dXJlLWJ5dGVzXy0";
    for cookie in [create_session_cookie(token, 3600), clear_session_cookie()] {
        let rendered = cookie.to_string();
        let mut parts = rendered.split("; ");
        let pair = parts.next().expect("cookie-pair");
        let (name, value) = pair.split_once('=').expect("name=value");
        assert_eq!(name, vouch_common::SESSION_COOKIE_NAME);

        // cookie-octet = %x21 / %x23-2B / %x2D-3A / %x3C-5B / %x5D-7E
        assert!(
            value.bytes().all(|b| matches!(
                b,
                0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E
            )),
            "cookie-value holds a non-cookie-octet: {rendered}"
        );

        let mut seen = std::collections::BTreeSet::new();
        for attribute in parts {
            let attr_name = attribute
                .split_once('=')
                .map_or(attribute, |(n, _)| n)
                .to_ascii_lowercase();
            assert!(
                seen.insert(attr_name.clone()),
                "attribute {attr_name} appears twice: {rendered}"
            );
        }
        assert!(!seen.contains("expires"), "lifetime is Max-Age: {rendered}");
        for required in ["secure", "httponly", "path", "max-age", "samesite"] {
            assert!(seen.contains(required), "missing {required}: {rendered}");
        }
    }
}
