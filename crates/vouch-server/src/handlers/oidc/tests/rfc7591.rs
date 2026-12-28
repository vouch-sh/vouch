// SPDX-License-Identifier: Apache-2.0 OR MIT
//! RFC 7591 — OAuth 2.0 Dynamic Client Registration tests.
//!
//! Tests for the `POST /oauth/register` endpoint, including authentication
//! requirements, happy paths for confidential/public/service clients,
//! metadata echoing, cache headers, validation error codes, and discovery.
//!
//! Reference: <https://www.rfc-editor.org/rfc/rfc7591>

use super::helpers::*;
use crate::crypto;
use crate::db::{self, RegistrationSource};
use crate::services::auth::NoClientAuth;
use crate::test_utils::{TEST_JWK_EC_X, TEST_JWK_EC_Y, TEST_JWK_RSA_N};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

// ========================================================================
// Helper
// ========================================================================

/// Create a user + authenticator + session and return a `Bearer <token>` header value.
async fn bearer_token(app_state: &std::sync::Arc<crate::AppState>) -> String {
    let user = create_test_user(&app_state.store, "rfc7591-test@example.com").await;
    let auth_id = create_test_authenticator(&app_state.store, &user.id).await;
    let token = create_test_session_with(
        app_state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            ..Default::default()
        },
    )
    .await;
    format!("Bearer {token}")
}

/// Create a user with a unique email and return a `Bearer <token>` header value.
async fn bearer_token_unique(app_state: &std::sync::Arc<crate::AppState>, suffix: &str) -> String {
    let email = format!("rfc7591-{suffix}@example.com");
    let user = create_test_user(&app_state.store, &email).await;
    let auth_id = create_test_authenticator(&app_state.store, &user.id).await;
    let token = create_test_session_with(
        app_state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            ..Default::default()
        },
    )
    .await;
    format!("Bearer {token}")
}

// ========================================================================
// Authentication
// ========================================================================

// A deactivated account's still-live access token cannot register a client
// it would own. RFC 6750 §3.1 `invalid_token`: "The access token provided is
// expired, revoked, malformed, or invalid for other reasons. The resource
// SHOULD respond with the HTTP 401 (Unauthorized) status code."
#[tokio::test]
async fn test_rfc7591_deactivated_user_token_cannot_register() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "rfc7591-deactivated@example.com").await;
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
    assert!(
        db::update_user_active_status(&state.store, &user.id, false)
            .await
            .expect("deactivate")
    );

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "client_name": "Deactivated Owner",
    });
    let resp = http_request_full(
        &app,
        "POST",
        "/oauth/register",
        Some(body.to_string()),
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &format!("Bearer {token}")),
        ],
    )
    .await;

    assert_eq!(resp.status, StatusCode::UNAUTHORIZED, "{}", resp.body);
    let error: serde_json::Value = serde_json::from_str(&resp.body).expect("JSON");
    assert_eq!(error["error"], "invalid_token", "{}", resp.body);
    let challenge = resp
        .headers
        .get("www-authenticate")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(challenge.contains("invalid_token"), "{challenge}");
    let owned = db::get_oauth_clients_for_user(&state.store, &user.id)
        .await
        .expect("list clients");
    assert!(
        owned.is_empty(),
        "no client is created for a deactivated owner"
    );
}

// OIDC Registration §3: "To support open Dynamic Registration, the Client
// Registration Endpoint SHOULD accept registration requests without OAuth 2.0
// Access Tokens."
#[tokio::test]
async fn test_rfc7591_open_registration_succeeds_without_bearer() {
    // RFC 7591 "open registration": POST /oauth/register without a Bearer token
    // succeeds because we allow unauthenticated registration. The resulting
    // client_id alone grants zero access — FIDO2 auth is still required for tokens.
    let (app, _state) = test_app().await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "client_name": "My App"
    });

    let (status, body) = http_post_json(&app, "/oauth/register", &body.to_string(), &[]).await;

    assert_eq!(
        status,
        StatusCode::CREATED,
        "Open registration should succeed: {body}"
    );
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert!(
        json.get("client_id").is_some(),
        "Response must include client_id"
    );
}

#[tokio::test]
async fn test_rfc7591_rejects_nul_in_software_id() {
    // Postgres/DSQL reject 0x00 in text columns while SQLite stores it; the
    // document store refuses it up front so open (unauthenticated)
    // registration fails identically on every backend instead of a
    // backend-dependent 500 (issue #883).
    let (app, _state) = test_app().await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "software_id": "soft\u{0}ware"
    });

    let (status, body) = http_post_json(&app, "/oauth/register", &body.to_string(), &[]).await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "NUL in software_id must be a 400, not a 500: {body}"
    );
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_client_metadata");
    assert!(
        json["error_description"]
            .as_str()
            .unwrap_or_default()
            .contains("software_id"),
        "error_description must name the offending field: {body}"
    );
}

#[tokio::test]
async fn test_rfc7591_register_rejects_expired_token() {
    // Simulate a revoked token by creating a real session then deleting it from the DB.
    // The token is a valid ES256 JWT but has no matching session record, so validation fails.
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "rfc7591-expired@example.com").await;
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

    // Delete the session to simulate revocation/expiry
    let token_hash = crypto::hash_token(&token);
    state
        .session_cache
        .delete_by_token_hash(&state.store, &token_hash)
        .await
        .expect("Failed to delete session");

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
    });

    let response = http_request_full(
        &app,
        "POST",
        "/oauth/register",
        Some(body.to_string()),
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &format!("Bearer {token}")),
        ],
    )
    .await;

    // RFC 6750 §3.1: invalid bearer tokens MUST return `invalid_token`, not
    // `invalid_client`. OAuth client libraries use this distinction to decide
    // whether to retry (invalid_token) or re-prompt (invalid_client).
    assert_eq!(
        response.status,
        StatusCode::UNAUTHORIZED,
        "Revoked token → 401"
    );
    let json: serde_json::Value = serde_json::from_str(&response.body).expect("Valid JSON");
    assert_eq!(
        json["error"], "invalid_token",
        "Revoked token must return invalid_token (RFC 6750): {}",
        response.body
    );
    assert_invalid_token_challenge(&response);
}

#[tokio::test]
async fn test_rfc7591_register_rejects_invalid_jwt() {
    let (app, _state) = test_app().await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
    });

    let response = http_request_full(
        &app,
        "POST",
        "/oauth/register",
        Some(body.to_string()),
        &[
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer not-a-valid-jwt"),
        ],
    )
    .await;

    assert_eq!(
        response.status,
        StatusCode::UNAUTHORIZED,
        "Invalid JWT → 401"
    );
    let json: serde_json::Value = serde_json::from_str(&response.body).expect("Valid JSON");
    assert_eq!(
        json["error"], "invalid_token",
        "Invalid JWT must return invalid_token (RFC 6750): {}",
        response.body
    );
    assert_invalid_token_challenge(&response);
}

// =========================================================================
// Body rejections — RFC 7591 §3.2.2 `invalid_client_metadata` envelope
//
// `POST /oauth/register` is the one `/oauth/*` endpoint that consumes a JSON
// body. A body that fails JSON parsing or serde deserialization used to be
// answered by axum's plain `Json` extractor with a `text/plain` 400 (parse) or
// 422 (deserialization) — not the machine-readable `{"error":"invalid_client_metadata"}`
// envelope RFC 7591 §3.2.2 requires, and not the envelope every *semantic*
// metadata error already produced. The `ValidJson` extractor maps the
// rejection into that envelope; these tests pin the contract and the auth
// precedence (the bearer check is never masked by a malformed body).
// =========================================================================

/// A shared assertion: a 400 `invalid_client_metadata` JSON envelope, with a
/// `Content-Type` of `application/json` (never axum's `text/plain`), and no
/// `WWW-Authenticate` challenge (it is a body error, not an auth error).
fn assert_invalid_client_metadata_envelope(response: &HttpResponse) {
    assert_eq!(
        response.status,
        StatusCode::BAD_REQUEST,
        "malformed client metadata must be 400 (RFC 7591 §3.2.2): {}",
        response.body
    );
    let ct = response
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        ct.contains("application/json"),
        "rejection must be a JSON envelope, not axum's text/plain: \
         Content-Type={ct:?}, body={}",
        response.body,
    );
    let json: serde_json::Value =
        serde_json::from_str(&response.body).expect("rejection body is the JSON OAuth envelope");
    assert_eq!(
        json["error"], "invalid_client_metadata",
        "malformed metadata must map to invalid_client_metadata (RFC 7591 §3.2.2): {}",
        response.body
    );
    assert!(
        response.headers.get("www-authenticate").is_none(),
        "a 400 body error must not carry a WWW-Authenticate challenge: {}",
        response.body
    );
}

/// RFC 7591 §3.2.2: a body that is not valid JSON must be answered with the
/// `invalid_client_metadata` envelope, not axum's default `text/plain`
/// "Failed to parse the request body as JSON: …". Open registration (no
/// Bearer) so the body error is the only failure.
#[tokio::test]
async fn test_rfc7591_malformed_json_returns_invalid_client_metadata_envelope() {
    let (app, _state) = test_app().await;

    let response = http_request_full(
        &app,
        "POST",
        "/oauth/register",
        Some(r#"{"redirect_uris": "#.to_string()),
        &[("Content-Type", "application/json")],
    )
    .await;

    assert_invalid_client_metadata_envelope(&response);
}

/// RFC 7591 §3.2.2: a field of the wrong JSON type (`redirect_uris` given as a
/// string instead of an array) fails serde deserialization. axum's plain
/// `Json` answered this with a `422` `text/plain` body (a `JsonDataRejection`),
/// which differs from RFC 7591's required 400 envelope. `ValidJson`
/// maps it to the same `invalid_client_metadata` 400 as any other invalid
/// metadata.
#[tokio::test]
async fn test_rfc7591_wrong_typed_redirect_uris_returns_invalid_client_metadata_envelope() {
    let (app, _state) = test_app().await;

    let body = serde_json::json!({
        "redirect_uris": "https://example.com/callback"
    });
    let response = http_request_full(
        &app,
        "POST",
        "/oauth/register",
        Some(body.to_string()),
        &[("Content-Type", "application/json")],
    )
    .await;

    // Must be 400 (RFC 7591 §3.2.2), not axum's 422. assert that the status is
    // never 422 before asserting the envelope, so a regression to plain `Json`
    // surfaces as a clear failure instead of a mistaken pass.
    assert_ne!(
        response.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "wrong-typed field must not be axum's 422, got {}: {}",
        response.status,
        response.body
    );
    assert_invalid_client_metadata_envelope(&response);
}

/// RFC 6750 §3.1: a request carrying an invalid Bearer token MUST be refused
/// with 401 `invalid_token` and a `WWW-Authenticate` challenge, even when the
/// body is also malformed. Before the fix, plain `Json` rejected the
/// malformed body *before* the handler ran, so the 401 challenge was never
/// produced and the client received a `text/plain` 400 with no challenge. With
/// the body captured as a `Result`, the token is authenticated first.
#[tokio::test]
async fn test_rfc7591_malformed_body_does_not_mask_invalid_bearer() {
    let (app, _state) = test_app().await;

    let response = http_request_full(
        &app,
        "POST",
        "/oauth/register",
        Some(r#"{"redirect_uris": "#.to_string()),
        &[
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer not-a-valid-jwt"),
        ],
    )
    .await;

    assert_eq!(
        response.status,
        StatusCode::UNAUTHORIZED,
        "invalid token + malformed body must be 401, not a 400 body error: {}",
        response.body
    );
    let json: serde_json::Value = serde_json::from_str(&response.body)
        .expect("401 body is the JSON OAuth envelope, not text/plain");
    assert_eq!(
        json["error"], "invalid_token",
        "invalid bearer must win over a malformed body: {}",
        response.body
    );
    assert_invalid_token_challenge(&response);
}

// ========================================================================
// Happy paths
// ========================================================================

#[tokio::test]
async fn test_rfc7591_register_minimal_confidential_client() {
    let (app, state) = test_app().await;
    let auth = bearer_token(&state).await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "client_name": "Minimal App"
    });

    let resp = http_request_full(
        &app,
        "POST",
        "/oauth/register",
        Some(body.to_string()),
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &auth),
        ],
    )
    .await;

    assert_eq!(
        resp.status,
        StatusCode::CREATED,
        "Expected 201: {}",
        resp.body
    );

    let json: serde_json::Value = serde_json::from_str(&resp.body).expect("Valid JSON");

    // REQUIRED fields per RFC 7591 Section 3.2.1
    assert!(json["client_id"].is_string(), "client_id required");
    assert_eq!(json["token_endpoint_auth_method"], "client_secret_basic");
    assert!(json["grant_types"].is_array(), "grant_types required");
    assert!(json["response_types"].is_array(), "response_types required");

    // Defaults
    let grant_types = json["grant_types"].as_array().unwrap();
    assert!(grant_types.iter().any(|g| g == "authorization_code"));

    // Confidential client → secret
    assert!(
        json["client_secret"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "Confidential client must receive client_secret"
    );
    assert_eq!(json["client_secret_expires_at"], 0);

    // RFC 7592 prep
    assert!(
        json["registration_access_token"]
            .as_str()
            .is_some_and(|s| s.starts_with("vouch_reg_")),
        "registration_access_token must start with 'vouch_reg_'"
    );
}

#[tokio::test]
async fn test_rfc7591_register_public_native_client() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "public").await;

    let body = serde_json::json!({
        "redirect_uris": ["http://127.0.0.1:8080/callback"],
        "token_endpoint_auth_method": "none",
        "client_name": "Native CLI"
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(status, StatusCode::CREATED, "Public client → 201");
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");

    assert_eq!(json["token_endpoint_auth_method"], "none");
    assert!(
        json.get("client_secret").is_none(),
        "Public client must not have client_secret"
    );
    assert!(
        json.get("client_secret_expires_at").is_none(),
        "Public client must not have client_secret_expires_at"
    );
}

#[tokio::test]
async fn test_rfc7591_register_service_account() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "service").await;

    let body = serde_json::json!({
        "grant_types": ["client_credentials"],
        "response_types": [],
        "client_name": "CI Pipeline"
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(status, StatusCode::CREATED, "Service account → 201: {body}");
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let grant_types = json["grant_types"].as_array().unwrap();
    assert!(grant_types.iter().any(|g| g == "client_credentials"));
}

/// RFC 7591 §2: a server supporting `grant_types`/`response_types` "SHOULD take
/// steps to ensure that a client cannot register itself into an inconsistent
/// state". Declaring `response_types: ["code"]` with no grant that can redeem
/// a code is the state the reverse half of the consistency check (added by
/// a8bae30a) refuses at registration. This guards that the fix's update-path
/// legacy tolerance does NOT relax the registration direction.
#[tokio::test]
async fn test_rfc7591_rejects_code_response_without_authorization_code_grant() {
    let (app, _state) = test_app().await;

    let body = serde_json::json!({
        "grant_types": ["client_credentials"],
        "response_types": ["code"],
    });
    let (status, body) = http_post_json(&app, "/oauth/register", &body.to_string(), &[]).await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a new `client_credentials` + `response_types: [\"code\"]` registration \
         must be rejected by the reverse consistency check: {body}"
    );
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_client_metadata");
    assert!(
        json["error_description"]
            .as_str()
            .is_some_and(|d| d.contains("response_types includes 'code'")),
        "the rejection must come from the reverse consistency check: {body}"
    );
}

#[tokio::test]
async fn test_rfc7591_register_echoes_metadata() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "echo").await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "client_name": "Echo Test App",
        "scope": "openid profile email",
        "contacts": ["admin@example.com", "security@example.com"],
        "software_id": "echo-test-id",
        "software_version": "1.2.3"
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(status, StatusCode::CREATED);
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");

    assert_eq!(json["client_name"], "Echo Test App");
    assert_eq!(json["scope"], "openid profile email");
    assert_eq!(json["contacts"].as_array().unwrap().len(), 2);
    assert_eq!(json["software_id"], "echo-test-id");
    assert_eq!(json["software_version"], "1.2.3");
}

// ========================================================================
// Response headers — RFC 7591 Section 3.2.1
// ========================================================================

#[tokio::test]
async fn test_rfc7591_response_cache_headers() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "cache").await;

    let body = serde_json::json!({
        "grant_types": ["client_credentials"],
        "response_types": [],
        "client_name": "Cache Test"
    });

    let resp = http_request_full(
        &app,
        "POST",
        "/oauth/register",
        Some(body.to_string()),
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &auth),
        ],
    )
    .await;

    assert_eq!(resp.status, StatusCode::CREATED);
    assert_eq!(
        resp.headers
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-cache, no-store, must-revalidate"),
        "RFC 7591 Section 3.2.1: Cache-Control: no-store"
    );
    assert_eq!(
        resp.headers.get("pragma").and_then(|v| v.to_str().ok()),
        Some("no-cache"),
        "RFC 7591 Section 3.2.1: Pragma: no-cache"
    );
}

#[tokio::test]
async fn test_rfc7591_response_content_type() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "ctype").await;

    let body = serde_json::json!({
        "grant_types": ["client_credentials"],
        "response_types": [],
        "client_name": "Content Type Test"
    });

    let resp = http_request_full(
        &app,
        "POST",
        "/oauth/register",
        Some(body.to_string()),
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &auth),
        ],
    )
    .await;

    assert_eq!(resp.status, StatusCode::CREATED);
    let ct = resp
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok());
    assert!(
        ct.is_some_and(|s| s.contains("application/json")),
        "Response must be application/json, got: {ct:?}"
    );
}

// ========================================================================
// Additional happy paths — grant types, auth methods, redirect URIs
// ========================================================================

/// `client_secret_post` auth method should succeed and issue a secret.
#[tokio::test]
async fn test_rfc7591_register_client_secret_post() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "secret-post").await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "token_endpoint_auth_method": "client_secret_post",
        "client_name": "Secret Post App"
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(status, StatusCode::CREATED);
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["token_endpoint_auth_method"], "client_secret_post");
    assert!(
        json["client_secret"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "client_secret_post must receive a secret"
    );
    assert_eq!(json["client_secret_expires_at"], 0);
}

/// `private_key_jwt` with inline JWKS should succeed without a secret.
#[tokio::test]
async fn test_rfc7591_register_private_key_jwt_with_jwks() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "pkjwt-jwks").await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "token_endpoint_auth_method": "private_key_jwt",
        "jwks": {
            "keys": [{
                "kty": "EC",
                "crv": "P-256",
                "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
                "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
                "use": "sig",
                "alg": "ES256"
            }]
        },
        "client_name": "PKJ App"
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::CREATED,
        "private_key_jwt with JWKS → 201: {body}"
    );
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["token_endpoint_auth_method"], "private_key_jwt");
    // private_key_jwt → no client_secret
    assert!(
        json.get("client_secret").is_none(),
        "private_key_jwt must not have client_secret"
    );
    assert!(json["jwks"].is_object(), "JWKS must be echoed back");
}

/// `private_key_jwt` with `jwks_uri` should succeed.
#[tokio::test]
async fn test_rfc7591_register_private_key_jwt_with_jwks_uri() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "pkjwt-uri").await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "token_endpoint_auth_method": "private_key_jwt",
        "jwks_uri": "https://example.com/.well-known/jwks.json",
        "client_name": "PKJ URI App"
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(status, StatusCode::CREATED);
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["token_endpoint_auth_method"], "private_key_jwt");
    assert_eq!(
        json["jwks_uri"],
        "https://example.com/.well-known/jwks.json"
    );
}

/// Device code grant type should succeed without redirect URIs.
#[tokio::test]
async fn test_rfc7591_register_device_code_grant() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "device").await;

    let body = serde_json::json!({
        "grant_types": ["urn:ietf:params:oauth:grant-type:device_code"],
        "response_types": [],
        "client_name": "Device App"
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::CREATED,
        "Device code grant → 201: {body}"
    );
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let grant_types = json["grant_types"].as_array().unwrap();
    assert!(
        grant_types
            .iter()
            .any(|g| g == "urn:ietf:params:oauth:grant-type:device_code")
    );
}

/// Multiple redirect URIs should succeed.
#[tokio::test]
async fn test_rfc7591_register_multiple_redirect_uris() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "multi-uri").await;

    let body = serde_json::json!({
        "redirect_uris": [
            "https://example.com/callback",
            "https://example.com/auth/complete",
            "https://staging.example.com/callback"
        ],
        "client_name": "Multi URI App"
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(status, StatusCode::CREATED);
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let uris = json["redirect_uris"].as_array().unwrap();
    assert_eq!(uris.len(), 3, "All 3 redirect URIs must be echoed back");
}

/// Custom scheme redirect URI for native apps should succeed (RFC 8252).
#[tokio::test]
async fn test_rfc7591_register_custom_scheme_redirect_uri() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "custom-scheme").await;

    let body = serde_json::json!({
        "redirect_uris": ["com.example.myapp://auth/callback"],
        "token_endpoint_auth_method": "none",
        "client_name": "Native Custom Scheme App"
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(status, StatusCode::CREATED, "Custom scheme → 201: {body}");
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let uris = json["redirect_uris"].as_array().unwrap();
    assert!(
        uris.iter()
            .any(|u| u == "com.example.myapp://auth/callback")
    );
}

/// Public client with HTTPS redirect should be inferred as SPA type.
#[tokio::test]
async fn test_rfc7591_register_public_spa_client() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "spa").await;

    let body = serde_json::json!({
        "redirect_uris": ["https://app.example.com/callback"],
        "token_endpoint_auth_method": "none",
        "client_name": "SPA App"
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(status, StatusCode::CREATED);
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["token_endpoint_auth_method"], "none");
    // Public client → no secret
    assert!(json.get("client_secret").is_none());
}

/// HTTPS metadata URI fields should be echoed back when valid.
#[tokio::test]
async fn test_rfc7591_register_with_metadata_uris() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "meta-uris").await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "client_name": "URI Fields App",
        "client_uri": "https://example.com",
        "logo_uri": "https://example.com/logo.png",
        "tos_uri": "https://example.com/tos",
        "policy_uri": "https://example.com/privacy"
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(status, StatusCode::CREATED);
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["client_uri"], "https://example.com");
    assert_eq!(json["logo_uri"], "https://example.com/logo.png");
    assert_eq!(json["tos_uri"], "https://example.com/tos");
    assert_eq!(json["policy_uri"], "https://example.com/privacy");
}

/// Response must include `client_id_issued_at` and `registration_client_uri`.
#[tokio::test]
async fn test_rfc7591_response_includes_issued_at_and_client_uri() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "issued-at").await;

    let body = serde_json::json!({
        "grant_types": ["client_credentials"],
        "response_types": [],
        "client_name": "Issued At Test"
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(status, StatusCode::CREATED);
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");

    // client_id_issued_at must be a positive epoch timestamp
    let issued_at = json["client_id_issued_at"]
        .as_i64()
        .expect("client_id_issued_at must be an integer");
    assert!(
        issued_at > 0,
        "client_id_issued_at must be a positive epoch timestamp"
    );

    // registration_client_uri must contain the client_id
    let client_id = json["client_id"].as_str().unwrap();
    let reg_uri = json["registration_client_uri"]
        .as_str()
        .expect("registration_client_uri must be present");
    assert!(
        reg_uri.contains(client_id),
        "registration_client_uri must contain client_id: {reg_uri}"
    );
    assert!(
        reg_uri.contains("/oauth/register/"),
        "registration_client_uri must use /oauth/register/ path: {reg_uri}"
    );
}

/// Registered client must be persisted in the database.
#[tokio::test]
async fn test_rfc7591_registered_client_persisted_in_db() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "persist").await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "client_name": "Persisted App",
        "software_id": "persist-test-sw",
        "software_version": "2.0.0"
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(status, StatusCode::CREATED);
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let client_id = json["client_id"].as_str().unwrap();

    // Verify the client exists in the database
    let db_client = db::get_oauth_client_by_client_id(&state.store, client_id)
        .await
        .expect("DB lookup should succeed")
        .expect("Client must exist in DB");

    assert_eq!(db_client.client_id, client_id);
    assert_eq!(db_client.name, "Persisted App");
    assert_eq!(
        db_client.registration_source,
        Some(RegistrationSource::Dynamic)
    );
    assert_eq!(db_client.software_id.as_deref(), Some("persist-test-sw"));
    assert_eq!(db_client.software_version.as_deref(), Some("2.0.0"));
    assert!(
        db_client.registration_access_token_hash.is_some(),
        "Registration access token hash must be stored"
    );
}

// ========================================================================
// Validation error cases
// ========================================================================

#[tokio::test]
async fn test_rfc7591_rejects_implicit_grant() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "implicit").await;

    let body = serde_json::json!({
        "grant_types": ["implicit"],
        "redirect_uris": ["https://example.com/callback"]
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_client_metadata");
}

/// Register a `private_key_jwt` client whose only key is an RSA key with
/// modulus `n`.
async fn register_with_rsa_key(n: &str, name: &str) -> (StatusCode, serde_json::Value) {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, name).await;
    let body = serde_json::json!({
        "token_endpoint_auth_method": "private_key_jwt",
        "grant_types": ["urn:ietf:params:oauth:grant-type:fido2-assertion"],
        "response_types": [],
        "jwks": {"keys": [{"kty": "RSA", "alg": "RS256", "use": "sig", "n": n, "e": "AQAB"}]},
        "vouch_platform": "linux"
    });
    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;
    (status, serde_json::from_str(&body).expect("Valid JSON"))
}

// RFC 7518 §3.3: "A key of size 2048 bits or larger MUST be used with these
// algorithms." A client whose only key is smaller could never authenticate:
// the RS256 verifier refuses the modulus. RFC 7591 §3.2.2: the rejection is
// `invalid_client_metadata`.
#[tokio::test]
async fn test_rfc7591_rejects_rsa_key_below_2048_bits() {
    let (status, json) = register_with_rsa_key(TEST_JWK_RSA_N, "rsa-2048").await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "control, a 2048-bit key: {json}"
    );

    let small = URL_SAFE_NO_PAD.encode([0xFF_u8; 128]);
    let (status, json) = register_with_rsa_key(&small, "rsa-1024").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    assert_eq!(json["error"], "invalid_client_metadata", "{json}");
}

#[tokio::test]
async fn test_rfc7591_rejects_token_response_type() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "token-rt").await;

    let body = serde_json::json!({
        "response_types": ["token"],
        "redirect_uris": ["https://example.com/callback"]
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_client_metadata");
}

#[tokio::test]
async fn test_rfc7591_rejects_unsupported_grant_type() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "password-gt").await;

    let body = serde_json::json!({
        "grant_types": ["password"],
        "redirect_uris": ["https://example.com/callback"]
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_client_metadata");
}

#[tokio::test]
async fn test_rfc7591_rejects_auth_code_without_redirect_uris() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "no-redirect").await;

    let body = serde_json::json!({
        "grant_types": ["authorization_code"],
        "client_name": "No Redirect"
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_client_metadata");
}

#[tokio::test]
async fn test_rfc7591_rejects_http_non_loopback_redirect_uri() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "http-redirect").await;

    let body = serde_json::json!({
        "redirect_uris": ["http://example.com/callback"],
        "client_name": "Bad Redirect"
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_redirect_uri");
}

#[tokio::test]
async fn test_rfc7591_rejects_redirect_uri_with_fragment() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "fragment").await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback#section"],
        "client_name": "Fragment App"
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_redirect_uri");
}

#[tokio::test]
async fn test_rfc7591_rejects_both_jwks_and_jwks_uri() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "both-jwks").await;

    let body = serde_json::json!({
        "grant_types": ["client_credentials"],
        "response_types": [],
        "jwks": {"keys": [{"kty": "RSA", "n": "abc", "e": "AQAB"}]},
        "jwks_uri": "https://example.com/.well-known/jwks.json"
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_client_metadata");
}

#[tokio::test]
async fn test_rfc7591_rejects_unknown_auth_method() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "bad-auth").await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "token_endpoint_auth_method": "magic_beans"
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_client_metadata");
}

#[tokio::test]
async fn test_rfc7591_rejects_private_key_jwt_without_jwks() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "pkjwt-no-jwks").await;

    let body = serde_json::json!({
        "grant_types": ["client_credentials"],
        "response_types": [],
        "token_endpoint_auth_method": "private_key_jwt"
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_client_metadata");
}

#[tokio::test]
async fn test_rfc7591_rejects_invalid_contact_email() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "bad-contact").await;

    let body = serde_json::json!({
        "grant_types": ["client_credentials"],
        "response_types": [],
        "contacts": ["not-an-email"]
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_client_metadata");
}

#[tokio::test]
async fn test_rfc7591_rejects_http_client_uri() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "http-uri").await;

    let body = serde_json::json!({
        "grant_types": ["client_credentials"],
        "response_types": [],
        "client_uri": "http://example.com"
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_client_metadata");
}

#[tokio::test]
async fn test_rfc7591_rejects_fapi_without_private_key_jwt() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "fapi-bad").await;

    let body = serde_json::json!({
        "grant_types": ["client_credentials"],
        "response_types": [],
        "dpop_bound_access_tokens": true,
        "token_endpoint_auth_method": "client_secret_basic"
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_client_metadata");
}

// ========================================================================
// FAPI 2.0 JWKS algorithm usability — a client that registers as FAPI 2.0
// with a JWKS containing no key usable under ES256/PS256/EdDSA would be
// unable to authenticate at the token endpoint from the moment it's created.
// See JwkSet::has_client_assertion_key.
// ========================================================================

#[tokio::test]
async fn test_rfc7591_rejects_fapi_registration_with_rs256_only_jwks() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "fapi-rs256-only").await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "dpop_bound_access_tokens": true,
        "token_endpoint_auth_method": "private_key_jwt",
        "jwks": {
            "keys": [{"kty": "RSA", "alg": "RS256", "n": TEST_JWK_RSA_N, "e": "AQAB"}]
        }
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "RS256-only JWKS must be rejected for a FAPI 2.0 registration: {body}"
    );
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_client_metadata");
}

#[tokio::test]
async fn test_rfc7591_accepts_fapi_registration_with_unpinned_rsa_jwks() {
    // An RSA key with no `alg` constraint is usable with PS256, so it must
    // not be rejected the same way an alg: RS256 key is.
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "fapi-rsa-unpinned").await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "dpop_bound_access_tokens": true,
        "token_endpoint_auth_method": "private_key_jwt",
        "jwks": {
            "keys": [{"kty": "RSA", "n": TEST_JWK_RSA_N, "e": "AQAB"}]
        }
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::CREATED,
        "an unpinned RSA key must pass FAPI 2.0 registration: {body}"
    );
}

#[tokio::test]
async fn test_rfc7591_accepts_fapi_mtls_registration_with_rs256_alg_pinned_x5c_jwks() {
    // RFC 8705 §2.2.2: a self_signed_tls_client_auth JWKS conveys the
    // client's certificate via x5c; alg/kty are "not utilized in this
    // context". The FAPI client-assertion algorithm guard must not apply to
    // this auth method — it exists for private_key_jwt's signing keys.
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "fapi-mtls-rs256-alg").await;

    let cert_der = make_test_cert_der("fapi-mtls-client");
    let x5c_b64 = base64::engine::general_purpose::STANDARD.encode(&cert_der);

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "dpop_bound_access_tokens": true,
        "token_endpoint_auth_method": "self_signed_tls_client_auth",
        "jwks": {
            "keys": [{"kty": "RSA", "alg": "RS256", "x5c": [x5c_b64]}]
        }
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::CREATED,
        "mTLS FAPI registration with an alg-pinned x5c JWKS must succeed: {body}"
    );
}

/// RFC 7591 §3.2.1: "the authorization server MUST return all registered
/// metadata about this client." A `tls_client_auth` registration carrying a
/// certificate-subject DN must echo that DN in the 201 response, and the four
/// unused RFC 8705 §2.1.2 parameters plus the cert-bound flag must be omitted.
#[tokio::test]
async fn test_rfc7591_registration_response_echoes_tls_client_auth_identity() {
    let (app, _state) = test_app().await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "client_name": "mTLS Identity Echo Client",
        "token_endpoint_auth_method": "tls_client_auth",
        "tls_client_auth_subject_dn": "CN=mtls-echo.example.com"
    });

    let (status, body) = http_post_json(&app, "/oauth/register", &body.to_string(), &[]).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "tls_client_auth registration must succeed: {body}"
    );

    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    // RFC 8705 §2.1.2: the registered subject DN is echoed verbatim.
    assert_eq!(
        json["tls_client_auth_subject_dn"].as_str(),
        Some("CN=mtls-echo.example.com"),
        "the registered subject DN must be echoed: {json}"
    );
    // The four unused RFC 8705 §2.1.2 parameters and the cert-bound flag are
    // absent (None → omitted), and so is the unrelated DPoP flag.
    for field in [
        "tls_client_auth_san_dns",
        "tls_client_auth_san_uri",
        "tls_client_auth_san_ip",
        "tls_client_auth_san_email",
        "tls_client_certificate_bound_access_tokens",
        "dpop_bound_access_tokens",
    ] {
        assert!(
            json.get(field).is_none_or(serde_json::Value::is_null),
            "{field} must be absent when not registered, got: {json}"
        );
    }
}

/// RFC 7591 §3.2.1 must-echo applies to `tls_client_certificate_bound_access_tokens`
/// (RFC 8705 §3) too: a cert-bound `self_signed_tls_client_auth` registration
/// must echo `tls_client_certificate_bound_access_tokens: true`, and the five
/// unused RFC 8705 §2.1.2 parameters must be omitted.
#[tokio::test]
async fn test_rfc7591_registration_response_echoes_tls_certificate_bound_flag() {
    let (app, _state) = test_app().await;

    let cert_der = make_test_cert_der("rfc7591-cert-bound-echo");
    let x5c_b64 = base64::engine::general_purpose::STANDARD.encode(&cert_der);

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "client_name": "Cert-Bound Echo Client",
        "token_endpoint_auth_method": "self_signed_tls_client_auth",
        "tls_client_certificate_bound_access_tokens": true,
        "jwks": {
            "keys": [{"kty": "RSA", "alg": "RS256", "x5c": [x5c_b64]}]
        }
    });

    let (status, body) = http_post_json(&app, "/oauth/register", &body.to_string(), &[]).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "cert-bound mTLS registration must succeed: {body}"
    );

    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    // RFC 8705 §3: the certificate-bound flag is echoed as a JSON boolean.
    assert_eq!(
        json["tls_client_certificate_bound_access_tokens"], true,
        "tls_client_certificate_bound_access_tokens must be echoed when set: {json}"
    );
    // The five RFC 8705 §2.1.2 parameters and the DPoP flag are absent.
    for field in [
        "tls_client_auth_subject_dn",
        "tls_client_auth_san_dns",
        "tls_client_auth_san_uri",
        "tls_client_auth_san_ip",
        "tls_client_auth_san_email",
        "dpop_bound_access_tokens",
    ] {
        assert!(
            json.get(field).is_none_or(serde_json::Value::is_null),
            "{field} must be absent when not registered, got: {json}"
        );
    }
}

/// RFC 7591 §3.2.1: "the authorization server MUST return all registered
/// metadata about this client." `application_type` is registered metadata the
/// server stores and enforces (`OAuthClientType::requires_pkce` drives PKCE
/// independent of confidentiality, `reject_immutable_changes` refuses a PUT
/// that changes it), so it must be echoed.
///
/// The bug scenario — a native client registered with a per-instance secret
/// (RFC 8252 §8.4) — is confidential by `client_type()` yet PKCE-mandatory by
/// `application_type.requires_pkce()`. Every other response signal (a present
/// `client_secret`, `token_endpoint_auth_method: "client_secret_basic"`)
/// tells the client PKCE is optional; only `application_type: "native"`
/// reveals it is required. Server-inferred `Spa`/`Service` types are not valid
/// OIDC `application_type` values, so the field must be omitted for them.
#[tokio::test]
async fn test_rfc7591_registration_response_echoes_application_type() {
    let (app, _state) = test_app().await;

    // The bug scenario: native + client_secret_basic. Confidential and
    // secret-bearing, yet PKCE-mandatory — the response must surface both.
    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "client_name": "Native With Secret",
        "application_type": "native",
        "token_endpoint_auth_method": "client_secret_basic"
    });
    let (status, resp) = http_post_json(&app, "/oauth/register", &body.to_string(), &[]).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "native + client_secret_basic must register (RFC 8252 §8.4): {resp}"
    );
    let json: serde_json::Value = serde_json::from_str(&resp).expect("Valid JSON");
    assert_eq!(
        json["application_type"].as_str(),
        Some("native"),
        "application_type must echo the declared native value, the only signal that \
         PKCE is mandatory for this secret-bearing client: {json}"
    );
    assert!(
        json.get("client_secret").is_some(),
        "a secret must be issued for client_secret_basic: {json}"
    );
    assert_eq!(
        json["token_endpoint_auth_method"].as_str(),
        Some("client_secret_basic"),
        "token_endpoint_auth_method must echo the secret method: {json}"
    );

    // A declared web client echoes "web".
    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "client_name": "Web Echo",
        "application_type": "web"
    });
    let (status, resp) = http_post_json(&app, "/oauth/register", &body.to_string(), &[]).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "web registration must succeed: {resp}"
    );
    let json: serde_json::Value = serde_json::from_str(&resp).expect("Valid JSON");
    assert_eq!(
        json["application_type"].as_str(),
        Some("web"),
        "application_type must echo the declared web value: {json}"
    );

    // A server-inferred Spa (public, non-native redirect) does NOT echo a
    // value — Spa is not a valid OIDC application_type.
    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "client_name": "Inferred Spa",
        "token_endpoint_auth_method": "none"
    });
    let (status, resp) = http_post_json(&app, "/oauth/register", &body.to_string(), &[]).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "spa registration must succeed: {resp}"
    );
    let json: serde_json::Value = serde_json::from_str(&resp).expect("Valid JSON");
    assert!(
        json.get("application_type")
            .is_none_or(serde_json::Value::is_null),
        "application_type must be omitted for an inferred Spa client, not sent as a \
         non-OIDC value: {json}"
    );

    // A server-inferred Service (client_credentials only, secret-bearing)
    // likewise does not echo application_type.
    let body = serde_json::json!({
        "redirect_uris": [],
        "response_types": [],
        "client_name": "Inferred Service",
        "grant_types": ["client_credentials"],
        "token_endpoint_auth_method": "client_secret_basic"
    });
    let (status, resp) = http_post_json(&app, "/oauth/register", &body.to_string(), &[]).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "service registration must succeed: {resp}"
    );
    let json: serde_json::Value = serde_json::from_str(&resp).expect("Valid JSON");
    assert!(
        json.get("application_type")
            .is_none_or(serde_json::Value::is_null),
        "application_type must be omitted for an inferred Service client, not sent as \
         a non-OIDC value: {json}"
    );
}

#[tokio::test]
async fn test_rfc7591_accepts_non_fapi_registration_with_rs256_only_jwks() {
    // RFC 7523 does not restrict client-assertion algorithms; non-FAPI
    // clients keep RS256. Symmetric with the existing PUT-side test
    // (test_rfc7592_put_accepts_rs256_only_jwks_for_non_fapi_client).
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "nonfapi-rs256-only").await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "token_endpoint_auth_method": "private_key_jwt",
        "jwks": {
            "keys": [{"kty": "RSA", "alg": "RS256", "n": TEST_JWK_RSA_N, "e": "AQAB"}]
        }
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::CREATED,
        "RS256 must remain unrestricted for a non-FAPI registration: {body}"
    );
}

// RFC 7591 §3.2.2: "invalid_client_metadata  The value of one of the client
// metadata fields is invalid and the server has rejected this request."
// A standard-profile private_key_jwt client whose only key is an encryption
// key can never sign a client assertion, so registration refuses it just as
// the RFC 7592 PUT does (test_rfc7592_put_rejects_unusable_jwks_for_non_fapi_private_key_jwt_client).
#[tokio::test]
async fn test_rfc7591_rejects_non_fapi_registration_with_enc_only_jwks() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "nonfapi-enc-only").await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "token_endpoint_auth_method": "private_key_jwt",
        "jwks": {
            "keys": [{"kty": "EC", "x": TEST_JWK_EC_X, "y": TEST_JWK_EC_Y, "crv": "P-256", "use": "enc"}]
        }
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "an encryption-only JWKS cannot authenticate a private_key_jwt client: {body}"
    );
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_client_metadata");
}

// RFC 7518 §6.2.1.2 and §6.3.1: an EC key's coordinates "MUST be the full
// size of a coordinate for the curve", and "The following members MUST be
// present for RSA public keys". A key failing either can never verify a
// client assertion, so registration refuses it with invalid_client_metadata
// (RFC 7591 §3.2.2) instead of accepting a client the token endpoint rejects.
#[tokio::test]
async fn test_rfc7591_rejects_jwks_whose_only_key_cannot_be_built() {
    let (app, state) = test_app().await;
    let short_x = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRV";
    let off_curve_y = TEST_JWK_EC_X;
    let malformed = [
        serde_json::json!({"kty": "EC", "alg": "ES256", "crv": "P-256"}),
        serde_json::json!({"kty": "EC", "crv": "P-256", "x": short_x, "y": TEST_JWK_EC_Y}),
        serde_json::json!({"kty": "EC", "crv": "P-256", "x": TEST_JWK_EC_X, "y": off_curve_y}),
        serde_json::json!({"kty": "RSA", "alg": "PS256"}),
        serde_json::json!({"kty": "RSA", "n": "n", "e": "AQAB"}),
        serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "AAAA"}),
    ];
    for (i, key) in malformed.iter().enumerate() {
        let auth = bearer_token_unique(&state, &format!("unbuildable-{i}")).await;
        let body = serde_json::json!({
            "redirect_uris": ["https://example.com/callback"],
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks": {"keys": [key]}
        });
        let (status, body) = http_post_json(
            &app,
            "/oauth/register",
            &body.to_string(),
            &[("Authorization", &auth)],
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{key} cannot verify a client assertion, so registration refuses it: {body}"
        );
        let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert_eq!(json["error"], "invalid_client_metadata");
    }
}

#[tokio::test]
async fn test_rfc7591_accepts_fapi_registration_with_jwks_uri_only() {
    // A remote jwks_uri can't be inspected synchronously, so the algorithm
    // guard only applies to an inline jwks — documented scope limit, not a gap.
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "fapi-jwks-uri-only").await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "dpop_bound_access_tokens": true,
        "token_endpoint_auth_method": "private_key_jwt",
        "jwks_uri": "https://example.com/.well-known/jwks.json"
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::CREATED,
        "a jwks_uri-only FAPI registration must not be blocked by the inline-only guard: {body}"
    );
}

// ========================================================================
// RFC 8705 §2.2.2: self_signed_tls_client_auth's certificate is carried in
// the JWKS's x5c member, so — unlike tls_client_auth, which authenticates
// via PKI subject DN/SAN — it needs key material to authenticate at all,
// FAPI or not.
// ========================================================================

#[tokio::test]
async fn test_rfc7591_rejects_self_signed_registration_without_jwks() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "self-signed-no-jwks").await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "token_endpoint_auth_method": "self_signed_tls_client_auth",
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "self_signed_tls_client_auth without jwks or jwks_uri must be rejected: {body}"
    );
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_client_metadata");
}

#[tokio::test]
async fn test_rfc7591_accepts_self_signed_registration_with_jwks_uri_only() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "self-signed-jwks-uri").await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "token_endpoint_auth_method": "self_signed_tls_client_auth",
        "jwks_uri": "https://example.com/.well-known/jwks.json"
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::CREATED,
        "self_signed_tls_client_auth with jwks_uri only must be accepted: {body}"
    );
}

#[tokio::test]
async fn test_rfc7591_rejects_self_signed_registration_with_certificate_less_jwks() {
    // `JwkSet::has_x5c`: a self-signed client's inline JWKS carrying no x5c
    // passes the bare presence check but leaves the client unable to ever
    // complete mTLS authentication — verify_self_signed_tls_client_auth
    // (services/oidc/mtls.rs) matches only on x5c.
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "self-signed-no-x5c").await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "token_endpoint_auth_method": "self_signed_tls_client_auth",
        "jwks": {"keys": [{"kty": "RSA", "n": TEST_JWK_RSA_N, "e": "AQAB"}]}
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a certificate-less JWKS must be rejected for self_signed_tls_client_auth: {body}"
    );
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_client_metadata");
}

#[tokio::test]
async fn test_rfc7591_accepts_self_signed_registration_with_x5c_jwks() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "self-signed-with-x5c").await;

    let cert_der = make_test_cert_der("self-signed-with-x5c-client");
    let x5c_b64 = base64::engine::general_purpose::STANDARD.encode(&cert_der);
    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "token_endpoint_auth_method": "self_signed_tls_client_auth",
        "jwks": {"keys": [{"kty": "RSA", "x5c": [x5c_b64]}]}
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::CREATED,
        "an x5c-bearing JWKS must be accepted for self_signed_tls_client_auth: {body}"
    );
}

#[tokio::test]
async fn test_rfc7591_accepts_tls_client_auth_registration_without_jwks() {
    // tls_client_auth authenticates via PKI subject DN/SAN, not a JWKS — it
    // must remain unaffected by the self_signed_tls_client_auth requirement.
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "tls-client-auth-no-jwks").await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "token_endpoint_auth_method": "tls_client_auth",
        "tls_client_auth_subject_dn": "CN=test-client"
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::CREATED,
        "tls_client_auth without a JWKS must remain accepted: {body}"
    );
}

// RFC 7591 §2: "The authorization server MAY reject any requested client
// metadata values ... by returning an error response as described in Section
// 3.2.2." Without client CAs a tls_client_auth client could never
// authenticate (RFC 8705 §2.1 needs a validated chain), so it is refused.
#[tokio::test]
async fn test_rfc7591_refuses_tls_client_auth_without_client_ca() {
    let (app, state) = test_app_without_client_ca().await;
    let auth = bearer_token_unique(&state, "tls-client-auth-no-ca").await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "token_endpoint_auth_method": "tls_client_auth",
        "tls_client_auth_subject_dn": "CN=test-client"
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let error: serde_json::Value = serde_json::from_str(&body).expect("JSON");
    assert_eq!(error["error"], "invalid_client_metadata", "{body}");
}

#[tokio::test]
async fn test_rfc7591_empty_optional_strings_are_not_stored() {
    // An empty string is a third state next to "absent" and "set" that means
    // nothing the two do not, so it is not persisted. These four fields have no
    // validator to reject one, unlike logo_uri or application_type.
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "empty-optional-strings").await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "client_name": "",
        "scope": "",
        "software_id": "",
        "software_version": ""
    });

    let (status, resp) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "Registration failed: {resp}");

    let json: serde_json::Value = serde_json::from_str(&resp).expect("Valid JSON");
    let client_id = json["client_id"].as_str().expect("client_id");

    let stored = db::get_oauth_client_by_client_id(&state.store, client_id)
        .await
        .expect("lookup ok")
        .expect("client exists");

    // The name column is non-nullable, so an emptied client_name takes the same
    // fallback an omitted one does.
    assert_eq!(stored.name, "Unnamed Client");
    assert_eq!(stored.software_id, None, "software_id is indexed");
    assert_eq!(stored.software_version, None);

    // `scope` lives in the cosmetic-metadata blob, where absent means no key.
    let metadata = stored
        .registration_metadata
        .unwrap_or(serde_json::Value::Null);
    assert!(
        metadata.get("scope").is_none(),
        "an empty scope must not be stored: {metadata}"
    );
}

#[tokio::test]
async fn test_rfc7591_empty_arrays_are_not_stored() {
    // Same reasoning as the empty strings: an empty list is not a different
    // state from an absent one. `post_logout_redirect_uris` already did this.
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "empty-arrays").await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "contacts": [],
        "request_uris": [],
        "post_logout_redirect_uris": []
    });

    let (status, resp) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "Registration failed: {resp}");

    let json: serde_json::Value = serde_json::from_str(&resp).expect("Valid JSON");
    let client_id = json["client_id"].as_str().expect("client_id");

    let stored = db::get_oauth_client_by_client_id(&state.store, client_id)
        .await
        .expect("lookup ok")
        .expect("client exists");

    assert_eq!(stored.request_uris, None);
    assert_eq!(stored.post_logout_redirect_uris, None);
    let metadata = stored
        .registration_metadata
        .unwrap_or(serde_json::Value::Null);
    assert!(
        metadata.get("contacts").is_none(),
        "an empty contacts list must not be stored: {metadata}"
    );
}

/// An empty-string member of an array is refused outright rather than dropped,
/// because each of these fields has a validator that an empty value fails.
#[tokio::test]
async fn test_rfc7591_rejects_empty_array_members() {
    for (field, value) in [
        ("contacts", serde_json::json!(["", "", ""])),
        ("contacts", serde_json::json!(["", "ok@example.com"])),
        ("request_uris", serde_json::json!([""])),
        ("grant_types", serde_json::json!([""])),
    ] {
        let (app, state) = test_app().await;
        let auth = bearer_token_unique(&state, &format!("empty-member-{field}")).await;
        let mut body = serde_json::json!({"redirect_uris": ["https://example.com/callback"]});
        body[field] = value.clone();

        let (status, resp) = http_post_json(
            &app,
            "/oauth/register",
            &body.to_string(),
            &[("Authorization", &auth)],
        )
        .await;

        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{field}={value} must be refused, got: {resp}"
        );
        let json: serde_json::Value = serde_json::from_str(&resp).expect("Valid JSON");
        assert_eq!(json["error"], "invalid_client_metadata");
    }
}

/// RFC 3986 §3.1: "Although schemes are case-insensitive, the canonical form
/// is lowercase". A `request_uris` entry whose scheme is `HTTPS://` (or any
/// mixed case) is admitted the same way an `HTTPS://` `jwks_uri` is — the
/// case-sensitive `starts_with("https://")` gate previously rejected it with
/// `invalid_client_metadata`.
#[tokio::test]
async fn test_rfc7591_accepts_uppercase_scheme_request_uri() {
    let (app, state) = test_app().await;

    // An uppercase-scheme request_uri must be admitted (the bug: rejected).
    let (status_upper, body_upper) = http_post_json(
        &app,
        "/oauth/register",
        &serde_json::json!({
            "redirect_uris": ["https://example.com/callback"],
            "client_name": "Uppercase Scheme Request URI",
            "request_uris": ["HTTPS://example.com/req.jwt"]
        })
        .to_string(),
        &[],
    )
    .await;
    assert_eq!(
        status_upper,
        StatusCode::CREATED,
        "RFC 3986 §3.1: an HTTPS:// request_uri must be admitted: {body_upper}"
    );

    let client_id =
        serde_json::from_str::<serde_json::Value>(&body_upper).expect("Valid JSON")["client_id"]
            .as_str()
            .expect("client_id")
            .to_string();

    // The admitted entry is stored verbatim (registered casing preserved),
    // exactly like a lowercase entry — only the admission check is
    // case-insensitive; the authorize-time allowlist normalizes for matching.
    let stored = db::get_oauth_client_by_client_id(&state.store, &client_id)
        .await
        .expect("lookup ok")
        .expect("client exists");
    assert_eq!(
        stored.request_uris.as_deref(),
        Some(["HTTPS://example.com/req.jwt".to_string()].as_slice()),
        "the uppercase-scheme request_uri must be stored: {stored:?}"
    );

    // A lowercase `https://` baseline is admitted (control).
    let (status_lower, body_lower) = http_post_json(
        &app,
        "/oauth/register",
        &serde_json::json!({
            "redirect_uris": ["https://example.com/callback"],
            "client_name": "Lowercase Scheme Request URI",
            "request_uris": ["https://example.com/req.jwt"]
        })
        .to_string(),
        &[],
    )
    .await;
    assert_eq!(
        status_lower,
        StatusCode::CREATED,
        "lowercase https:// baseline must be admitted: {body_lower}"
    );

    // An `HTTP://` (non-https) scheme is still rejected, regardless of case.
    let (status_http, body_http) = http_post_json(
        &app,
        "/oauth/register",
        &serde_json::json!({
            "redirect_uris": ["https://example.com/callback"],
            "client_name": "HTTP Scheme Request URI",
            "request_uris": ["HTTP://example.com/req.jwt"]
        })
        .to_string(),
        &[],
    )
    .await;
    assert_eq!(
        status_http,
        StatusCode::BAD_REQUEST,
        "an HTTP:// (non-https) scheme must be rejected: {body_http}"
    );
    let json: serde_json::Value = serde_json::from_str(&body_http).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_client_metadata");
}

/// The five RFC 8705 §2.1.2 certificate-subject parameters, each of which must
/// carry the empty-is-absent rule.
const IDENTITY_FIELDS: [&str; 5] = [
    "tls_client_auth_subject_dn",
    "tls_client_auth_san_dns",
    "tls_client_auth_san_email",
    "tls_client_auth_san_uri",
    "tls_client_auth_san_ip",
];

/// A legal value for each parameter, so a single-field registration is accepted.
const IDENTITY_VALUES: [&str; 5] = [
    "CN=test-client",
    "client.example.com",
    "client@example.com",
    "https://client.example.com/",
    "198.51.100.7",
];

/// Every one of the five parameters carries the empty-is-absent rule, not just
/// the first. A missing `deserialize_with` on any of them would leave that
/// field satisfying the one-field rule with an unmatchable empty subject.
#[tokio::test]
async fn test_rfc7591_empty_is_absent_for_every_identity_field() {
    for field in IDENTITY_FIELDS {
        let (app, state) = test_app().await;
        let auth = bearer_token_unique(&state, &format!("empty-{field}")).await;
        let mut body = serde_json::json!({
            "redirect_uris": ["https://example.com/callback"],
            "token_endpoint_auth_method": "tls_client_auth"
        });
        body[field] = serde_json::json!("");

        let (status, resp) = http_post_json(
            &app,
            "/oauth/register",
            &body.to_string(),
            &[("Authorization", &auth)],
        )
        .await;

        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "an empty {field} must not count as present, got: {resp}"
        );
    }
}

/// The converse: each parameter on its own is a complete registration, so the
/// empty-is-absent rule has not started swallowing legitimate values.
#[tokio::test]
async fn test_rfc7591_each_identity_field_suffices_alone() {
    for (field, value) in IDENTITY_FIELDS.iter().zip(IDENTITY_VALUES) {
        let (app, state) = test_app().await;
        let auth = bearer_token_unique(&state, &format!("single-{field}")).await;
        let mut body = serde_json::json!({
            "redirect_uris": ["https://example.com/callback"],
            "token_endpoint_auth_method": "tls_client_auth"
        });
        body[*field] = serde_json::json!(value);

        let (status, resp) = http_post_json(
            &app,
            "/oauth/register",
            &body.to_string(),
            &[("Authorization", &auth)],
        )
        .await;

        assert_eq!(
            status,
            StatusCode::CREATED,
            "{field}={value} alone must be accepted, got: {resp}"
        );
    }
}

/// A `tls_client_auth` registration naming no certificate subject at all is
/// refused end-to-end, not just by the validator in isolation.
#[tokio::test]
async fn test_rfc7591_rejects_tls_client_auth_with_no_identity_field() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "tls-client-auth-no-identity").await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "token_endpoint_auth_method": "tls_client_auth"
    });

    let (status, resp) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "tls_client_auth without a certificate subject must be refused: {resp}"
    );
    let json: serde_json::Value = serde_json::from_str(&resp).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_client_metadata");
}

/// The fields that deliberately do NOT read an empty value as absent, because
/// each already has a validator that an empty value fails. Turning these into
/// silent defaults would hide a client bug that is currently reported as
/// `invalid_client_metadata`.
#[tokio::test]
async fn test_rfc7591_validated_fields_still_reject_empty_string() {
    for field in [
        "application_type",
        "token_endpoint_auth_method",
        "client_uri",
        "logo_uri",
        "tos_uri",
        "policy_uri",
        "jwks_uri",
        "id_token_signed_response_alg",
        "authorization_signed_response_alg",
        "introspection_signed_response_alg",
        "request_object_signing_alg",
        "userinfo_signed_response_alg",
    ] {
        let (app, state) = test_app().await;
        let auth = bearer_token_unique(&state, &format!("reject-empty-{field}")).await;
        let mut body = serde_json::json!({"redirect_uris": ["https://example.com/callback"]});
        body[field] = serde_json::json!("");

        let (status, resp) = http_post_json(
            &app,
            "/oauth/register",
            &body.to_string(),
            &[("Authorization", &auth)],
        )
        .await;

        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "an empty {field} must be reported, not defaulted, got: {resp}"
        );
        let json: serde_json::Value = serde_json::from_str(&resp).expect("Valid JSON");
        assert_eq!(json["error"], "invalid_client_metadata", "field: {field}");
    }
}

#[tokio::test]
async fn test_rfc7591_rejects_tls_client_auth_with_two_identity_fields() {
    // RFC 8705 §2.1.2: "A client using the "tls_client_auth" authentication
    // method MUST use exactly one of the below metadata parameters to indicate
    // the certificate subject value that the authorization server is to expect
    // when authenticating the respective client."
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "tls-client-auth-two-identities").await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "token_endpoint_auth_method": "tls_client_auth",
        "tls_client_auth_subject_dn": "CN=test-client",
        "tls_client_auth_san_dns": "client.example.com"
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "two certificate-subject parameters must be rejected: {body}"
    );
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_client_metadata");
}

#[tokio::test]
async fn test_rfc7591_rejects_tls_client_auth_with_empty_identity_field() {
    // RFC 7591 says nothing about empty JSON string values, so this follows the
    // RFC 6749 §3.1/§3.2 rule the form-encoded endpoints apply: an empty value
    // reads as omitted. An empty subject would match no certificate, leaving a
    // client that RFC 8705 §2.1.2's one-field rule exists to prevent.
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "tls-client-auth-empty-identity").await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "token_endpoint_auth_method": "tls_client_auth",
        "tls_client_auth_subject_dn": ""
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "an empty certificate-subject parameter must not count as present: {body}"
    );
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_client_metadata");
}

// ========================================================================
// JWKS write-path shape validation — a type-invalid member (e.g. a boolean
// "alg") must be rejected at registration through the same typed
// representation the RFC 7523 client-assertion verifier uses at runtime,
// rather than silently accepted and left permanently unauthenticatable.
// ========================================================================

#[tokio::test]
async fn test_rfc7591_rejects_jwks_with_type_invalid_key_member() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "type-invalid-jwks").await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "token_endpoint_auth_method": "private_key_jwt",
        "jwks": {
            "keys": [{"kty": "EC", "x": TEST_JWK_EC_X, "y": TEST_JWK_EC_Y, "alg": true}]
        }
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a type-invalid JWK member must be rejected: {body}"
    );
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_client_metadata");
}

// ========================================================================
// RFC 7591 Section 2: Unknown fields MUST be ignored
// ========================================================================

// OIDC Registration §3.2: "An Authorization Server MAY ignore values provided
// by the client and MUST ignore any fields sent by the Client that it does not
// understand."
#[tokio::test]
async fn test_rfc7591_ignores_unknown_fields() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "unknown").await;

    let body = serde_json::json!({
        "grant_types": ["client_credentials"],
        "response_types": [],
        "client_name": "Unknown Fields Test",
        "future_extension_field": "should be ignored",
        "another_unknown_123": {"nested": true},
        "yet_another": 42
    });

    let (status, body) = http_post_json(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::CREATED,
        "Unknown fields must be ignored per RFC 7591 Section 2: {body}"
    );
}

// ========================================================================
// Discovery — registration_endpoint
// ========================================================================

#[tokio::test]
async fn test_rfc7591_discovery_includes_registration_endpoint() {
    let (app, _state) = test_app().await;

    let (status, body) = http_get(&app, "/.well-known/openid-configuration", &[]).await;
    assert_eq!(status, StatusCode::OK);

    let doc: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let reg_endpoint = doc["registration_endpoint"]
        .as_str()
        .expect("registration_endpoint must be in discovery");
    assert!(
        reg_endpoint.ends_with("/oauth/register"),
        "registration_endpoint must end with /oauth/register, got: {reg_endpoint}"
    );
}

#[tokio::test]
async fn test_rfc7591_discovery_grant_types_include_client_credentials() {
    let (app, _state) = test_app().await;

    let (status, body) = http_get(&app, "/.well-known/openid-configuration", &[]).await;
    assert_eq!(status, StatusCode::OK);

    let doc: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let grant_types = doc["grant_types_supported"]
        .as_array()
        .expect("grant_types_supported must be an array");

    assert!(
        grant_types.iter().any(|g| g == "client_credentials"),
        "grant_types_supported must include client_credentials"
    );
    assert!(
        !grant_types.iter().any(|g| g == "refresh_token"),
        "grant_types_supported must NOT include refresh_token"
    );
}

// ========================================================================
// End-to-end: dynamically registered client completes auth code flow
// ========================================================================

/// A dynamically registered confidential client should be able to exchange
/// an authorization code for tokens, proving the client is fully functional.
#[tokio::test]
async fn test_rfc7591_e2e_registered_client_auth_code_flow() {
    let (app, state) = test_app().await;
    let auth = bearer_token_unique(&state, "e2e").await;

    // Step 1: Dynamically register a confidential client
    let reg_body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "client_name": "E2E Dynamic Client"
    });

    let (status, reg_response) = http_post_json(
        &app,
        "/oauth/register",
        &reg_body.to_string(),
        &[("Authorization", &auth)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::CREATED,
        "Registration must succeed: {reg_response}"
    );
    let reg_json: serde_json::Value =
        serde_json::from_str(&reg_response).expect("Valid JSON response");

    let client_id = reg_json["client_id"].as_str().expect("client_id present");
    let client_secret = reg_json["client_secret"]
        .as_str()
        .expect("client_secret present for confidential client");

    // Build a TestOAuthClient from the registration response
    let dynamic_client = TestOAuthClient {
        app_id: String::new(),
        client_id: client_id.to_string(),
        client_secret: client_secret.to_string(),
    };

    // Step 2: Create a user and issue an authorization code for this client
    let user = create_test_user(&state.store, "e2e-dynamic-user@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;

    let code = issue_code(&state, &user, &auth_id, client_id, TestCodeSpec::default()).await;

    // Step 3: Exchange the code for tokens using the dynamic client's credentials
    let auth_header = dynamic_client.basic_auth_header();
    let (token_status, token_body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=authorization_code&code={}&redirect_uri=https://example.com/callback",
            code
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        token_status,
        StatusCode::OK,
        "Token exchange must succeed for dynamically registered client: {token_body}"
    );

    let token_json: serde_json::Value =
        serde_json::from_str(&token_body).expect("Valid JSON token response");
    let access_token = token_json["access_token"]
        .as_str()
        .expect("access_token present");
    assert!(
        token_json["id_token"].is_string(),
        "id_token must be present"
    );

    // Step 4: Use the access token at the userinfo endpoint
    let (userinfo_status, userinfo_body) = http_get(
        &app,
        "/oauth/userinfo",
        &[("Authorization", &format!("Bearer {access_token}"))],
    )
    .await;

    assert_eq!(
        userinfo_status,
        StatusCode::OK,
        "UserInfo must accept token from dynamically registered client: {userinfo_body}"
    );
    let userinfo: serde_json::Value =
        serde_json::from_str(&userinfo_body).expect("Valid JSON userinfo");
    assert_eq!(userinfo["email"], "e2e-dynamic-user@example.com");
}

// ========================================================================
// RP-Initiated Logout 1.0 — post_logout_redirect_uris registration
// ========================================================================

#[tokio::test]
async fn test_rfc7591_post_logout_redirect_uris_roundtrip() {
    // RFC 7591: post_logout_redirect_uris must be echoed back in the registration response.
    let (app, _state) = test_app().await;

    let body = serde_json::json!({
        "redirect_uris": ["https://rp.example.com/callback"],
        "post_logout_redirect_uris": ["https://rp.example.com/logged-out"]
    });

    let (status, resp) = http_post_json(&app, "/oauth/register", &body.to_string(), &[]).await;
    assert_eq!(status, StatusCode::CREATED, "Registration failed: {resp}");

    let json: serde_json::Value = serde_json::from_str(&resp).expect("Valid JSON");
    let post_logout = json
        .get("post_logout_redirect_uris")
        .and_then(|v| v.as_array())
        .expect("post_logout_redirect_uris must be echoed in the registration response");
    assert_eq!(
        post_logout.len(),
        1,
        "Expected 1 post_logout_redirect_uri, got {post_logout:?}"
    );
    assert_eq!(
        post_logout[0].as_str().unwrap(),
        "https://rp.example.com/logged-out"
    );
}

#[tokio::test]
async fn test_rfc7591_post_logout_redirect_uris_invalid_scheme_rejected() {
    // A post_logout_redirect_uri with an invalid scheme (ftp://) must be rejected.
    let (app, _state) = test_app().await;

    let body = serde_json::json!({
        "redirect_uris": ["https://rp.example.com/callback"],
        "post_logout_redirect_uris": ["ftp://rp.example.com/logged-out"]
    });

    let (status, resp) = http_post_json(&app, "/oauth/register", &body.to_string(), &[]).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "ftp:// post_logout_redirect_uri must be rejected: {resp}"
    );
    let json: serde_json::Value = serde_json::from_str(&resp).expect("Valid JSON");
    // RFC 7591 §3.2.2: registration errors use `invalid_client_metadata`.
    assert_eq!(json["error"], "invalid_client_metadata");
}

#[tokio::test]
async fn test_rfc7591_post_logout_redirect_uris_fragment_rejected() {
    // A post_logout_redirect_uri carrying a fragment must be rejected.
    let (app, _state) = test_app().await;

    let body = serde_json::json!({
        "redirect_uris": ["https://rp.example.com/callback"],
        "post_logout_redirect_uris": ["https://rp.example.com/logged-out#section"]
    });

    let (status, resp) = http_post_json(&app, "/oauth/register", &body.to_string(), &[]).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "fragment in post_logout_redirect_uri must be rejected: {resp}"
    );
    let json: serde_json::Value = serde_json::from_str(&resp).expect("Valid JSON");
    // RFC 7591 §3.2.2: registration errors use `invalid_client_metadata`.
    assert_eq!(json["error"], "invalid_client_metadata");
}

#[tokio::test]
async fn test_rfc7591_post_logout_redirect_uris_loopback_http_allowed() {
    // Loopback http:// is allowed for native app testing.
    let (app, _state) = test_app().await;

    let body = serde_json::json!({
        "redirect_uris": ["http://localhost:3000/callback"],
        "post_logout_redirect_uris": ["http://localhost:3000/logged-out"]
    });

    let (status, resp) = http_post_json(&app, "/oauth/register", &body.to_string(), &[]).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "loopback http:// post_logout_redirect_uri must be accepted: {resp}"
    );
    let json: serde_json::Value = serde_json::from_str(&resp).expect("Valid JSON");
    let post_logout = json["post_logout_redirect_uris"]
        .as_array()
        .expect("post_logout_redirect_uris present");
    assert_eq!(
        post_logout[0].as_str().unwrap(),
        "http://localhost:3000/logged-out"
    );
}

// ========================================================================
// RFC 8705 §3 — mTLS-bound tokens at the registration endpoint
//
// The discovery document advertises `mtls_endpoint_aliases.registration_endpoint`,
// so an mTLS-bound access token (cnf.x5t#S256) presented with its matching
// client certificate MUST authenticate at POST /oauth/register. The
// `OptionalAuthenticatedToken` extractor must extract and forward the client
// certificate, mirroring `AuthenticatedToken`.
// ========================================================================

/// RFC 8705 §3 + RFC 7591: An mTLS-bound access token presented with its
/// matching client certificate MUST authenticate at `POST /oauth/register`.
#[tokio::test]
async fn test_rfc7591_mtls_bound_token_with_matching_cert_authenticates() {
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "rfc7591-mtls-match@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;

    let cert_der = make_test_cert_der("rfc7591-mtls-match");
    let thumbprint = cert_thumbprint(&cert_der);
    let token = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            binding: TestBinding::Mtls(&thumbprint),
            ..Default::default()
        },
    )
    .await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "client_name": "mTLS-bound Registration"
    });

    let (status, resp) = http_post_json_with_cert(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &format!("Bearer {token}"))],
        Some(cert_der),
    )
    .await;

    assert_eq!(
        status,
        StatusCode::CREATED,
        "mTLS-bound token with matching cert must authenticate at /oauth/register: {resp}"
    );
    let json: serde_json::Value = serde_json::from_str(&resp).expect("Valid JSON");
    assert!(
        json.get("client_id").is_some(),
        "Response must include client_id"
    );
    assert!(
        json["client_name"].as_str() == Some("mTLS-bound Registration"),
        "client_name must be echoed back: {resp}"
    );
}

/// RFC 8705 §3: An mTLS-bound token presented with a mismatched client
/// certificate MUST be rejected at `POST /oauth/register` with `invalid_token`
/// — the presented cert is validated against `cnf.x5t#S256`, not merely
/// extracted.
#[tokio::test]
async fn test_rfc7591_mtls_bound_token_with_wrong_cert_rejected() {
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "rfc7591-mtls-wrong@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;

    let cert_a_der = make_test_cert_der("rfc7591-bound-a");
    let thumbprint_a = cert_thumbprint(&cert_a_der);
    let token = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            binding: TestBinding::Mtls(&thumbprint_a),
            ..Default::default()
        },
    )
    .await;

    // Present a different certificate than the one the token is bound to.
    let cert_b_der = make_test_cert_der("rfc7591-presented-b");
    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "client_name": "mTLS Mismatch"
    });

    let (status, resp) = http_post_json_with_cert(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &format!("Bearer {token}"))],
        Some(cert_b_der),
    )
    .await;

    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "mTLS-bound token with wrong cert must be rejected: {resp}"
    );
    let json: serde_json::Value = serde_json::from_str(&resp).expect("Valid JSON");
    assert_eq!(
        json["error"], "invalid_token",
        "Wrong cert must return invalid_token: {resp}"
    );
}

/// RFC 8705 §3: An mTLS-bound token presented without any client certificate
/// MUST be rejected at `POST /oauth/register` with `invalid_token`.
#[tokio::test]
async fn test_rfc7591_mtls_bound_token_without_cert_rejected() {
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "rfc7591-mtls-nocert@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;

    let cert_der = make_test_cert_der("rfc7591-nocert");
    let thumbprint = cert_thumbprint(&cert_der);
    let token = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            binding: TestBinding::Mtls(&thumbprint),
            ..Default::default()
        },
    )
    .await;

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "client_name": "mTLS No Cert"
    });

    // No client certificate injected (cert_der = None) — the request still
    // carries the Authorization header, so the extractor must validate the
    // token and reject it for lack of a binding cert.
    let (status, resp) = http_post_json_with_cert(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &format!("Bearer {token}"))],
        None,
    )
    .await;

    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "mTLS-bound token without cert must be rejected: {resp}"
    );
    let json: serde_json::Value = serde_json::from_str(&resp).expect("Valid JSON");
    assert_eq!(
        json["error"], "invalid_token",
        "Missing cert must return invalid_token: {resp}"
    );
}

/// A plain (non-bound) Bearer token presented together with a client
/// certificate MUST still authenticate at `POST /oauth/register` — a
/// presented cert is ignored for tokens without a `cnf` binding.
#[tokio::test]
async fn test_rfc7591_plain_token_with_cert_presented_still_works() {
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "rfc7591-plain-cert@example.com").await;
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

    let cert_der = make_test_cert_der("rfc7591-plain");
    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "client_name": "Plain Token With Cert"
    });

    let (status, resp) = http_post_json_with_cert(
        &app,
        "/oauth/register",
        &body.to_string(),
        &[("Authorization", &format!("Bearer {token}"))],
        Some(cert_der),
    )
    .await;

    assert_eq!(
        status,
        StatusCode::CREATED,
        "Plain token with a cert presented must still authenticate: {resp}"
    );
    let json: serde_json::Value = serde_json::from_str(&resp).expect("Valid JSON");
    assert!(
        json.get("client_id").is_some(),
        "Response must include client_id"
    );
}

// ========================================================================
// RFC 9449 §7.2 — DPoP nonce refresh at the registration endpoint
//
// A DPoP-bound token (cnf.jkt) presented with a nonce the server no longer holds at
// POST /oauth/register MUST get a 401 `use_dpop_nonce` response carrying a
// fresh `DPoP-Nonce` header so the client can retry. Before the fix,
// `ServiceError::ApiWithHeaders` (returned by `extract_resource_token`) fell
// through `into_oauth_response`'s catch-all and became a 500 `server_error`.
// ========================================================================

/// RFC 9449 §7.2 + RFC 7591: A DPoP-bound token that replays an
/// already-consumed nonce at `POST /oauth/register` MUST be rejected with
/// `401 use_dpop_nonce` and a fresh `DPoP-Nonce` header — not a 500
/// `server_error`.
#[tokio::test]
async fn test_rfc7591_dpop_bound_token_with_replayed_nonce() {
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "rfc7591-dpop@example.com").await;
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

    // Delete the nonce so the request presents one the server does not hold.
    let nonce = db::generate_dpop_nonce(&state.store, 300)
        .await
        .expect("generate nonce");
    db::delete_dpop_nonce(&state.store, &nonce)
        .await
        .expect("delete nonce");

    // DPoP proof reuses the consumed nonce.
    let register_uri = format!("{}/oauth/register", state.config().base_url);
    let proof = create_dpop_proof(
        &key,
        &jwk,
        "POST",
        &register_uri,
        Some(&nonce),
        Some(&token),
    );
    let auth = format!("DPoP {token}");

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "client_name": "DPoP Test"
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

    // Status: 401 (not 500).
    assert_eq!(
        response.status,
        StatusCode::UNAUTHORIZED,
        "DPoP nonce replay should return 401, got 500: {}",
        response.body
    );

    // Body: use_dpop_nonce error code (not server_error).
    let json: serde_json::Value = serde_json::from_str(&response.body).expect("Valid JSON");
    assert_eq!(
        json["error"], "use_dpop_nonce",
        "error code must be use_dpop_nonce, not server_error: {}",
        response.body
    );

    // Header: fresh DPoP-Nonce for client retry (RFC 9449 §7.2).
    let fresh_nonce = response
        .headers
        .get("dpop-nonce")
        .and_then(|v| v.to_str().ok())
        .expect("DPoP-Nonce header must be present on use_dpop_nonce");
    assert!(!fresh_nonce.is_empty(), "fresh nonce must not be empty");
    assert_ne!(
        fresh_nonce, nonce,
        "fresh nonce must differ from the replayed nonce"
    );

    // RFC 9449 §7.1: "In such challenges: The scheme name is DPoP." One
    // failure gets one challenge, not a DPoP one beside a Bearer one.
    let challenges: Vec<_> = response
        .headers
        .get_all("www-authenticate")
        .iter()
        .collect();
    assert_eq!(challenges.len(), 1, "{challenges:?}");
    let www_auth = challenges
        .first()
        .and_then(|v| v.to_str().ok())
        .expect("WWW-Authenticate must be present on 401");
    assert!(
        www_auth.starts_with(r#"DPoP error="use_dpop_nonce""#),
        "WWW-Authenticate must be a DPoP use_dpop_nonce challenge: {www_auth}"
    );
}

/// RFC 9449 retry flow at the registration endpoint: a nonce the server does
/// not know yields `401 use_dpop_nonce` and a fresh nonce, and retrying with
/// that nonce succeeds with 201 Created.
#[tokio::test]
async fn test_rfc7591_dpop_unknown_nonce_retry_flow_succeeds() {
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "rfc7591-dpop-retry@example.com").await;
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
    let auth = format!("DPoP {token}");

    let body = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "client_name": "DPoP Retry"
    });

    // 1. Valid request with a fresh nonce → 201 Created (consumes the nonce).
    let nonce = db::generate_dpop_nonce(&state.store, 300)
        .await
        .expect("generate nonce");
    let proof1 = create_dpop_proof(
        &key,
        &jwk,
        "POST",
        &register_uri,
        Some(&nonce),
        Some(&token),
    );
    let resp1 = http_request_full(
        &app,
        "POST",
        "/oauth/register",
        Some(body.to_string()),
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &auth),
            ("DPoP", &proof1),
        ],
    )
    .await;
    assert_eq!(
        resp1.status,
        StatusCode::CREATED,
        "first request should succeed and consume the nonce: {}",
        resp1.body
    );

    // 2. An unknown nonce → use_dpop_nonce + a fresh nonce.
    let body2 = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "client_name": "DPoP Retry 2"
    });
    let proof2 = create_dpop_proof(
        &key,
        &jwk,
        "POST",
        &register_uri,
        Some("unknown-nonce"),
        Some(&token),
    );
    let resp2 = http_request_full(
        &app,
        "POST",
        "/oauth/register",
        Some(body2.to_string()),
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &auth),
            ("DPoP", &proof2),
        ],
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

    // 3. Retry with the fresh nonce (fresh jti) → 201 Created.
    let body3 = serde_json::json!({
        "redirect_uris": ["https://example.com/callback"],
        "client_name": "DPoP Retry 3"
    });
    let proof3 = create_dpop_proof(
        &key,
        &jwk,
        "POST",
        &register_uri,
        Some(fresh_nonce),
        Some(&token),
    );
    let resp3 = http_request_full(
        &app,
        "POST",
        "/oauth/register",
        Some(body3.to_string()),
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &auth),
            ("DPoP", &proof3),
        ],
    )
    .await;
    assert_eq!(
        resp3.status,
        StatusCode::CREATED,
        "retry with fresh nonce should succeed: {}",
        resp3.body
    );
}

// RFC 7591 §2 maps the OAuth client type onto registration: `"none": The
// client is a public client as defined in OAuth 2.0, Section 2.1, and does
// not have a client secret`. RFC 8252 §8.4: "Except when using a mechanism
// like Dynamic Client Registration [RFC7591] to provision per-instance
// secrets, native apps are classified as public clients", and servers "MUST
// record the client type in the client registration details". So the method
// a client registers is the method it is held to, whatever
// `application_type` it declared: it is stored as requested, and a no-auth
// proof exists only for `none`.
#[tokio::test]
async fn test_rfc7591_registered_auth_method_is_stored_and_enforced_as_requested() {
    let (app, state) = test_app().await;
    let jwks = serde_json::json!({ "keys": [{
        "kty": "EC", "crv": "P-256",
        "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
        "use": "sig", "alg": "ES256"
    }]});
    let mut registered = 0;
    for declared in [None, Some("native"), Some("web")] {
        for method in [
            "none",
            "client_secret_basic",
            "client_secret_post",
            "private_key_jwt",
        ] {
            let auth = bearer_token_unique(&state, &format!("{declared:?}-{method}")).await;
            let mut body = serde_json::json!({
                "redirect_uris": ["https://example.com/callback"],
                "token_endpoint_auth_method": method,
                "client_name": "Auth method probe",
            });
            if let Some(t) = declared {
                body["application_type"] = serde_json::json!(t);
            }
            if method == "private_key_jwt" {
                body["jwks"] = jwks.clone();
            }
            let (status, resp) = http_post_json(
                &app,
                "/oauth/register",
                &body.to_string(),
                &[("Authorization", &auth)],
            )
            .await;
            if status != StatusCode::CREATED {
                continue;
            }
            registered += 1;
            let json: serde_json::Value = serde_json::from_str(&resp).expect("Valid JSON");
            let client_id = json["client_id"].as_str().expect("client_id");
            let stored = db::get_oauth_client_by_client_id(&state.store, client_id)
                .await
                .expect("lookup")
                .expect("stored");
            let expected: db::TokenEndpointAuthMethod = method.parse().expect("known method");
            assert_eq!(
                stored.token_endpoint_auth_method, expected,
                "declared={declared:?}: the registered method must be stored as requested"
            );
            assert_eq!(
                json.get("client_secret").is_some(),
                matches!(
                    expected,
                    db::TokenEndpointAuthMethod::ClientSecretBasic
                        | db::TokenEndpointAuthMethod::ClientSecretPost
                ),
                "declared={declared:?} method={method}: a secret is issued exactly for the \
                 secret methods"
            );
            assert_eq!(
                NoClientAuth::for_public_client(&stored).is_ok(),
                expected == db::TokenEndpointAuthMethod::None,
                "declared={declared:?} method={method}: a no-auth proof exists only for none"
            );
        }
    }
    assert!(
        registered >= 8,
        "expected most combinations to register, got {registered}"
    );
}

// OIDC Registration §3.2 on the registration response:
//   client_id: "Unique Client Identifier.  It MUST NOT be currently valid for
//   any other registered Client."
//   client_secret: "The same Client Secret value MUST NOT be assigned to
//   multiple Clients."
//   registration_client_uri: "This URL MUST use the "https" scheme.
//   Implementations MUST either return both a Client Configuration Endpoint
//   and a Registration Access Token or neither of them."
//   client_secret_expires_at: "REQUIRED if "client_secret" is issued."
// and "A successful response SHOULD use the HTTP 201 Created status code and
// return a JSON document [RFC8259] using the "application/json" content type".
#[tokio::test]
async fn test_oidc_registration_response_is_unique_and_complete_per_client() {
    let (app, _state) = test_app().await;

    let mut seen = Vec::new();
    for name in ["First", "Second"] {
        let body = serde_json::json!({
            "redirect_uris": ["https://example.com/callback"],
            "client_name": name,
        });
        let resp = http_request_full(
            &app,
            "POST",
            "/oauth/register",
            Some(body.to_string()),
            &[("Content-Type", "application/json")],
        )
        .await;
        assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
        let content_type = resp
            .headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        assert!(
            content_type.starts_with("application/json"),
            "registration response must be application/json, got {content_type}"
        );

        let json: serde_json::Value = serde_json::from_str(&resp.body).expect("Valid JSON");
        let client_id = json["client_id"].as_str().expect("client_id").to_string();
        let secret = json["client_secret"]
            .as_str()
            .expect("a confidential client is issued a secret")
            .to_string();
        assert!(
            json["client_secret_expires_at"].is_number(),
            "client_secret_expires_at is required once a secret is issued: {json}"
        );

        // Both management members are returned, and the URL is absolute https
        // and already names this client, so nothing is left to construct.
        let token = json["registration_access_token"]
            .as_str()
            .expect("registration_access_token")
            .to_string();
        let uri = json["registration_client_uri"]
            .as_str()
            .expect("registration_client_uri accompanies the access token");
        let parsed = url::Url::parse(uri).expect("registration_client_uri is fully qualified");
        assert_eq!(parsed.scheme(), "https", "{uri}");
        assert!(parsed.path().ends_with(&client_id), "{uri}");

        seen.push((client_id, secret, token));
    }

    let (id_a, secret_a, token_a) = seen.first().expect("first registration");
    let (id_b, secret_b, token_b) = seen.get(1).expect("second registration");
    assert_ne!(id_a, id_b, "client_id must not be shared between clients");
    assert_ne!(secret_a, secret_b, "client_secret must not be shared");
    assert_ne!(token_a, token_b, "registration access tokens must differ");
}
