// SPDX-License-Identifier: Apache-2.0 OR MIT
//! RFC 7523 §2.2 / 7521 — JWT client authentication assertion tests.

use super::helpers::*;
use crate::db::TokenEndpointAuthMethod;
use crate::db::documents::oauth::OAuthClientDoc;
use crate::db::documents::session::SessionDoc;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};

// ========================================================================
// JWT-specific helper functions (used only in this module)
// ========================================================================

fn generate_es256_signing_key() -> (Vec<u8>, serde_json::Value) {
    use aws_lc_rs::signature::KeyPair;

    let rng = aws_lc_rs::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .expect("Failed to generate key");
    let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
        .expect("Failed to parse key");

    let pub_bytes = key_pair.public_key().as_ref();
    let x = URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]);
    let y = URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]);

    let jwk = serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "x": x,
        "y": y,
        "use": "sig",
        "alg": "ES256",
        "kid": "test-key-1"
    });

    (pkcs8.as_ref().to_vec(), jwk)
}

/// Sign a JWT assertion with an ES256 key (pkcs8 bytes).
fn sign_jwt_assertion(
    pkcs8_bytes: &[u8],
    header: &serde_json::Value,
    claims: &serde_json::Value,
) -> String {
    let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8_bytes)
        .expect("Failed to parse key");

    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap());
    let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
    let signing_input = format!("{header_b64}.{claims_b64}");

    let rng = aws_lc_rs::rand::SystemRandom::new();
    let sig = key_pair
        .sign(&rng, signing_input.as_bytes())
        .expect("Failed to sign");
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());

    format!("{header_b64}.{claims_b64}.{sig_b64}")
}

/// Create a test OAuth client configured for `private_key_jwt` auth with inline JWKS.
/// Returns (TestOAuthClient, pkcs8_bytes) where pkcs8_bytes is the ES256 signing key.
async fn create_test_jwt_client(
    store: &db::store::DocumentStore,
    user_id: &str,
) -> (TestOAuthClient, Vec<u8>) {
    let (pkcs8_bytes, jwk) = generate_es256_signing_key();
    let jwks_value = serde_json::json!({ "keys": [jwk] });

    let client = create_test_client(
        store,
        user_id,
        TestClientSpec {
            jwks: TestJwks::Custom(jwks_value),
            token_endpoint_auth_method: Some(TokenEndpointAuthMethod::PrivateKeyJwt),
            ..Default::default()
        },
    )
    .await;

    (client, pkcs8_bytes)
}

// ========================================================================
// RFC 7523 §2.2 — JWT Profile for Client Authentication
//
// The §2.1 authorization grant (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`)
// has been removed. The lock-in test below asserts the token endpoint rejects it.
// ========================================================================

#[tokio::test]
async fn test_jwt_bearer_grant_returns_unsupported_grant_type() {
    // §2.1 grant is removed: requests with this grant_type must be rejected
    // as unsupported_grant_type per RFC 6749 §5.2.
    let (app, _state) = test_app().await;

    let body = "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer\
                &assertion=eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJ4In0.sig";
    let (status, resp_body) = http_post_form(&app, "/oauth/token", body, &[]).await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{resp_body}");
    let err: serde_json::Value = serde_json::from_str(&resp_body).expect("Valid JSON");
    assert_eq!(err["error"], "unsupported_grant_type");
}

// ========================================================================
// RFC 7521 — Assertion Framework for OAuth 2.0
// ========================================================================

#[tokio::test]
async fn test_rfc7521_mutual_exclusion_of_client_auth() {
    // RFC 7521 §4.2.1: "if more than one client authentication mechanism is
    // used ... The value of the "error" parameter MUST be the "invalid_client"
    // error code." No HTTP scheme was attempted, so the 401 has no challenge.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "mutual-excl@example.com").await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let response = http_post_form_full(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=authorization_code&code=test&client_id={}&client_secret={}&client_assertion=fake.jwt.assertion&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client.client_id, client.client_secret
        ),
        &[],
    )
    .await;

    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    let error: serde_json::Value = serde_json::from_str(&response.body).expect("Valid JSON");
    assert_eq!(
        error["error"], "invalid_client",
        "Combining auth methods must be rejected"
    );
    assert_eq!(www_authenticate(&response), "");
}

#[tokio::test]
async fn test_rfc7521_basic_auth_and_assertion_mutual_exclusion() {
    // RFC 7521 §4.2.1: Basic auth header + client_assertion is invalid_client;
    // RFC 6749 §5.2 adds the 401 and a matching Basic challenge.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "basic-assert@example.com").await;
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client.basic_auth_header();

    let response = http_post_form_full(
        &app,
        "/oauth/token",
        "grant_type=authorization_code&code=test&client_assertion=fake.jwt.assertion&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    let error: serde_json::Value = serde_json::from_str(&response.body).expect("Valid JSON");
    assert_eq!(
        error["error"], "invalid_client",
        "Basic auth + client_assertion must be rejected"
    );
    assert_eq!(www_authenticate(&response), "Basic");
}

#[tokio::test]
async fn test_rfc7521_wrong_assertion_type() {
    // RFC 7521 Section 4.2: Wrong client_assertion_type must be rejected.
    //
    // OIDC Core §9: "The value of the [OAuth.Assertions]
    // "client_assertion_type" parameter MUST be
    // "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", per
    // [OAuth.JWT]."
    let (app, _state) = test_app().await;

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token=test&subject_token_type=urn:ietf:params:oauth:token-type:access_token&client_assertion=fake.jwt.assertion&client_assertion_type=wrong:assertion:type",
        &[],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(
        error["error"], "invalid_request",
        "Wrong assertion type must be rejected"
    );
}

// ========================================================================
// Phase 2: RFC 7523 — JWT Bearer Handler Integration Tests
// ========================================================================

#[tokio::test]
async fn test_rfc7523_private_key_jwt_client_auth_full_flow() {
    // RFC 7523 Section 2.2: Full handler integration test for private_key_jwt
    // client authentication combined with authorization_code grant.
    //
    // OIDC Core §9: "The authentication token MUST be sent as the value of
    // the [OAuth.Assertions] "client_assertion" parameter." The assertion's
    // audience here is the token endpoint URL, the value §9 recommends: "The
    // Audience SHOULD be the URL of the Authorization Server's Token
    // Endpoint."
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "jwt-auth-full@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let (client, pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;

    // Issue an authorization code
    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec::default(),
    )
    .await;

    // Exchange code with private_key_jwt client assertion
    let token_endpoint = format!("{}/oauth/token", state.config().base_url);
    let assertion = build_client_assertion(&client.client_id, &token_endpoint, &pkcs8_bytes, None);

    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={}",
        code,
        urlencoding::encode("https://example.com/callback"),
        assertion
    );

    let (status, resp_body) = http_post_form(&app, "/oauth/token", &body, &[]).await;

    assert_eq!(
        status,
        StatusCode::OK,
        "private_key_jwt auth should succeed: {resp_body}"
    );
    let response: serde_json::Value = serde_json::from_str(&resp_body).expect("Valid JSON");
    assert!(
        response.get("access_token").is_some(),
        "Response should contain access_token"
    );
}

// ========================================================================
// JWKS key-search short-circuit regression (find_matching_key)
//
// `find_matching_key` used to `return JwkEntry::decoding_key_for(...)` on the
// first selector-matching candidate, so an unbuildable key positioned before a
// usable one in the JWKS aborted the search and returned `invalid_client` even
// though a valid key existed later in the set. These tests exercise the full
// token-endpoint path (client_auth.rs -> find_matching_key_with_refresh_client
// -> find_matching_key) with a malformed key first, then the valid key.
// ========================================================================

/// Build a JWT client whose inline JWKS contains, in order, a metadata-complete
/// but unbuildable EC key (missing `x`/`y`, same `kid`) and then the valid EC
/// signing key. Reproduces the production-reachable scenario: `is_usable_for`
/// does not check EC component presence, so the malformed key passes
/// write-time validation and reaches the runtime matcher ahead of the valid
/// key.
async fn create_test_jwt_client_malformed_first(
    store: &db::store::DocumentStore,
    user_id: &str,
) -> (TestOAuthClient, Vec<u8>) {
    let (pkcs8_bytes, valid_jwk) = generate_es256_signing_key();
    // Same kid as the valid key; metadata-complete but missing x/y -> unbuildable.
    let malformed_jwk = serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "use": "sig",
        "alg": "ES256",
        "kid": "test-key-1"
    });
    let jwks_value = serde_json::json!({ "keys": [malformed_jwk, valid_jwk] });

    let client = create_test_client(
        store,
        user_id,
        TestClientSpec {
            jwks: TestJwks::Custom(jwks_value),
            token_endpoint_auth_method: Some(TokenEndpointAuthMethod::PrivateKeyJwt),
            ..Default::default()
        },
    )
    .await;

    (client, pkcs8_bytes)
}

/// Sign a JWT assertion with an ES256 key and a caller-supplied JWS header
/// (so the test can carry or omit `kid` to exercise both `find_matching_key`
/// branches).
fn sign_jwt_assertion_with_header(
    pkcs8_bytes: &[u8],
    header: &serde_json::Value,
    client_id: &str,
    audience: &str,
    jti: Option<&str>,
) -> String {
    let now = jiff::Timestamp::now().as_second();
    let claims = serde_json::json!({
        "iss": client_id,
        "sub": client_id,
        "aud": audience,
        "iat": now,
        "exp": now + 60,
        "jti": jti.map_or_else(|| uuid::Uuid::now_v7().to_string(), str::to_string)
    });
    sign_jwt_assertion(pkcs8_bytes, header, &claims)
}

// RFC 7517 §4: the algorithm-fallback branch (no `kid` in the JWS header) must
// also skip an unbuildable `kty`-matched key and continue to a later valid key
// of the same `kty`. This branch is reached whenever a JWT assertion carries no
// `kid`, so a single malformed key ahead of a valid one reproduces the bug
// without any duplicate-`kid` precondition.
#[tokio::test]
async fn test_rfc7523_private_key_jwt_alg_fallback_skips_unbuildable() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "jwt-malformed-nokid@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let (client, pkcs8_bytes) =
        create_test_jwt_client_malformed_first(&state.store, &user.id).await;

    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec::default(),
    )
    .await;

    let token_endpoint = format!("{}/oauth/token", state.config().base_url);
    // No kid in the header -> algorithm-fallback branch (kty = EC for ES256).
    let header = serde_json::json!({ "alg": "ES256", "typ": "JWT" });
    let assertion = sign_jwt_assertion_with_header(
        &pkcs8_bytes,
        &header,
        &client.client_id,
        &token_endpoint,
        None,
    );

    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={}",
        code,
        urlencoding::encode("https://example.com/callback"),
        assertion
    );

    let (status, resp_body) = http_post_form(&app, "/oauth/token", &body, &[]).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "private_key_jwt alg-fallback should skip the unbuildable first key and verify with the valid sibling: {resp_body}"
    );
    let response: serde_json::Value = serde_json::from_str(&resp_body).expect("Valid JSON");
    assert!(response.get("access_token").is_some());
}

// RFC 7517 §4 (fail-closed): a JWKS containing ONLY an unbuildable key must
// still fail client auth — the fix only adds the ability to find a usable key
// later in the set; it never accepts a token that would not otherwise verify.
#[tokio::test]
async fn test_rfc7523_private_key_jwt_only_unbuildable_fails() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "jwt-only-malformed@example.com").await;
    let (_pkcs8_bytes, _valid_jwk) = generate_es256_signing_key();
    // JWKS with only the malformed (missing x/y) EC key.
    let malformed_jwk = serde_json::json!({
        "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": "test-key-1"
    });
    let jwks_value = serde_json::json!({ "keys": [malformed_jwk] });
    let client = create_test_client(
        &state.store,
        &user.id,
        TestClientSpec {
            jwks: TestJwks::Custom(jwks_value),
            token_endpoint_auth_method: Some(TokenEndpointAuthMethod::PrivateKeyJwt),
            ..Default::default()
        },
    )
    .await;

    // Sign with a fresh key the server cannot verify — the point is that no
    // usable key exists in the JWKS, so client auth must fail (fail-closed).
    let (other_pkcs8, _other_jwk) = generate_es256_signing_key();
    let token_endpoint = format!("{}/oauth/token", state.config().base_url);
    let assertion = build_client_assertion(&client.client_id, &token_endpoint, &other_pkcs8, None);

    let body = format!(
        "grant_type=client_credentials\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={}",
        assertion
    );

    let (status, resp_body) = http_post_form(&app, "/oauth/token", &body, &[]).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a JWKS with only an unbuildable key must fail client auth (fail-closed): {resp_body}"
    );
    let error: serde_json::Value = serde_json::from_str(&resp_body).expect("Valid JSON");
    assert_eq!(
        error["error"], "invalid_client",
        "only-unbuildable JWKS must map to invalid_client: {resp_body}"
    );
}

#[tokio::test]
async fn test_rfc7523_private_key_jwt_jti_replay_rejected() {
    // RFC 7523 Section 3: JTI replay must be rejected at the handler level.
    //
    // OIDC Core §9 on `jti`: "These tokens MUST only be used once, unless
    // conditions for reuse were negotiated between the parties".
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "jwt-replay@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let (client, pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;

    let token_endpoint = format!("{}/oauth/token", state.config().base_url);
    let fixed_jti = "replay-test-jti-12345";

    // First request: issue code and exchange with JWT assertion
    let code1 = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec {
            scope: "openid",
            ..Default::default()
        },
    )
    .await;

    let assertion1 = build_client_assertion(
        &client.client_id,
        &token_endpoint,
        &pkcs8_bytes,
        Some(fixed_jti),
    );

    let body1 = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={}",
        code1,
        urlencoding::encode("https://example.com/callback"),
        assertion1
    );

    let (status1, resp1) = http_post_form(&app, "/oauth/token", &body1, &[]).await;
    assert_eq!(status1, StatusCode::OK, "First use of JTI should succeed");
    let resp1_json: serde_json::Value = serde_json::from_str(&resp1).expect("Valid JSON");
    let access_token = resp1_json["access_token"].as_str().expect("access_token");

    // Second request with same JTI: use token exchange (avoids auth code reissue)
    let assertion2 = build_client_assertion(
        &client.client_id,
        &token_endpoint,
        &pkcs8_bytes,
        Some(fixed_jti),
    );

    let body2 = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
         &subject_token={access_token}\
         &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={}",
        assertion2
    );

    let (status2, resp_body) = http_post_form(&app, "/oauth/token", &body2, &[]).await;
    assert!(
        status2 == StatusCode::UNAUTHORIZED || status2 == StatusCode::BAD_REQUEST,
        "Replayed JTI should be rejected, got {status2}: {resp_body}"
    );
}

#[tokio::test]
async fn test_rfc7523_private_key_jwt_expired_assertion_rejected() {
    // RFC 7523 Section 3: Expired JWT assertion must be rejected.
    //
    // RFC 7521 §5.2: "The authorization server MUST reject assertions that
    // have expired (subject to allowable clock skew between systems)."
    // OIDC Core §9 on `exp`: "Expiration time on or after which the JWT MUST
    // NOT be accepted for processing."
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "jwt-expired@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let (client, pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;

    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec {
            scope: "openid",
            ..Default::default()
        },
    )
    .await;

    // Build an expired assertion (iat and exp in the past)
    let now = jiff::Timestamp::now().as_second();
    let header = serde_json::json!({
        "alg": "ES256",
        "typ": "JWT",
        "kid": "test-key-1"
    });
    let claims = serde_json::json!({
        "iss": client.client_id,
        "sub": client.client_id,
        "aud": format!("{}/oauth/token", state.config().base_url),
        "iat": now - 600,
        "exp": now - 300,
        "jti": uuid::Uuid::now_v7().to_string()
    });
    let assertion = sign_jwt_assertion(&pkcs8_bytes, &header, &claims);

    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={}",
        code,
        urlencoding::encode("https://example.com/callback"),
        assertion
    );

    let (status, resp_body) = http_post_form(&app, "/oauth/token", &body, &[]).await;
    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::BAD_REQUEST,
        "Expired assertion should be rejected, got {status}: {resp_body}"
    );
}

#[tokio::test]
async fn test_rfc7523_private_key_jwt_wrong_audience() {
    // RFC 7523 Section 3: JWT assertion with wrong audience must be rejected.
    //
    // RFC 7521 §5.2: "The authorization server MUST reject any assertion that
    // does not contain its own identity as the intended audience."
    // OIDC Core §9 on `aud`: "The Authorization Server MUST verify that it is
    // an intended audience for the token."
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "jwt-wrong-aud@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let (client, pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;

    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec {
            scope: "openid",
            ..Default::default()
        },
    )
    .await;

    // Build assertion with wrong audience
    let assertion = build_client_assertion(
        &client.client_id,
        "https://wrong-audience.example.com/token",
        &pkcs8_bytes,
        None,
    );

    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={}",
        code,
        urlencoding::encode("https://example.com/callback"),
        assertion
    );

    let (status, resp_body) = http_post_form(&app, "/oauth/token", &body, &[]).await;
    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::BAD_REQUEST,
        "Wrong audience should be rejected, got {status}: {resp_body}"
    );
}

// RFC 7521 Section 3: "Assertions used in the protocol exchanges defined by this specification
// MUST always be integrity protected using a digital signature or Message Authentication Code
// (MAC) applied by the issuer, which authenticates the issuer and ensures integrity of the
// assertion content."
#[tokio::test]
async fn test_rfc7523_private_key_jwt_wrong_key() {
    // RFC 7523 Section 3: JWT assertion signed with wrong key must be rejected.
    //
    // RFC 7521 §5.2: "The authorization server MUST reject assertions with an
    // invalid signature or MAC."
    //
    // RFC 8725 §3.8: "When a JWT contains an "iss" (issuer) claim, the
    // application MUST validate that the cryptographic keys used for the
    // cryptographic operations in the JWT belong to the issuer. If they do
    // not, the application MUST reject the JWT." The issuer here is the
    // client, and its keys are the JWKS it registered.
    //
    // RFC 7515 §5.2 step 8 is the check underneath: "Validate the JWS
    // Signature against the JWS Signing Input ... in the manner defined for
    // the algorithm being used". The signature here is well formed and made
    // with the wrong key, so it is step 8 that fails, and §5.2 step 10 —
    // "If none of the validations in step 9 succeeded, then the JWS MUST be
    // considered invalid" — is what makes the assertion unusable.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "jwt-wrong-key@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let (client, _correct_pkcs8) = create_test_jwt_client(&state.store, &user.id).await;

    // Generate a different key pair (not the one registered with the client)
    let (wrong_pkcs8, _wrong_jwk) = generate_es256_signing_key();

    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec {
            scope: "openid",
            ..Default::default()
        },
    )
    .await;

    let token_endpoint = format!("{}/oauth/token", state.config().base_url);
    let assertion = build_client_assertion(&client.client_id, &token_endpoint, &wrong_pkcs8, None);

    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={}",
        code,
        urlencoding::encode("https://example.com/callback"),
        assertion
    );

    let (status, resp_body) = http_post_form(&app, "/oauth/token", &body, &[]).await;
    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::BAD_REQUEST,
        "Wrong signing key should be rejected, got {status}: {resp_body}"
    );
}

#[tokio::test]
async fn test_rfc7523_private_key_jwt_iss_sub_mismatch() {
    // RFC 7523 Section 3: For client auth, iss MUST equal sub.
    //
    // RFC 7521 §5.2: "When the client is acting on behalf of itself, the
    // Subject MUST be the value of the client's "client_id"." OIDC Core §9 on
    // `sub`: "This MUST contain the "client_id" of the OAuth Client."
    // RFC 8725 §3.8: "when the JWT contains a "sub" (subject) claim, the
    // application MUST validate that the subject value corresponds to a valid
    // subject and/or issuer-subject pair at the application." and "If the
    // issuer, subject, or the pair are invalid, the application MUST reject
    // the JWT."
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "jwt-iss-sub@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let (client, pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;

    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec {
            scope: "openid",
            ..Default::default()
        },
    )
    .await;

    // Build assertion where iss != sub
    let now = jiff::Timestamp::now().as_second();
    let header = serde_json::json!({
        "alg": "ES256",
        "typ": "JWT",
        "kid": "test-key-1"
    });
    let claims = serde_json::json!({
        "iss": client.client_id,
        "sub": "different-subject",
        "aud": format!("{}/oauth/token", state.config().base_url),
        "iat": now,
        "exp": now + 60,
        "jti": uuid::Uuid::now_v7().to_string()
    });
    let assertion = sign_jwt_assertion(&pkcs8_bytes, &header, &claims);

    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={}",
        code,
        urlencoding::encode("https://example.com/callback"),
        assertion
    );

    let (status, resp_body) = http_post_form(&app, "/oauth/token", &body, &[]).await;
    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::BAD_REQUEST,
        "iss != sub should be rejected, got {status}: {resp_body}"
    );
}

#[tokio::test]
async fn test_rfc7521_mutual_exclusion_secret_and_assertion() {
    // RFC 7521 §4.2.1: "if more than one client authentication mechanism is
    // used ... The value of the "error" parameter MUST be the "invalid_client"
    // error code." RFC 6749 §5.2: a client that "attempted to authenticate via
    // the "Authorization" request header field" gets a 401 with a matching
    // WWW-Authenticate challenge.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "jwt-mutual-excl@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let (client, pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;

    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec {
            scope: "openid",
            ..Default::default()
        },
    )
    .await;

    let token_endpoint = format!("{}/oauth/token", state.config().base_url);
    let assertion = build_client_assertion(&client.client_id, &token_endpoint, &pkcs8_bytes, None);

    // Send both client_secret and client_assertion — must be rejected
    let auth_header = client.basic_auth_header();
    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={}",
        code,
        urlencoding::encode("https://example.com/callback"),
        assertion
    );

    let response = http_post_form_full(
        &app,
        "/oauth/token",
        &body,
        &[("Authorization", &auth_header)],
    )
    .await;
    assert_eq!(
        response.status,
        StatusCode::UNAUTHORIZED,
        "Combining Basic auth with client_assertion must be rejected: {}",
        response.body
    );
    let error: serde_json::Value = serde_json::from_str(&response.body).expect("Valid JSON");
    assert_eq!(error["error"], "invalid_client");
    assert_eq!(www_authenticate(&response), "Basic");
}

// ========================================================================
// FAPI 2.0 Section 5.3.2.1-8: JWT assertion audience validation
//
// FAPI clients MUST use the issuer URL (base_url) as the audience.
// Non-FAPI clients accept both issuer and endpoint URLs.
// These tests prevent the regression where the CLI sent aud=token_endpoint_url
// which the server rejected after enforcing FAPI 2.0 compliance.
// ========================================================================

/// Create a FAPI-profiled OAuth client for testing.
async fn create_test_fapi_jwt_client(
    store: &db::store::DocumentStore,
    user_id: &str,
) -> (TestOAuthClient, Vec<u8>) {
    let (pkcs8_bytes, jwk) = generate_es256_signing_key();
    let jwks_value = serde_json::json!({ "keys": [jwk] });

    let client = create_test_client(
        store,
        user_id,
        TestClientSpec {
            jwks: TestJwks::Custom(jwks_value),
            token_endpoint_auth_method: Some(TokenEndpointAuthMethod::PrivateKeyJwt),
            fapi_profile: Some(db::FapiProfile::Fapi2Security),
            dpop_bound_access_tokens: true,
            ..Default::default()
        },
    )
    .await;

    (client, pkcs8_bytes)
}

#[tokio::test]
async fn test_fapi_client_rejects_token_endpoint_audience() {
    // FAPI 2.0 Section 5.3.2.1-8: FAPI clients MUST NOT accept the token
    // endpoint URL as audience. Only the issuer URL is allowed.
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "fapi-aud-reject@example.com").await;
    let (client, pkcs8_bytes) = create_test_fapi_jwt_client(&state.store, &user.id).await;

    let base_url = &state.config().base_url;
    let token_endpoint_url = format!("{base_url}/oauth/token");

    // Build assertion with aud = token endpoint URL (wrong for FAPI)
    let assertion =
        build_client_assertion(&client.client_id, &token_endpoint_url, &pkcs8_bytes, None);

    let body = format!(
        "grant_type=client_credentials\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={}",
        assertion
    );

    let (status, _resp) = http_post_form(&app, "/oauth/token", &body, &[]).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "FAPI client with aud=token_endpoint_url must be rejected"
    );
}

#[tokio::test]
async fn test_fapi_client_accepts_issuer_audience() {
    // FAPI 2.0 Section 5.3.2.1-8: FAPI clients MUST accept the issuer URL.
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "fapi-aud-accept@example.com").await;
    let (client, pkcs8_bytes) = create_test_fapi_jwt_client(&state.store, &user.id).await;

    let base_url = &state.config().base_url;

    // Build assertion with aud = issuer URL (correct for FAPI)
    let assertion = build_client_assertion(&client.client_id, base_url, &pkcs8_bytes, None);

    let body = format!(
        "grant_type=client_credentials\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={}",
        assertion
    );

    let (status, resp_body) = http_post_form(&app, "/oauth/token", &body, &[]).await;
    // Client auth must succeed. The grant itself may fail (unauthorized_client)
    // because the test client isn't configured for client_credentials, but
    // that's fine — invalid_client would mean auth itself failed.
    let error: serde_json::Value = serde_json::from_str(&resp_body).expect("Valid JSON");
    assert_ne!(
        error["error"], "invalid_client",
        "FAPI client with aud=issuer_url must pass client auth (status={status}): {resp_body}"
    );
}

#[tokio::test]
async fn test_non_fapi_client_accepts_token_endpoint_audience() {
    // RFC 7523 Section 3: Non-FAPI clients accept the token endpoint URL.
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "nonfapi-aud@example.com").await;
    let (client, pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;

    let base_url = &state.config().base_url;
    let token_endpoint_url = format!("{base_url}/oauth/token");

    // Build assertion with aud = token endpoint URL (valid for non-FAPI)
    let assertion =
        build_client_assertion(&client.client_id, &token_endpoint_url, &pkcs8_bytes, None);

    let body = format!(
        "grant_type=client_credentials\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={}",
        assertion
    );

    let (status, resp_body) = http_post_form(&app, "/oauth/token", &body, &[]).await;
    // Client auth must succeed. The grant may fail (unauthorized_client) but
    // invalid_client would mean client auth itself failed.
    let error: serde_json::Value = serde_json::from_str(&resp_body).expect("Valid JSON");
    assert_ne!(
        error["error"], "invalid_client",
        "Non-FAPI client with aud=token_endpoint_url must pass client auth (status={status}): {resp_body}"
    );
}

// ========================================================================
// Per-client-profile algorithm enforcement (#1003)
//
// FAPI 2.0 Section 5.4.1 restricts private_key_jwt client-assertion signing to
// PS256/ES256/EdDSA (JwsAlgorithm::FAPI_ALLOWED); RS256 is deliberately excluded.
// Non-FAPI clients keep RS256 via JwsAlgorithm::CLIENT_ASSERTION_ALLOWED. Both
// profiles accepting ES256 is already exercised by every other test in this file
// (e.g. test_fapi_client_accepts_issuer_audience, test_rfc7523_private_key_jwt_client_auth_full_flow).
// ========================================================================

#[tokio::test]
async fn test_fapi_client_rejects_rs256_assertion() {
    // FAPI 2.0 Section 5.4.1: RS256 must be rejected for FAPI-profile clients,
    // even though the assertion is otherwise well-formed and correctly signed.
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "fapi-rs256-reject@example.com").await;

    let (key_pair, jwk) = generate_rs256_signing_key();
    let jwks_value = serde_json::json!({ "keys": [jwk] });
    let client = create_test_client(
        &state.store,
        &user.id,
        TestClientSpec {
            jwks: TestJwks::Custom(jwks_value),
            token_endpoint_auth_method: Some(TokenEndpointAuthMethod::PrivateKeyJwt),
            fapi_profile: Some(db::FapiProfile::Fapi2Security),
            dpop_bound_access_tokens: true,
            ..Default::default()
        },
    )
    .await;

    let base_url = &state.config().base_url;
    let assertion = sign_client_assertion_rs256(&key_pair, &client.client_id, base_url);

    let body = format!(
        "grant_type=client_credentials\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={}",
        assertion
    );

    let (status, resp_body) = http_post_form(&app, "/oauth/token", &body, &[]).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "FAPI client with RS256 assertion must be rejected: {resp_body}"
    );
    let error: serde_json::Value = serde_json::from_str(&resp_body).expect("Valid JSON");
    assert_eq!(
        error["error"], "invalid_client",
        "FAPI client RS256 rejection must be invalid_client: {resp_body}"
    );
}

#[tokio::test]
async fn test_non_fapi_client_accepts_rs256_assertion() {
    // RFC 7523 does not restrict client-assertion algorithms; non-FAPI clients
    // keep RS256 via JwsAlgorithm::CLIENT_ASSERTION_ALLOWED.
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "nonfapi-rs256-accept@example.com").await;

    let (key_pair, jwk) = generate_rs256_signing_key();
    let jwks_value = serde_json::json!({ "keys": [jwk] });
    let client = create_test_client(
        &state.store,
        &user.id,
        TestClientSpec {
            jwks: TestJwks::Custom(jwks_value),
            token_endpoint_auth_method: Some(TokenEndpointAuthMethod::PrivateKeyJwt),
            ..Default::default()
        },
    )
    .await;

    let base_url = &state.config().base_url;
    let token_endpoint_url = format!("{base_url}/oauth/token");
    let assertion = sign_client_assertion_rs256(&key_pair, &client.client_id, &token_endpoint_url);

    let body = format!(
        "grant_type=client_credentials\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={}",
        assertion
    );

    let (status, resp_body) = http_post_form(&app, "/oauth/token", &body, &[]).await;
    // Client auth must succeed. The grant may fail (unauthorized_client) but
    // invalid_client would mean client auth itself failed.
    let error: serde_json::Value = serde_json::from_str(&resp_body).expect("Valid JSON");
    assert_ne!(
        error["error"], "invalid_client",
        "Non-FAPI client with RS256 assertion must pass client auth (status={status}): {resp_body}"
    );
}

// ========================================================================
// RFC 7523 §3 — `jti` is OPTIONAL for non-FAPI clients
//
// Regression tests for PR #409: a committed JTI must not be treated as
// the proof that JWT client auth happened. A non-FAPI client that
// legitimately omits `jti` is authenticated by `authenticate_client_jwt`,
// and the downstream proof construction in each grant handler must honor
// that instead of falling through to NoClientAuth ("Client
// authentication required").
// ========================================================================

#[tokio::test]
async fn test_rfc7523_authorization_code_grant_accepts_non_fapi_jwt_without_jti() {
    // Non-FAPI private_key_jwt + authorization_code grant + no jti → 200.
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "no-jti-authcode@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let (client, pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;

    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec {
            scope: "openid",
            ..Default::default()
        },
    )
    .await;

    let token_endpoint = format!("{}/oauth/token", state.config().base_url);
    let assertion =
        build_client_assertion_omit_jti(&client.client_id, &token_endpoint, &pkcs8_bytes);

    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={assertion}",
        code,
        urlencoding::encode("https://example.com/callback"),
    );

    let (status, resp_body) = http_post_form(&app, "/oauth/token", &body, &[]).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "authorization_code + private_key_jwt without jti must succeed (RFC 7523 §3): {resp_body}"
    );
    let response: serde_json::Value = serde_json::from_str(&resp_body).expect("Valid JSON");
    assert!(response.get("access_token").is_some());
}

#[tokio::test]
async fn test_rfc7523_client_credentials_grant_accepts_non_fapi_jwt_without_jti() {
    // Non-FAPI private_key_jwt + client_credentials grant + no jti → not 401.
    // The grant itself may be denied (unauthorized_client) because the test
    // client isn't enabled for client_credentials, but client auth itself
    // must succeed — `invalid_client` would mean auth was rejected.
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "no-jti-cc@example.com").await;
    let (client, pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;

    let token_endpoint = format!("{}/oauth/token", state.config().base_url);
    let assertion =
        build_client_assertion_omit_jti(&client.client_id, &token_endpoint, &pkcs8_bytes);

    let body = format!(
        "grant_type=client_credentials\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={assertion}",
    );

    let (status, resp_body) = http_post_form(&app, "/oauth/token", &body, &[]).await;
    let error: serde_json::Value = serde_json::from_str(&resp_body).expect("Valid JSON");
    assert_ne!(
        error["error"], "invalid_client",
        "client_credentials + private_key_jwt without jti must pass client auth \
         (status={status}, RFC 7523 §3): {resp_body}"
    );
}

#[tokio::test]
async fn test_rfc7523_token_exchange_grant_accepts_non_fapi_jwt_without_jti() {
    // Non-FAPI private_key_jwt + token_exchange grant + no jti → not 401.
    // Grant may fail downstream on subject_token validation, but client
    // auth itself must succeed.
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "no-jti-exchange@example.com").await;
    let (client, pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;

    let token_endpoint = format!("{}/oauth/token", state.config().base_url);
    let assertion =
        build_client_assertion_omit_jti(&client.client_id, &token_endpoint, &pkcs8_bytes);

    let body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
         &subject_token=dummy\
         &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={assertion}",
    );

    let (status, resp_body) = http_post_form(&app, "/oauth/token", &body, &[]).await;
    let error: serde_json::Value = serde_json::from_str(&resp_body).expect("Valid JSON");
    assert_ne!(
        error["error"], "invalid_client",
        "token_exchange + private_key_jwt without jti must pass client auth \
         (status={status}, RFC 7523 §3): {resp_body}"
    );
}

// ========================================================================
// Issue #391 — concurrent JTI replay must not produce multiple tokens.
//
// `authenticate_client_jwt` commits the JTI, so the atomic `(jti, client_id)`
// insert is the serialization point. Concurrent replayers either win the JTI
// and proceed to exchange, or lose and return `invalid_client` before any
// token is persisted.
//
// Each test below fires N concurrent requests with the same JWT assertion
// (fixed `jti`) and asserts that AT MOST one HTTP 200 is returned and AT MOST
// one session (token) ends up in the DB.
// ========================================================================

const CONCURRENT_N: usize = 8;

/// Fan out N identical POSTs to `/oauth/token` and return the response status
/// for each. The body and headers are constant across all requests.
async fn fan_out_token_requests(
    app: &axum::Router,
    body: &str,
    headers: &[(&str, &str)],
    n: usize,
) -> Vec<(StatusCode, String)> {
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..n {
        let app = app.clone();
        let body = body.to_string();
        let headers: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        set.spawn(async move {
            let header_refs: Vec<(&str, &str)> = headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            http_post_form(&app, "/oauth/token", &body, &header_refs).await
        });
    }
    let mut results = Vec::with_capacity(n);
    while let Some(res) = set.join_next().await {
        results.push(res.expect("Task panicked"));
    }
    results
}

/// Enable a list of grant types on an OAuth client.
async fn enable_grant_types(store: &db::store::DocumentStore, client_id: &str, grants: &[&str]) {
    let oauth_client = db::get_oauth_client_by_client_id(store, client_id)
        .await
        .expect("DB error")
        .expect("Client not found");
    let grants: Vec<String> = grants.iter().map(|s| (*s).to_string()).collect();
    store
        .modify::<OAuthClientDoc, _>(&oauth_client.id, |data| {
            data.grant_types = Some(grants.clone());
        })
        .await
        .expect("Failed to update grant_types");
}

/// Count `SessionDoc` rows indexed under a given user_id. For client_credentials
/// grants the session's `user_id` is the client_id; for authorization_code it
/// is the actual user's id.
async fn count_sessions_for_user(store: &db::store::DocumentStore, user_id: &str) -> i64 {
    store
        .count::<SessionDoc>("user_id", user_id)
        .await
        .expect("count must not error")
}

#[tokio::test]
async fn test_jwt_assertion_jti_concurrent_replay_client_credentials() {
    // Strongest of the four concurrent-replay tests: no per-request resource
    // (no auth code) to gate concurrency. Without the fix, every concurrent
    // request reaches `exchange_client_credentials` and persists a session
    // before any of them commits the JTI.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "jti-race-cc@example.com").await;
    let (client, pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;
    enable_grant_types(&state.store, &client.client_id, &["client_credentials"]).await;

    let token_endpoint = format!("{}/oauth/token", state.config().base_url);
    let fixed_jti = "race-cc-jti-12345";
    let assertion = build_client_assertion(
        &client.client_id,
        &token_endpoint,
        &pkcs8_bytes,
        Some(fixed_jti),
    );

    let body = format!(
        "grant_type=client_credentials\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={assertion}"
    );

    let results = fan_out_token_requests(&app, &body, &[], CONCURRENT_N).await;

    let successes = results.iter().filter(|(s, _)| *s == StatusCode::OK).count();
    assert!(
        successes <= 1,
        "At most one concurrent replay may succeed, got {successes}. \
         Responses: {results:?}"
    );

    // The session's `user_id` field for a client_credentials grant is the
    // client_id (RFC 9068 Section 2.2). At most one session must exist.
    let session_count = count_sessions_for_user(&state.store, &client.client_id).await;
    assert!(
        session_count <= 1,
        "At most one access-token session may be persisted, got {session_count}"
    );
}

#[tokio::test]
async fn test_jwt_assertion_jti_concurrent_replay_authorization_code() {
    // Concurrent replay against the authorization_code grant. The auth code
    // itself is single-use, so even without the JTI fix you'd see at most one
    // success — but you'd see multiple persisted sessions if the JTI race were
    // the only protection. The combined check below verifies both invariants.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "jti-race-ac@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let (client, pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;

    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec {
            scope: "openid",
            ..Default::default()
        },
    )
    .await;

    let token_endpoint = format!("{}/oauth/token", state.config().base_url);
    let fixed_jti = "race-ac-jti-12345";
    let assertion = build_client_assertion(
        &client.client_id,
        &token_endpoint,
        &pkcs8_bytes,
        Some(fixed_jti),
    );

    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={assertion}",
        urlencoding::encode("https://example.com/callback")
    );

    let results = fan_out_token_requests(&app, &body, &[], CONCURRENT_N).await;

    let successes = results.iter().filter(|(s, _)| *s == StatusCode::OK).count();
    assert!(
        successes <= 1,
        "At most one concurrent replay may succeed, got {successes}. \
         Responses: {results:?}"
    );

    let session_count = count_sessions_for_user(&state.store, &user.id).await;
    assert!(
        session_count <= 1,
        "At most one access-token session may be persisted, got {session_count}"
    );
}

#[tokio::test]
async fn test_jwt_assertion_jti_concurrent_replay_token_exchange() {
    // Concurrent replay against the token-exchange grant. The subject_token
    // can be reused across exchanges, so the JTI uniqueness is the sole
    // serialization point.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "jti-race-tx@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let (client, pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;
    // Allow both grants on the same client: authorization_code to seed the
    // subject_token, token-exchange for the replay.
    enable_grant_types(
        &state.store,
        &client.client_id,
        &[
            "authorization_code",
            "urn:ietf:params:oauth:grant-type:token-exchange",
        ],
    )
    .await;

    // Seed an access token to use as subject_token via a one-shot
    // authorization_code exchange (single-use, unique JTI).
    let seed_code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec {
            scope: "openid",
            ..Default::default()
        },
    )
    .await;

    let token_endpoint = format!("{}/oauth/token", state.config().base_url);
    let seed_assertion =
        build_client_assertion(&client.client_id, &token_endpoint, &pkcs8_bytes, None);
    let seed_body = format!(
        "grant_type=authorization_code&code={seed_code}&redirect_uri={}\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={seed_assertion}",
        urlencoding::encode("https://example.com/callback")
    );
    let (seed_status, seed_resp) = http_post_form(&app, "/oauth/token", &seed_body, &[]).await;
    assert_eq!(
        seed_status,
        StatusCode::OK,
        "seed token must issue: {seed_resp}"
    );
    let seed_json: serde_json::Value = serde_json::from_str(&seed_resp).expect("Valid JSON");
    let subject_token = seed_json["access_token"]
        .as_str()
        .expect("access_token")
        .to_string();

    // Sessions persisted so far: the one from the seed exchange.
    let baseline_sessions = count_sessions_for_user(&state.store, &user.id).await;

    let fixed_jti = "race-tx-jti-12345";
    let replay_assertion = build_client_assertion(
        &client.client_id,
        &token_endpoint,
        &pkcs8_bytes,
        Some(fixed_jti),
    );
    let body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
         &subject_token={subject_token}\
         &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={replay_assertion}"
    );

    let results = fan_out_token_requests(&app, &body, &[], CONCURRENT_N).await;

    let successes = results.iter().filter(|(s, _)| *s == StatusCode::OK).count();
    assert!(
        successes <= 1,
        "At most one concurrent replay may succeed, got {successes}. \
         Responses: {results:?}"
    );

    let new_sessions = count_sessions_for_user(&state.store, &user.id).await - baseline_sessions;
    assert!(
        new_sessions <= 1,
        "At most one new exchanged-token session may be persisted, got {new_sessions}"
    );
}

// RFC 6749 §3.3: a requested scope that grants nothing cannot be reported,
// so the FIDO2 grant refuses it with §5.2 `invalid_scope`. The scope is
// checked before the assertion, so a garbage assertion is never reached and
// the challenge state is left unconsumed.
#[tokio::test]
async fn test_fido2_assertion_refuses_scope_granting_nothing() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "fido2-scope@example.com").await;
    let (client, pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;
    let token_endpoint = format!("{}/oauth/token", state.config().base_url);
    let assertion = build_client_assertion(&client.client_id, &token_endpoint, &pkcs8_bytes, None);
    let garbage_assertion = URL_SAFE_NO_PAD.encode(b"{}");

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:fido2-assertion\
             &assertion={garbage_assertion}\
             &scope=profile\
             &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
             &client_assertion={assertion}"
        ),
        &[],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_scope", "{body}");
}

#[tokio::test]
async fn test_jwt_assertion_jti_concurrent_replay_fido2_assertion() {
    // The fido2-assertion grant requires a real WebAuthn signature, which
    // can't be faked in unit tests. We use a garbage assertion so that
    // `exchange_fido2_assertion` will fail with `invalid_grant` for any
    // request that reaches it. The JTI is committed before
    // `exchange_fido2_assertion`, so at most one of N concurrent requests
    // can pass the JTI commit and reach (and fail at) the exchange step,
    // returning `invalid_grant`.
    // The other N-1 lose the JTI race and return `invalid_client`.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "jti-race-fido2@example.com").await;
    let (client, pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;

    let token_endpoint = format!("{}/oauth/token", state.config().base_url);
    let fixed_jti = "race-fido2-jti-12345";
    let assertion = build_client_assertion(
        &client.client_id,
        &token_endpoint,
        &pkcs8_bytes,
        Some(fixed_jti),
    );

    // Garbage FIDO2 assertion — base64url of empty JSON object will fail at
    // state-JWT verification, returning invalid_grant from exchange_fido2_assertion.
    let garbage_assertion = URL_SAFE_NO_PAD.encode(b"{}");

    let body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:fido2-assertion\
         &assertion={garbage_assertion}\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={assertion}"
    );

    let results = fan_out_token_requests(&app, &body, &[], CONCURRENT_N).await;

    // No request can succeed (garbage assertion), but the SHAPE of errors
    // tells us where the JTI commit sat:
    //   At most one `invalid_grant` (reached exchange); the rest
    //   `invalid_client` (lost the JTI race).
    let invalid_grants = results
        .iter()
        .filter_map(|(_, body)| serde_json::from_str::<serde_json::Value>(body).ok())
        .filter(|j| j["error"] == "invalid_grant")
        .count();
    assert!(
        invalid_grants <= 1,
        "At most one concurrent replay may reach exchange_fido2_assertion (and fail), \
         got {invalid_grants} `invalid_grant` responses out of {}. Responses: {results:?}",
        results.len()
    );
}

// ========================================================================
// DPoP nonce retry leaves the JTI unconsumed.
//
// DPoP validation runs before client authentication, so a request rejected
// with `use_dpop_nonce` has not committed the JTI, and the client can retry
// with the same JWT assertion and a DPoP proof that carries the new nonce.
//
// The pre-existing `test_rfc9449_dpop_nonce_required_retry_with_nonce_succeeds`
// covers this for basic_auth clients. This test seals the contract for the
// `private_key_jwt` (JWT-assertion) client auth path.
// ========================================================================

fn generate_dpop_key_pair() -> (EcdsaKeyPair, serde_json::Value) {
    use aws_lc_rs::signature::KeyPair;

    let rng = aws_lc_rs::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .expect("Failed to generate DPoP key");
    let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
        .expect("Failed to parse DPoP key");

    let pub_bytes = key_pair.public_key().as_ref();
    let x = URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]);
    let y = URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]);
    let jwk = serde_json::json!({ "kty": "EC", "crv": "P-256", "x": x, "y": y });
    (key_pair, jwk)
}

fn create_dpop_proof(
    key_pair: &EcdsaKeyPair,
    jwk: &serde_json::Value,
    method: &str,
    uri: &str,
    nonce: Option<&str>,
) -> String {
    let header = serde_json::json!({
        "typ": "dpop+jwt",
        "alg": "ES256",
        "jwk": jwk,
    });
    let now = jiff::Timestamp::now().as_second();
    let mut claims = serde_json::json!({
        "jti": uuid::Uuid::now_v7().to_string(),
        "htm": method,
        "htu": uri,
        "iat": now,
    });
    if let Some(n) = nonce {
        claims["nonce"] = serde_json::json!(n);
    }
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("JSON encode"));
    let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("JSON encode"));
    let signing_input = format!("{header_b64}.{claims_b64}");
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let sig = key_pair
        .sign(&rng, signing_input.as_bytes())
        .expect("Failed to sign DPoP proof");
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
    format!("{header_b64}.{claims_b64}.{sig_b64}")
}

#[tokio::test]
async fn test_jwt_assertion_dpop_use_nonce_retry_succeeds() {
    // Setup: private_key_jwt client + authorization_code grant + DPoP.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "jti-dpop-retry@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let (client, pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;

    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec {
            scope: "openid",
            ..Default::default()
        },
    )
    .await;

    let token_endpoint = format!("{}/oauth/token", state.config().base_url);
    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();

    // The SAME JTI is used for both attempts.
    let fixed_jti = "dpop-retry-jti-12345";
    let assertion = build_client_assertion(
        &client.client_id,
        &token_endpoint,
        &pkcs8_bytes,
        Some(fixed_jti),
    );

    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={assertion}",
        urlencoding::encode("https://example.com/callback")
    );

    // Step 1: DPoP proof without nonce. Server returns use_dpop_nonce + a
    // DPoP-Nonce header. The JTI must NOT be committed at this point.
    let no_nonce_proof = create_dpop_proof(&dpop_key, &dpop_jwk, "POST", &token_endpoint, None);
    let first =
        http_post_form_full(&app, "/oauth/token", &body, &[("DPoP", &no_nonce_proof)]).await;
    assert!(
        first.status == StatusCode::BAD_REQUEST || first.status == StatusCode::UNAUTHORIZED,
        "First DPoP request without nonce must be rejected, got {} : {}",
        first.status,
        first.body
    );
    let server_nonce = first
        .headers
        .get("DPoP-Nonce")
        .expect("DPoP-Nonce header must be present in use_dpop_nonce response")
        .to_str()
        .expect("DPoP-Nonce must be valid UTF-8")
        .to_string();

    // Step 2: Retry with the server-provided nonce and the SAME JWT
    // assertion (same jti).
    let nonce_proof = create_dpop_proof(
        &dpop_key,
        &dpop_jwk,
        "POST",
        &token_endpoint,
        Some(&server_nonce),
    );
    let second = http_post_form_full(&app, "/oauth/token", &body, &[("DPoP", &nonce_proof)]).await;
    assert_eq!(
        second.status,
        StatusCode::OK,
        "DPoP-nonce retry with same JWT assertion must succeed: {}",
        second.body
    );
    let token_resp: serde_json::Value = serde_json::from_str(&second.body).expect("Valid JSON");
    assert!(
        token_resp.get("access_token").is_some(),
        "Successful retry must return access_token: {}",
        second.body
    );
}

/// The client_credentials, token-exchange, and fido2-assertion grants check
/// DPoP before client authentication too: the nonce retry with the same
/// assertion is not refused as a replay. The token-exchange subject token and
/// the FIDO2 assertion are garbage, so those retries fail later, at the grant.
#[tokio::test]
async fn test_jwt_assertion_dpop_use_nonce_retry_reuses_assertion_for_every_grant() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "jti-dpop-retry-grants@example.com").await;
    let token_endpoint = format!("{}/oauth/token", state.config().base_url);
    let garbage = URL_SAFE_NO_PAD.encode(b"{}");
    let grants = [
        (
            "client_credentials",
            "grant_type=client_credentials".to_string(),
        ),
        (
            "urn:ietf:params:oauth:grant-type:token-exchange",
            format!(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
                 &subject_token={garbage}\
                 &subject_token_type=urn:ietf:params:oauth:token-type:access_token"
            ),
        ),
        (
            "urn:ietf:params:oauth:grant-type:fido2-assertion",
            format!(
                "grant_type=urn:ietf:params:oauth:grant-type:fido2-assertion&assertion={garbage}"
            ),
        ),
    ];
    for (grant, grant_params) in grants {
        let (client, pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;
        enable_grant_types(&state.store, &client.client_id, &[grant]).await;
        let assertion = build_client_assertion(
            &client.client_id,
            &token_endpoint,
            &pkcs8_bytes,
            Some(&format!("dpop-retry-{}", client.client_id)),
        );
        let body = format!(
            "{grant_params}\
             &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
             &client_assertion={assertion}"
        );
        let (dpop_key, dpop_jwk) = generate_dpop_key_pair();

        let proof = create_dpop_proof(&dpop_key, &dpop_jwk, "POST", &token_endpoint, None);
        let first = http_post_form_full(&app, "/oauth/token", &body, &[("DPoP", &proof)]).await;
        let json: serde_json::Value = serde_json::from_str(&first.body).expect("Valid JSON");
        assert_eq!(json["error"], "use_dpop_nonce", "{grant}: {}", first.body);
        let nonce = first
            .headers
            .get("DPoP-Nonce")
            .and_then(|v| v.to_str().ok())
            .expect("DPoP-Nonce header")
            .to_string();

        let proof = create_dpop_proof(&dpop_key, &dpop_jwk, "POST", &token_endpoint, Some(&nonce));
        let (status, resp) = http_post_form(&app, "/oauth/token", &body, &[("DPoP", &proof)]).await;
        let json: serde_json::Value = serde_json::from_str(&resp).unwrap_or_default();
        assert!(
            status != StatusCode::UNAUTHORIZED && json["error"] != "invalid_client",
            "{grant}: nonce retry with the same assertion was refused ({status}): {resp}"
        );
    }
}

// ========================================================================
// RFC 7523 — private_key_jwt + DPoP at the token endpoint
//
// Covers vouch-conformance TOKEN_TEST_HANDOFF.md scenarios 18–21, 23
// (private_key_jwt + DPoP-bound code, FAPI 2.0 sender-constraint check).
// ========================================================================

/// Compute the RFC 7638 JWK thumbprint (jkt) for a DPoP JWK with EC P-256 members.
fn pkjwt_dpop_jkt(jwk: &serde_json::Value) -> String {
    let canonical = serde_json::json!({
        "crv": jwk["crv"],
        "kty": jwk["kty"],
        "x": jwk["x"],
        "y": jwk["y"]
    });
    let bytes = serde_json::to_vec(&canonical).expect("serialize JWK");
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes);
    URL_SAFE_NO_PAD.encode(digest.as_ref())
}

/// RFC 9449 §5 + RFC 7523 §3: `private_key_jwt`-authenticated client presents
/// a DPoP proof at `/oauth/token` and exchanges a code that was bound to the
/// same DPoP key. Result: DPoP-bound access token with `cnf.jkt`.
#[tokio::test]
async fn test_rfc7523_token_private_key_jwt_plus_dpop_succeeds() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "pkjwt-dpop-ok@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let (client, pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;

    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();
    let jkt = pkjwt_dpop_jkt(&dpop_jwk);
    let token_endpoint = format!("{}/oauth/token", state.config().base_url);

    // Authorization code carries the dpop_jkt binding.
    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec {
            dpop_jkt: Some(&jkt),
            ..Default::default()
        },
    )
    .await;

    // Acquire DPoP nonce via the throwaway proof.
    let throwaway = create_dpop_proof(&dpop_key, &dpop_jwk, "POST", &token_endpoint, None);
    let probe = http_post_form_full(
        &app,
        "/oauth/token",
        "grant_type=authorization_code&code=dummy",
        &[("DPoP", &throwaway)],
    )
    .await;
    let nonce = probe
        .headers
        .get("DPoP-Nonce")
        .expect("server must return DPoP-Nonce")
        .to_str()
        .expect("nonce UTF-8")
        .to_string();

    let proof = create_dpop_proof(&dpop_key, &dpop_jwk, "POST", &token_endpoint, Some(&nonce));
    let assertion = build_client_assertion(&client.client_id, &token_endpoint, &pkcs8_bytes, None);

    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={assertion}",
        urlencoding::encode("https://example.com/callback"),
    );

    let (status, response_body) =
        http_post_form(&app, "/oauth/token", &body, &[("DPoP", &proof)]).await;

    assert_eq!(
        status,
        StatusCode::OK,
        "private_key_jwt + DPoP exchange must succeed: {response_body}"
    );
    let json: serde_json::Value = serde_json::from_str(&response_body).expect("Valid JSON");
    assert_eq!(json["token_type"].as_str(), Some("DPoP"));

    let access_token = json["access_token"].as_str().expect("access_token");
    let claims = decode_jwt_payload(access_token);
    assert_eq!(
        claims["cnf"]["jkt"].as_str(),
        Some(jkt.as_str()),
        "cnf.jkt must match DPoP proof key thumbprint"
    );
}

/// RFC 9449 §10.1: When the authorization code carries a `dpop_jkt` and the
/// token request presents a DPoP proof from a different key, the token
/// endpoint must reject with `invalid_grant`. Verified for `private_key_jwt`.
#[tokio::test]
async fn test_rfc7523_token_private_key_jwt_plus_dpop_invalid_grant_jkt_mismatch() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "pkjwt-dpop-mismatch@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let (client, pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;

    // Authorization is bound to key A's jkt.
    let (_key_a, jwk_a) = generate_dpop_key_pair();
    let jkt_a = pkjwt_dpop_jkt(&jwk_a);
    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec {
            dpop_jkt: Some(&jkt_a),
            ..Default::default()
        },
    )
    .await;

    // Token request signs with key B.
    let (key_b, jwk_b) = generate_dpop_key_pair();
    let token_endpoint = format!("{}/oauth/token", state.config().base_url);

    // Get a DPoP nonce using key B.
    let probe_proof = create_dpop_proof(&key_b, &jwk_b, "POST", &token_endpoint, None);
    let probe = http_post_form_full(
        &app,
        "/oauth/token",
        "grant_type=authorization_code&code=dummy",
        &[("DPoP", &probe_proof)],
    )
    .await;
    let nonce = probe
        .headers
        .get("DPoP-Nonce")
        .expect("nonce header")
        .to_str()
        .expect("utf8")
        .to_string();

    let proof_b = create_dpop_proof(&key_b, &jwk_b, "POST", &token_endpoint, Some(&nonce));
    let assertion = build_client_assertion(&client.client_id, &token_endpoint, &pkcs8_bytes, None);

    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={assertion}",
        urlencoding::encode("https://example.com/callback"),
    );

    let (status, response_body) =
        http_post_form(&app, "/oauth/token", &body, &[("DPoP", &proof_b)]).await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "jkt mismatch must return 400: {response_body}"
    );
    let json: serde_json::Value = serde_json::from_str(&response_body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_grant");
}

/// RFC 9449 §4.3 / §8: A `private_key_jwt`-authenticated DPoP token request
/// without a server-issued nonce must be rejected with `use_dpop_nonce`. The
/// response carries the `DPoP-Nonce` header so the client can retry.
#[tokio::test]
async fn test_rfc7523_token_private_key_jwt_plus_dpop_use_dpop_nonce() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "pkjwt-dpop-nonce@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let (client, pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;

    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();
    let jkt = pkjwt_dpop_jkt(&dpop_jwk);
    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec {
            dpop_jkt: Some(&jkt),
            ..Default::default()
        },
    )
    .await;

    let token_endpoint = format!("{}/oauth/token", state.config().base_url);
    // Proof carries no nonce — server must reject with use_dpop_nonce.
    let proof = create_dpop_proof(&dpop_key, &dpop_jwk, "POST", &token_endpoint, None);
    let assertion = build_client_assertion(&client.client_id, &token_endpoint, &pkcs8_bytes, None);

    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={assertion}",
        urlencoding::encode("https://example.com/callback"),
    );

    let response = http_post_form_full(&app, "/oauth/token", &body, &[("DPoP", &proof)]).await;
    assert_eq!(
        response.status,
        StatusCode::BAD_REQUEST,
        "DPoP request without nonce must return 400: {}",
        response.body
    );
    let json: serde_json::Value = serde_json::from_str(&response.body).expect("Valid JSON");
    assert_eq!(json["error"], "use_dpop_nonce");
    assert!(
        response.headers.get("DPoP-Nonce").is_some(),
        "Response must include DPoP-Nonce header so the client can retry"
    );
}

/// RFC 7523 §3 + RFC 9449 §5: A bad `client_assertion` JWT must fail client
/// authentication with `invalid_client` even when a valid DPoP proof is
/// present.
#[tokio::test]
async fn test_rfc7523_token_private_key_jwt_plus_dpop_invalid_client_bad_jwt() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "pkjwt-dpop-badjwt@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let (client, _pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;

    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();
    let jkt = pkjwt_dpop_jkt(&dpop_jwk);
    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec {
            dpop_jkt: Some(&jkt),
            ..Default::default()
        },
    )
    .await;

    let token_endpoint = format!("{}/oauth/token", state.config().base_url);
    let throwaway = create_dpop_proof(&dpop_key, &dpop_jwk, "POST", &token_endpoint, None);
    let probe = http_post_form_full(
        &app,
        "/oauth/token",
        "grant_type=authorization_code&code=dummy",
        &[("DPoP", &throwaway)],
    )
    .await;
    let nonce = probe
        .headers
        .get("DPoP-Nonce")
        .expect("nonce")
        .to_str()
        .expect("utf8")
        .to_string();
    let proof = create_dpop_proof(&dpop_key, &dpop_jwk, "POST", &token_endpoint, Some(&nonce));

    // Sign the assertion with a wrong key.
    let (wrong_pkcs8, _wrong_jwk) = generate_es256_signing_key();
    let bad_assertion =
        build_client_assertion(&client.client_id, &token_endpoint, &wrong_pkcs8, None);

    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={bad_assertion}",
        urlencoding::encode("https://example.com/callback"),
    );

    let (status, response_body) =
        http_post_form(&app, "/oauth/token", &body, &[("DPoP", &proof)]).await;

    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "Bad client_assertion must return 401: {response_body}"
    );
    let json: serde_json::Value = serde_json::from_str(&response_body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_client");
}

/// FAPI 2.0 §5.3.2.1: FAPI clients require sender-constrained access tokens.
/// `private_key_jwt` alone is client authentication — not sender-constraint.
/// Without DPoP and without mTLS, the token endpoint must reject with
/// `invalid_request` "FAPI 2.0 requires sender-constrained access tokens
/// (DPoP or mTLS required)".
#[tokio::test]
async fn test_rfc7523_token_fapi_client_invalid_request_no_dpop_or_mtls() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "fapi-pkjwt-nosc@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    // FAPI profile WITHOUT dpop_bound_access_tokens=true so the
    // FAPI sender-constraint check fires (instead of the DPoP-required check).
    let (pkcs8_bytes, jwk) = generate_es256_signing_key();
    let jwks_value = serde_json::json!({ "keys": [jwk] });
    let client = create_test_client(
        &state.store,
        &user.id,
        TestClientSpec {
            jwks: TestJwks::Custom(jwks_value),
            token_endpoint_auth_method: Some(TokenEndpointAuthMethod::PrivateKeyJwt),
            fapi_profile: Some(db::FapiProfile::Fapi2Security),
            ..Default::default()
        },
    )
    .await;

    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec::default(),
    )
    .await;
    let issuer = &state.config().base_url;
    let assertion = build_client_assertion(&client.client_id, issuer, &pkcs8_bytes, None);

    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={assertion}",
        urlencoding::encode("https://example.com/callback"),
    );

    let (status, response_body) = http_post_form(&app, "/oauth/token", &body, &[]).await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "FAPI client without DPoP/mTLS must return 400: {response_body}"
    );
    let json: serde_json::Value = serde_json::from_str(&response_body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_request");
    assert!(
        json["error_description"]
            .as_str()
            .unwrap_or("")
            .contains("sender-constrained"),
        "error_description must mention sender-constrained: {response_body}"
    );
}

// ========================================================================
// Regression: residual-window JTI replay after cleanup (RFC 7523 §3 item 7)
//
// The JTI replay-prevention record's `expires_at` MUST be derived from the
// validated assertion's `exp` (`exp + CLOCK_SKEW_SECONDS`), not from
// `now_commit + jwt_assertion_max_lifetime_seconds`. With the latter, an
// assertion minted at the slice upper bound (`lifetime = max_lifetime`)
// has its JTI record become cleanup-eligible at `commit_now + max_lifetime`
// while the validator (`validate_jwt_assertion`) still accepts the
// assertion until `exp + CLOCK_SKEW_SECONDS = commit_now + max_lifetime +
// CLOCK_SKEW_SECONDS` — a ~10 s window in which a cleanup tick deletes the
// row and a verbatim replay re-issues an access token.
//
// This test composes the full handler path through that residual window:
// it waits until the OLD (buggy) `expires_at` would be cleanup-eligible,
// runs the cleanup routine the periodic task runs, then replays the same
// assertion. Under the fix: cleanup deletes nothing (`expires_at = exp +
// skew` is still in the future) and the replay collides on the
// still-present `(jti, client_id)` PRIMARY KEY → no second token. Under
// the bug: cleanup deletes the row and the replay re-issues a second
// access token.
//
// `jwt_assertion_max_lifetime_seconds` is overridden to 2 s to compress the
// residual-window opening from ~300 s to ~2 s of real wall-clock so the
// test is CI-tractable. The mechanism is config-independent (the arithmetic
// holds for any `max_lifetime`); this exercises the slice upper bound
// (`lifetime = max_lifetime`).
// ========================================================================

/// Build a JWT client assertion with explicit `iat`/`exp` (seconds since
/// epoch) and a fixed `jti`, signed with the given ES256 key. The shared
/// `build_client_assertion` helper hardcodes `exp = iat + 60`; the
/// residual-window regression needs `exp = iat + max_lifetime` with a
/// short `max_lifetime`, so the assertion is built inline.
fn build_client_assertion_with_exp(
    client_id: &str,
    audience: &str,
    pkcs8_bytes: &[u8],
    iat: i64,
    exp: i64,
    jti: &str,
) -> String {
    let header = serde_json::json!({ "alg": "ES256", "typ": "JWT", "kid": "test-key-1" });
    let claims = serde_json::json!({
        "iss": client_id,
        "sub": client_id,
        "aud": audience,
        "iat": iat,
        "exp": exp,
        "jti": jti
    });
    sign_jwt_assertion(pkcs8_bytes, &header, &claims)
}

/// Override `jwt_assertion_max_lifetime_seconds` on an already-built test
/// app. The handler re-reads `state.config()` (an `ArcSwap`) on each
/// request, so a post-build `store` takes effect for the very next token
/// request.
async fn override_jwt_assertion_max_lifetime(
    state: &std::sync::Arc<crate::AppState>,
    seconds: i64,
) {
    let mut new_config = (**state.config()).clone();
    new_config.jwt_assertion_max_lifetime_seconds = seconds;
    state.config.store(std::sync::Arc::new(new_config));
}

#[tokio::test]
async fn test_rfc7523_private_key_jwt_jti_replay_rejected_after_cleanup_in_residual_window() {
    // The regression: after a cleanup tick lands in the residual window,
    // a verbatim replay MUST be rejected (under the bug it would succeed
    // and re-issue a second access token).
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "residual-after@example.com").await;
    let (client, pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;
    enable_grant_types(&state.store, &client.client_id, &["client_credentials"]).await;

    // A zero max lifetime puts the residual window entirely in the past
    // from the moment the JTI is committed, so no wall-clock time has to
    // elapse for the buggy formula to become cleanup-eligible.
    override_jwt_assertion_max_lifetime(&state, 0).await;

    let token_endpoint = format!("{}/oauth/token", state.config().base_url);
    let fixed_jti = "residual-window-replay-after-cleanup";
    let now = jiff::Timestamp::now().as_second();
    // `iat = exp = now` ⇒ `lifetime = 0 = max_lifetime`; the lifetime gate
    // is a strict `>`, so the assertion is admitted, and the validator keeps
    // accepting it until `exp + 10` (the full CLOCK_SKEW residual window).
    let assertion = build_client_assertion_with_exp(
        &client.client_id,
        &token_endpoint,
        &pkcs8_bytes,
        now,
        now,
        fixed_jti,
    );

    let body = format!(
        "grant_type=client_credentials\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={assertion}"
    );

    // First use: 200 + access_token. Authentication records the JTI with
    // `expires_at = exp + CLOCK_SKEW_SECONDS`.
    let (status1, resp1) = http_post_form(&app, "/oauth/token", &body, &[]).await;
    assert_eq!(status1, StatusCode::OK, "first use must succeed: {resp1}");
    let resp1_json: serde_json::Value = serde_json::from_str(&resp1).expect("Valid JSON");
    let first_token = resp1_json["access_token"]
        .as_str()
        .expect("access_token")
        .to_string();

    // Run the same cleanup routine `infra/cleanup.rs:221` runs on a real
    // tick. Under the fix, the row's `expires_at = exp + CLOCK_SKEW` is
    // still ~10 s in the future, so cleanup deletes nothing — this
    // assertion is the one that inverts under the bug (where `expires_at =
    // commit_now + max_lifetime = commit_now` is already in the past and
    // `deleted == 1`).
    let deleted = db::delete_expired_jwt_assertion_jtis(&state.store)
        .await
        .expect("cleanup must not error");
    assert_eq!(
        deleted, 0,
        "JTI committed at the slice upper bound MUST NOT be cleanup-eligible \
         while the validator still accepts the assertion (RFC 7523 §3 item 7) \
         — `expires_at` must be `exp + CLOCK_SKEW_SECONDS`, not \
         `now_commit + max_lifetime`. `deleted == 1` here means the \
         residual-window replay bug is present"
    );

    // Verbatim replay (same `jti`, same `exp`, same signature). The row is
    // still present, so the deterministic `(jti, client_id)` PRIMARY KEY
    // collision rejects the replay. Under the bug, the row was deleted and
    // a second, distinct access token would be issued here.
    let (status2, resp2) = http_post_form(&app, "/oauth/token", &body, &[]).await;
    assert!(
        status2 == StatusCode::UNAUTHORIZED || status2 == StatusCode::BAD_REQUEST,
        "Verbatim replay after cleanup in the residual window MUST be \
         rejected (RFC 7523 §3 item 7), got {status2}: {resp2}"
    );
    // Defensive: no second access token may have been issued.
    if let Ok(resp2_json) = serde_json::from_str::<serde_json::Value>(&resp2) {
        assert!(
            resp2_json.get("access_token").is_none(),
            "No access token may be issued for a verbatim replay after \
             cleanup in the residual window: {resp2}"
        );
    }
    // The first token is unaffected (defensive; this line mainly documents
    // that the legitimate issuance is untouched).
    assert!(!first_token.is_empty());
}

// ========================================================================
// RFC 6749 §5.2 `unauthorized_client` — grant_types enforcement across every
// grant handler that authenticates a client.
//
// RFC 6749 §5.2 defines the code as "The authenticated client is not
// authorized to use this authorization grant type", and RFC 7591 §2 describes
// `grant_types` as the grants "that the client can use at the token endpoint".
// Neither document imposes a MUST on the server to enforce the list, so what
// these tests pin is a local invariant rather than a conformance requirement:
// every handler that resolves an authenticated client consults
// `is_authorized_for_grant` before issuing anything.
//
// All five are covered — `client_credentials` in `exchange_client_credentials`,
// `device_code` in `handlers/device.rs`, and token-exchange, fido2-assertion,
// and authorization_code here. A client restricted to a list that omits the
// grant it requests MUST receive `unauthorized_client`, and each test
// pairs that with a control proving the gate — not client authentication — is
// what rejected.
// ========================================================================

#[tokio::test]
async fn test_grant_types_enforcement_rejects_token_exchange_for_unauthorized_client() {
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "grant-types-te@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let (client, pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;
    // Restrict the client to authorization_code only — the dynamic-registration
    // default when `grant_types` is omitted. token-exchange is NOT authorized.
    enable_grant_types(&state.store, &client.client_id, &["authorization_code"]).await;

    let token_endpoint = format!("{}/oauth/token", state.config().base_url);

    // Seed an access token via the authorization_code grant — which this client
    // *is* registered for — to use as the exchange `subject_token`. This also
    // proves the registered grant still works.
    let seed_code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec {
            scope: "openid",
            ..Default::default()
        },
    )
    .await;
    let seed_assertion =
        build_client_assertion(&client.client_id, &token_endpoint, &pkcs8_bytes, None);
    let seed_body = format!(
        "grant_type=authorization_code&code={seed_code}&redirect_uri={}\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={seed_assertion}",
        urlencoding::encode("https://example.com/callback")
    );
    let (seed_status, seed_resp) = http_post_form(&app, "/oauth/token", &seed_body, &[]).await;
    assert_eq!(
        seed_status,
        StatusCode::OK,
        "seed authorization_code exchange must succeed: {seed_resp}"
    );
    let seed_json: serde_json::Value = serde_json::from_str(&seed_resp).expect("Valid JSON");
    let subject_token = seed_json["access_token"]
        .as_str()
        .expect("access_token")
        .to_string();

    // Attempt token-exchange with the authenticated-but-unauthorized client.
    // RFC 8693 §2.2.2 routes errors to RFC 6749 §5.2, whose `unauthorized_client`
    // is exactly "the authenticated client is not authorized to use this grant type."
    let exchange_assertion =
        build_client_assertion(&client.client_id, &token_endpoint, &pkcs8_bytes, None);
    let exchange_body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
         &subject_token={subject_token}\
         &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={exchange_assertion}"
    );
    let (exchange_status, exchange_resp) =
        http_post_form(&app, "/oauth/token", &exchange_body, &[]).await;
    assert_eq!(
        exchange_status,
        StatusCode::BAD_REQUEST,
        "token_exchange must be rejected for a client not registered for it: {exchange_resp}"
    );
    let exchange_json: serde_json::Value =
        serde_json::from_str(&exchange_resp).expect("Valid JSON");
    assert_eq!(
        exchange_json["error"], "unauthorized_client",
        "token_exchange must return unauthorized_client: {exchange_resp}"
    );

    // Control: client_credentials is enforced the same way — the same
    // restricted client must also be rejected there.
    let cc_assertion =
        build_client_assertion(&client.client_id, &token_endpoint, &pkcs8_bytes, None);
    let cc_body = format!(
        "grant_type=client_credentials\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={cc_assertion}"
    );
    let (cc_status, cc_resp) = http_post_form(&app, "/oauth/token", &cc_body, &[]).await;
    assert_eq!(
        cc_status,
        StatusCode::BAD_REQUEST,
        "client_credentials should reject a client not registered for it: {cc_resp}"
    );
    let cc_json: serde_json::Value = serde_json::from_str(&cc_resp).expect("Valid JSON");
    assert_eq!(
        cc_json["error"], "unauthorized_client",
        "client_credentials should return unauthorized_client: {cc_resp}"
    );
}

#[tokio::test]
async fn test_grant_types_enforcement_rejects_fido2_assertion_for_unauthorized_client() {
    // The fido2-assertion grant requires a real WebAuthn signature, which unit
    // tests cannot fabricate. The point of THIS test is solely the grant_types
    // authorization gate, which runs AFTER client auth but BEFORE the WebAuthn
    // assertion is examined — so a garbage assertion never reaches
    // `exchange_fido2_assertion`. A client restricted to `["authorization_code"]`
    // MUST be rejected with `unauthorized_client` (not `invalid_grant`).
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "grant-types-fido2@example.com").await;
    let (client, pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;
    enable_grant_types(&state.store, &client.client_id, &["authorization_code"]).await;

    let token_endpoint = format!("{}/oauth/token", state.config().base_url);
    let client_assertion =
        build_client_assertion(&client.client_id, &token_endpoint, &pkcs8_bytes, None);

    // Garbage FIDO2 assertion — irrelevant: the grant_types gate rejects first.
    let garbage_assertion = URL_SAFE_NO_PAD.encode(b"{}");

    let body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:fido2-assertion\
         &assertion={garbage_assertion}\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={client_assertion}"
    );
    let (status, resp) = http_post_form(&app, "/oauth/token", &body, &[]).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "fido2_assertion must be rejected for a client not registered for it: {resp}"
    );
    let json: serde_json::Value = serde_json::from_str(&resp).expect("Valid JSON");
    assert_eq!(
        json["error"], "unauthorized_client",
        "fido2_assertion must return unauthorized_client, not invalid_grant: {resp}"
    );

    // Control: register the client for fido2_assertion and the same request
    // MUST pass the grant_types gate (then fail on the garbage assertion with
    // `invalid_grant`), proving the gate — not client auth — is what rejected.
    enable_grant_types(
        &state.store,
        &client.client_id,
        &["urn:ietf:params:oauth:grant-type:fido2-assertion"],
    )
    .await;
    let client_assertion_2 =
        build_client_assertion(&client.client_id, &token_endpoint, &pkcs8_bytes, None);
    let body_2 = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:fido2-assertion\
         &assertion={garbage_assertion}\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={client_assertion_2}"
    );
    let (status_2, resp_2) = http_post_form(&app, "/oauth/token", &body_2, &[]).await;
    assert_ne!(
        status_2,
        StatusCode::UNAUTHORIZED,
        "fido2_assertion with the grant registered must pass the grant_types gate: {resp_2}"
    );
    let json_2: serde_json::Value = serde_json::from_str(&resp_2).expect("Valid JSON");
    assert_ne!(
        json_2["error"], "unauthorized_client",
        "authorized fido2 client must not be rejected as unauthorized_client: {resp_2}"
    );
}

#[tokio::test]
async fn test_grant_types_enforcement_rejects_authorization_code_for_unauthorized_client() {
    // `handle_authorization_code_grant` was the one handler that authenticated
    // a client without consulting `grant_types`, so an operator who scoped a
    // client to machine-to-machine use could still redeem an authorization code
    // with it and receive user-context tokens.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "grant-types-authcode@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let (client, pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;
    // Restrict the client to client_credentials — authorization_code is NOT
    // authorized. The code itself is minted directly, so this exercises the
    // token endpoint's gate rather than /authorize's.
    enable_grant_types(&state.store, &client.client_id, &["client_credentials"]).await;

    let token_endpoint = format!("{}/oauth/token", state.config().base_url);
    let redeem = |code: String, assertion: String| {
        format!(
            "grant_type=authorization_code&code={code}&redirect_uri={}\
             &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
             &client_assertion={assertion}",
            urlencoding::encode("https://example.com/callback")
        )
    };

    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec {
            scope: "openid",
            ..Default::default()
        },
    )
    .await;
    let assertion = build_client_assertion(&client.client_id, &token_endpoint, &pkcs8_bytes, None);
    let (status, resp) = http_post_form(&app, "/oauth/token", &redeem(code, assertion), &[]).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "authorization_code must be rejected for a client_credentials-only client: {resp}"
    );
    let json: serde_json::Value = serde_json::from_str(&resp).expect("Valid JSON");
    assert_eq!(
        json["error"], "unauthorized_client",
        "expected unauthorized_client, not invalid_grant: {resp}"
    );

    // Control: register the grant and the same exchange succeeds, proving the
    // gate — not client auth, the code, or PKCE — is what rejected above. A
    // fresh code is needed because the gate runs before the code is consumed,
    // which is the point: an unauthorized client cannot burn a single-use code.
    enable_grant_types(&state.store, &client.client_id, &["authorization_code"]).await;
    let code_2 = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec {
            scope: "openid",
            ..Default::default()
        },
    )
    .await;
    let assertion_2 =
        build_client_assertion(&client.client_id, &token_endpoint, &pkcs8_bytes, None);
    let (status_2, resp_2) =
        http_post_form(&app, "/oauth/token", &redeem(code_2, assertion_2), &[]).await;
    assert_eq!(
        status_2,
        StatusCode::OK,
        "authorization_code must still work once registered: {resp_2}"
    );
}

/// A registration that omitted `grant_types` must keep working: RFC 7591 §2
/// fixes the default at `["authorization_code"]`, so the new gate has nothing
/// to reject. This is what makes the guard safe to add where #1330's
/// device-code gate was not — there, the same default meant an absent list
/// authorized nothing.
#[tokio::test]
async fn test_authorization_code_allowed_when_grant_types_absent() {
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "grant-types-absent@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let (client, pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;

    // Clear the stored list entirely, the shape a manually-managed row has.
    state
        .store
        .modify::<OAuthClientDoc, _>(&client.client_id, |d| {
            d.grant_types = None;
        })
        .await
        .expect("clear grant_types");

    let token_endpoint = format!("{}/oauth/token", state.config().base_url);
    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec {
            scope: "openid",
            ..Default::default()
        },
    )
    .await;
    let assertion = build_client_assertion(&client.client_id, &token_endpoint, &pkcs8_bytes, None);
    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={assertion}",
        urlencoding::encode("https://example.com/callback")
    );
    let (status, resp) = http_post_form(&app, "/oauth/token", &body, &[]).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "an absent grant_types list defaults to authorization_code (RFC 7591 §2): {resp}"
    );
}

// ========================================================================
// RFC 7521 §5 / OIDC Core §9 — required assertion content
// ========================================================================

/// Redeem a fresh authorization code with a `private_key_jwt` assertion whose
/// claims are the ordinary ones after `edit` has changed them. `edit` receives
/// the claims and the client's `client_id`.
async fn redeem_with_edited_assertion(
    email: &str,
    edit: impl FnOnce(&mut serde_json::Value, &str),
) -> (StatusCode, serde_json::Value) {
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, email).await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let (client, pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;

    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec {
            scope: "openid",
            ..Default::default()
        },
    )
    .await;

    let now = jiff::Timestamp::now().as_second();
    let header = serde_json::json!({
        "alg": "ES256",
        "typ": "JWT",
        "kid": "test-key-1"
    });
    let mut claims = serde_json::json!({
        "iss": client.client_id,
        "sub": client.client_id,
        "aud": format!("{}/oauth/token", state.config().base_url),
        "iat": now,
        "exp": now + 60,
        "jti": uuid::Uuid::now_v7().to_string()
    });
    edit(&mut claims, &client.client_id);
    let assertion = sign_jwt_assertion(&pkcs8_bytes, &header, &claims);

    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={}",
        code,
        urlencoding::encode("https://example.com/callback"),
        assertion
    );

    let (status, resp_body) = http_post_form(&app, "/oauth/token", &body, &[]).await;
    let json = serde_json::from_str(&resp_body).unwrap_or(serde_json::Value::Null);
    (status, json)
}

fn assert_assertion_rejected(status: StatusCode, body: &serde_json::Value, what: &str) {
    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::BAD_REQUEST,
        "{what} must be rejected, got {status}: {body}"
    );
    assert!(
        body.get("access_token").is_none(),
        "{what} must not yield an access token: {body}"
    );
}

// RFC 7521 §5.2: "The assertion MUST contain an Issuer." OIDC Core §9 lists
// `iss` among the claims the `private_key_jwt` JWT "MUST contain".
#[tokio::test]
async fn test_rfc7521_assertion_without_issuer_is_rejected() {
    let (status, body) = redeem_with_edited_assertion("jwt-no-iss@example.com", |claims, _| {
        claims.as_object_mut().unwrap().remove("iss");
    })
    .await;
    assert_assertion_rejected(status, &body, "an assertion without iss");
}

// RFC 7521 §5.2: "The assertion MUST contain a Subject." OIDC Core §9 lists
// `sub` among the claims the `private_key_jwt` JWT "MUST contain".
#[tokio::test]
async fn test_rfc7521_assertion_without_subject_is_rejected() {
    let (status, body) = redeem_with_edited_assertion("jwt-no-sub@example.com", |claims, _| {
        claims.as_object_mut().unwrap().remove("sub");
    })
    .await;
    assert_assertion_rejected(status, &body, "an assertion without sub");
}

// RFC 7521 §5.2: "The assertion MUST contain an Audience that identifies the
// authorization server as the intended audience." and "The authorization
// server MUST reject any assertion that does not contain its own identity as
// the intended audience."
#[tokio::test]
async fn test_rfc7521_assertion_without_audience_is_rejected() {
    let (status, body) = redeem_with_edited_assertion("jwt-no-aud@example.com", |claims, _| {
        claims.as_object_mut().unwrap().remove("aud");
    })
    .await;
    assert_assertion_rejected(status, &body, "an assertion without aud");
}

// RFC 7521 §5.2: "The assertion MUST contain an Expires At entity that limits
// the time window during which the assertion can be used." OIDC Core §9 marks
// `exp` REQUIRED.
#[tokio::test]
async fn test_rfc7521_assertion_without_expiry_is_rejected() {
    let (status, body) = redeem_with_edited_assertion("jwt-no-exp@example.com", |claims, _| {
        claims.as_object_mut().unwrap().remove("exp");
    })
    .await;
    assert_assertion_rejected(status, &body, "an assertion without exp");
}

// RFC 7521 §5.1: "compliant applications MUST compare the Audience values
// using the Simple String Comparison method defined in Section 6.2.1 of RFC
// 3986". An audience that differs from the token endpoint only in the case of
// its scheme and host is a different string, so it does not match.
#[tokio::test]
async fn test_rfc7521_audience_is_compared_as_a_simple_string() {
    let (status, body) = redeem_with_edited_assertion("jwt-aud-case@example.com", |claims, _| {
        let aud = claims["aud"].as_str().unwrap().to_owned();
        let (origin, path) = aud.split_once("/oauth/token").unwrap();
        let variant = format!("{}/oauth/token{path}", origin.to_uppercase());
        assert_ne!(
            variant, aud,
            "the variant must differ from the real audience"
        );
        claims["aud"] = serde_json::Value::String(variant);
    })
    .await;
    assert_assertion_rejected(status, &body, "a case-variant audience");
}

// RFC 7521 §5.1: "compliant applications MUST compare Issuer values using the
// Simple String Comparison method defined in Section 6.2.1 of RFC 3986".
// RFC 7521 §5.2: "If an assertion is self-issued, the Issuer MUST be the value
// of the client's "client_id"." A case variant of the client_id is not it.
#[tokio::test]
async fn test_rfc7521_issuer_is_compared_as_a_simple_string() {
    let (status, body) =
        redeem_with_edited_assertion("jwt-iss-case@example.com", |claims, client_id| {
            let variant = if client_id.to_uppercase() == client_id {
                client_id.to_lowercase()
            } else {
                client_id.to_uppercase()
            };
            assert_ne!(variant, client_id, "the variant must differ from client_id");
            claims["iss"] = serde_json::Value::String(variant.clone());
            claims["sub"] = serde_json::Value::String(variant);
        })
        .await;
    assert_assertion_rejected(status, &body, "a case-variant issuer");
}

// OIDC Core §9: "The JWT MAY contain other Claims. Any Claims used that are
// not understood MUST be ignored."
#[tokio::test]
async fn test_oidc_core_unrecognized_assertion_claims_are_ignored() {
    let (status, body) = redeem_with_edited_assertion("jwt-extra@example.com", |claims, _| {
        claims["not_a_registered_claim"] = serde_json::json!("ignored");
        claims["vendor"] = serde_json::json!({ "nested": [1, 2, 3] });
    })
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "unrecognized claims must not fail client authentication: {body}"
    );
    assert!(body.get("access_token").is_some(), "token issued: {body}");
}
