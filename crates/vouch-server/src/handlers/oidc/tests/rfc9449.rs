// SPDX-License-Identifier: Apache-2.0 OR MIT
//! RFC 9449 — DPoP (Demonstration of Proof of Possession) tests.

use super::helpers::*;
use crate::crypto::alg::JwsAlgorithm;
use crate::crypto::kms_signer;
use crate::db::{FapiProfile, TokenEndpointAuthMethod};
use crate::services::oidc::dpop::SUPPORTED_ALGORITHMS;
use crate::services::oidc::mtls;
use std::collections::BTreeSet;

// ========================================================================
// DPoP Integration Tests (RFC 9449)
// ========================================================================

#[tokio::test]
async fn test_dpop_token_exchange_with_proof() {
    // RFC 9449: Token endpoint should accept DPoP proof and return DPoP-bound token
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "dpop-exchange@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (access_token, _id_token) =
        issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    // Generate DPoP key pair and acquire nonce
    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();
    let token_uri = format!("{}/oauth/token", state.config().base_url);
    let nonce = acquire_dpop_nonce(&app, &dpop_key, &dpop_jwk, "POST", &token_uri).await;

    let dpop_proof =
        create_dpop_proof(&dpop_key, &dpop_jwk, "POST", &token_uri, Some(&nonce), None);

    let auth_header = client.basic_auth_header();

    // Token exchange with DPoP proof
    let response = http_post_form_full(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={}&subject_token_type=urn:ietf:params:oauth:token-type:access_token",
            access_token
        ),
        &[
            ("Authorization", &auth_header),
            ("DPoP", &dpop_proof),
        ],
    )
    .await;

    assert_eq!(
        response.status,
        StatusCode::OK,
        "DPoP token exchange should succeed: {}",
        response.body
    );
    let body: serde_json::Value = serde_json::from_str(&response.body).expect("Valid JSON");
    assert!(
        body.get("access_token").is_some(),
        "Should return access_token"
    );

    // RFC 9449 Section 5: token_type should be "DPoP" when DPoP was used
    let token_type = body["token_type"].as_str().unwrap_or("");
    assert_eq!(
        token_type, "DPoP",
        "Token type should be DPoP when DPoP proof is provided"
    );
}

/// RFC 9449 Section 6.1: an exchanged token must carry `cnf.jkt` equal to the
/// thumbprint of the key that signed the proof.
///
/// `token_type` alone does not cover this. It is derived from "a proof was
/// present", so it still reads `DPoP` if the thumbprint is dropped or belongs
/// to a different key — the binding, not just its advertisement, needs its own
/// assertion.
#[tokio::test]
async fn test_rfc9449_exchanged_token_cnf_jkt_matches_proof_key() {
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "dpop-exchange-cnf@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (access_token, _id_token) =
        issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();
    let token_uri = format!("{}/oauth/token", state.config().base_url);
    let nonce = acquire_dpop_nonce(&app, &dpop_key, &dpop_jwk, "POST", &token_uri).await;
    let dpop_proof =
        create_dpop_proof(&dpop_key, &dpop_jwk, "POST", &token_uri, Some(&nonce), None);
    let auth_header = client.basic_auth_header();

    let response = http_post_form_full(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={access_token}&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header), ("DPoP", &dpop_proof)],
    )
    .await;

    assert_eq!(
        response.status,
        StatusCode::OK,
        "DPoP token exchange should succeed: {}",
        response.body
    );
    let body: serde_json::Value = serde_json::from_str(&response.body).expect("Valid JSON");
    let issued = body["access_token"]
        .as_str()
        .expect("exchange must return an access_token");

    let claims = decode_jwt_payload(issued);
    let jkt = claims
        .get("cnf")
        .expect("RFC 9449 Section 6: DPoP-bound token must contain cnf")
        .get("jkt")
        .expect("RFC 9449 Section 6.1: cnf must contain jkt")
        .as_str()
        .expect("jkt must be a string");

    assert_eq!(
        jkt,
        dpop_jkt(&dpop_jwk),
        "RFC 9449 Section 6.1: cnf.jkt must be the thumbprint of the proof's key"
    );
}

/// RFC 9449 Section 6.1: the client_credentials grant binds `cnf.jkt` to the
/// proof's key, same as the user-facing grants.
///
/// The negative case (a `dpop_bound_access_tokens` client presenting no proof
/// is refused) is covered in the FAPI 2.0 tests; this is the positive half —
/// that a proof which is presented actually reaches the issued token.
#[tokio::test]
async fn test_rfc9449_client_credentials_cnf_jkt_matches_proof_key() {
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "cc-dpop-cnf@example.com").await;
    let (pkcs8_bytes, jwk) = generate_es256_signing_key();
    let client = create_test_client(
        &state.store,
        &user.id,
        TestClientSpec {
            jwks: TestJwks::Custom(serde_json::json!({ "keys": [jwk] })),
            token_endpoint_auth_method: Some(TokenEndpointAuthMethod::PrivateKeyJwt),
            dpop_bound_access_tokens: true,
            grant_types: Some(vec!["client_credentials".to_string()]),
            ..Default::default()
        },
    )
    .await;

    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();
    let token_uri = format!("{}/oauth/token", state.config().base_url);
    let nonce = acquire_dpop_nonce(&app, &dpop_key, &dpop_jwk, "POST", &token_uri).await;
    let dpop_proof =
        create_dpop_proof(&dpop_key, &dpop_jwk, "POST", &token_uri, Some(&nonce), None);

    let assertion = build_client_assertion(
        &client.client_id,
        &state.config().base_url,
        &pkcs8_bytes,
        None,
    );
    let body = format!(
        "grant_type=client_credentials\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={assertion}",
    );

    let (status, resp_body) =
        http_post_form(&app, "/oauth/token", &body, &[("DPoP", &dpop_proof)]).await;

    assert_eq!(
        status,
        StatusCode::OK,
        "client_credentials with a DPoP proof should succeed: {resp_body}"
    );
    let response: serde_json::Value = serde_json::from_str(&resp_body).expect("Valid JSON");
    let issued = response["access_token"]
        .as_str()
        .expect("client_credentials must return an access_token");

    let claims = decode_jwt_payload(issued);
    let jkt = claims
        .get("cnf")
        .expect("RFC 9449 Section 6: DPoP-bound token must contain cnf")
        .get("jkt")
        .expect("RFC 9449 Section 6.1: cnf must contain jkt")
        .as_str()
        .expect("jkt must be a string");

    assert_eq!(
        jkt,
        dpop_jkt(&dpop_jwk),
        "RFC 9449 Section 6.1: cnf.jkt must be the thumbprint of the proof's key"
    );
}

// RFC 9449 §6.2: "If the token_type member is included in the introspection
// response, it MUST contain the value DPoP."
#[tokio::test]
async fn test_rfc9449_introspection_reports_token_type_dpop_for_bound_token() {
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "dpop-introspect@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let jkt = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";

    let bound = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            client_id: Some(&client.client_id),
            binding: TestBinding::Dpop(jkt),
            ..Default::default()
        },
    )
    .await;
    let unbound = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            client_id: Some(&client.client_id),
            ..Default::default()
        },
    )
    .await;

    let auth_header = client.basic_auth_header();
    let introspect = async |token: &str| {
        let (status, body) = http_post_form(
            &app,
            "/oauth/introspect",
            &format!("token={token}"),
            &[("Authorization", &auth_header)],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        serde_json::from_str::<serde_json::Value>(&body).expect("Valid JSON")
    };

    let bound = introspect(&bound).await;
    assert_eq!(bound["active"], true, "{bound}");
    assert_eq!(bound["token_type"], "DPoP", "{bound}");
    assert_eq!(bound["cnf"]["jkt"], jkt, "{bound}");

    // Control: the value follows the binding, it is not a constant.
    let unbound = introspect(&unbound).await;
    assert_eq!(unbound["active"], true, "{unbound}");
    assert_eq!(unbound["token_type"], "Bearer", "{unbound}");
}

#[tokio::test]
async fn test_dpop_userinfo_with_dpop_scheme() {
    // RFC 9449 Section 7.1: UserInfo with DPoP-bound token and DPoP authorization scheme.
    // FAPI 2.0 §5.3.4: resource servers "shall support and verify
    // sender-constrained access tokens using one or both of the following
    // methods: MTLS as described in [RFC8705], DPoP as described in [RFC9449]."
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "dpop-userinfo@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    // Generate DPoP key pair
    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();
    let token_uri = format!("{}/oauth/token", state.config().base_url);

    // Get an access token with DPoP binding via token exchange
    let (subject_token, _id_token) =
        issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    // Acquire nonce for token endpoint
    let nonce = acquire_dpop_nonce(&app, &dpop_key, &dpop_jwk, "POST", &token_uri).await;

    let dpop_proof =
        create_dpop_proof(&dpop_key, &dpop_jwk, "POST", &token_uri, Some(&nonce), None);

    let auth_header = client.basic_auth_header();

    let exchange_response = http_post_form_full(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={}&subject_token_type=urn:ietf:params:oauth:token-type:access_token",
            subject_token
        ),
        &[
            ("Authorization", &auth_header),
            ("DPoP", &dpop_proof),
        ],
    )
    .await;

    assert_eq!(
        exchange_response.status,
        StatusCode::OK,
        "Exchange should succeed: {}",
        exchange_response.body
    );
    let exchange_body: serde_json::Value =
        serde_json::from_str(&exchange_response.body).expect("Valid JSON");
    let dpop_bound_token = exchange_body["access_token"]
        .as_str()
        .expect("access_token present");

    // Acquire nonce for userinfo endpoint
    let userinfo_uri = format!("{}/oauth/userinfo", state.config().base_url);
    let userinfo_nonce = acquire_dpop_nonce(&app, &dpop_key, &dpop_jwk, "GET", &userinfo_uri).await;

    // Now use the DPoP-bound token at userinfo with DPoP scheme
    let userinfo_proof = create_dpop_proof(
        &dpop_key,
        &dpop_jwk,
        "GET",
        &userinfo_uri,
        Some(&userinfo_nonce),
        Some(dpop_bound_token),
    );

    let response = http_get_full(
        &app,
        "/oauth/userinfo",
        &[
            ("Authorization", &format!("DPoP {}", dpop_bound_token)),
            ("DPoP", &userinfo_proof),
        ],
    )
    .await;

    assert_eq!(
        response.status,
        StatusCode::OK,
        "UserInfo with DPoP scheme should succeed: {}",
        response.body
    );
    let userinfo: serde_json::Value = serde_json::from_str(&response.body).expect("Valid JSON");
    assert!(userinfo.get("sub").is_some(), "sub claim must be present");
}

#[tokio::test]
async fn test_dpop_userinfo_key_mismatch_rejected() {
    // RFC 9449 Section 7.1: DPoP proof made with a different key than the token binding
    // should be rejected.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "dpop-mismatch@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    // Generate two different DPoP key pairs
    let (dpop_key1, dpop_jwk1) = generate_dpop_key_pair();
    let (dpop_key2, dpop_jwk2) = generate_dpop_key_pair();

    // Get a DPoP-bound token using key1
    let (subject_token, _id_token) =
        issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let token_uri = format!("{}/oauth/token", state.config().base_url);
    let nonce = acquire_dpop_nonce(&app, &dpop_key1, &dpop_jwk1, "POST", &token_uri).await;

    let dpop_proof1 = create_dpop_proof(
        &dpop_key1,
        &dpop_jwk1,
        "POST",
        &token_uri,
        Some(&nonce),
        None,
    );

    let auth_header = client.basic_auth_header();

    let exchange_response = http_post_form_full(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={}&subject_token_type=urn:ietf:params:oauth:token-type:access_token",
            subject_token
        ),
        &[
            ("Authorization", &auth_header),
            ("DPoP", &dpop_proof1),
        ],
    )
    .await;

    assert_eq!(exchange_response.status, StatusCode::OK);
    let exchange_body: serde_json::Value =
        serde_json::from_str(&exchange_response.body).expect("Valid JSON");
    let dpop_bound_token = exchange_body["access_token"]
        .as_str()
        .expect("access_token present");

    // Acquire nonce for key2 at userinfo endpoint
    let userinfo_uri = format!("{}/oauth/userinfo", state.config().base_url);
    let userinfo_nonce =
        acquire_dpop_nonce(&app, &dpop_key2, &dpop_jwk2, "GET", &userinfo_uri).await;

    // Try to use the token with key2 (different key) — should fail
    let bad_proof = create_dpop_proof(
        &dpop_key2,
        &dpop_jwk2,
        "GET",
        &userinfo_uri,
        Some(&userinfo_nonce),
        Some(dpop_bound_token),
    );

    let response = http_get_full(
        &app,
        "/oauth/userinfo",
        &[
            ("Authorization", &format!("DPoP {}", dpop_bound_token)),
            ("DPoP", &bad_proof),
        ],
    )
    .await;

    assert_eq!(
        response.status,
        StatusCode::UNAUTHORIZED,
        "DPoP with mismatched key should be rejected: {}",
        response.body
    );
    // RFC 9449 Figure 16 answers a failed key binding with `invalid_token`
    // in a DPoP challenge.
    let challenge = www_authenticate(&response);
    assert!(
        challenge.starts_with(r#"DPoP error="invalid_token""#),
        "{challenge}"
    );
}

#[tokio::test]
async fn test_dpop_scheme_without_proof_rejected() {
    // RFC 9449 §7.1: "Such a challenge is made using the 401 (Unauthorized)
    // response status code ... In such challenges: The scheme name is DPoP."
    // "An algs parameter SHOULD be included". A missing proof fails the
    // §4.3 checks, so the error is `invalid_dpop_proof`.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "dpop-noproof@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let token = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            binding: TestBinding::Dpop("unused-jkt"),
            ..Default::default()
        },
    )
    .await;

    let response = http_get_full(
        &app,
        "/oauth/userinfo",
        &[("Authorization", &format!("DPoP {}", token))],
    )
    .await;

    assert_eq!(
        response.status,
        StatusCode::UNAUTHORIZED,
        "DPoP scheme without proof should be rejected: {}",
        response.body
    );
    let challenge = www_authenticate(&response);
    assert!(challenge.starts_with("DPoP "), "{challenge}");
    assert!(
        challenge.contains(r#"error="invalid_dpop_proof""#),
        "{challenge}"
    );
    assert!(
        challenge.contains(r#"algs="ES256 PS256 EdDSA""#),
        "{challenge}"
    );
}

#[tokio::test]
async fn test_dpop_non_bound_token_with_dpop_scheme_rejected() {
    // RFC 9449 Section 7.1: Using DPoP scheme with a non-DPoP-bound token should fail
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "dpop-nonbound@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    // Get a regular (non-DPoP-bound) access token
    let (access_token, _id_token) =
        issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();
    let dpop_proof = create_dpop_proof(
        &dpop_key,
        &dpop_jwk,
        "GET",
        &format!("{}/oauth/userinfo", state.config().base_url),
        None,
        Some(&access_token),
    );

    // Use DPoP scheme with non-DPoP-bound token
    let response = http_get_full(
        &app,
        "/oauth/userinfo",
        &[
            ("Authorization", &format!("DPoP {}", access_token)),
            ("DPoP", &dpop_proof),
        ],
    )
    .await;

    assert_eq!(
        response.status,
        StatusCode::UNAUTHORIZED,
        "Non-DPoP-bound token with DPoP scheme should be rejected: {}",
        response.body
    );
}

// ========================================================================
// RFC 9449 — DPoP Edge Cases
// ========================================================================

#[tokio::test]
async fn test_rfc9449_jti_replay_prevention() {
    // RFC 9449 Section 10: Replaying a DPoP proof with same jti must be rejected.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "dpop-replay@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (access_token, _id_token) =
        issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();
    let token_uri = format!("{}/oauth/token", state.config().base_url);

    // Acquire nonce and create a DPoP proof with it
    let nonce = acquire_dpop_nonce(&app, &dpop_key, &dpop_jwk, "POST", &token_uri).await;
    let dpop_proof =
        create_dpop_proof(&dpop_key, &dpop_jwk, "POST", &token_uri, Some(&nonce), None);

    let auth_header = client.basic_auth_header();

    // First use — should succeed
    let (status, _body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={}&subject_token_type=urn:ietf:params:oauth:token-type:access_token",
            access_token
        ),
        &[("Authorization", &auth_header), ("DPoP", &dpop_proof)],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "First DPoP proof use should succeed"
    );

    // Replay same proof (same jti) — must be rejected
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={}&subject_token_type=urn:ietf:params:oauth:token-type:access_token",
            access_token
        ),
        &[("Authorization", &auth_header), ("DPoP", &dpop_proof)],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "Replayed DPoP proof must be rejected: {}",
        body
    );
}

#[tokio::test]
async fn test_rfc9449_wrong_typ_header() {
    // RFC 9449 Section 4.1: DPoP proof with wrong typ (JWT instead of dpop+jwt) must be rejected.
    //
    // RFC 9449 §11.5: "Servers accepting signed DPoP proof JWTs MUST verify
    // that the typ field is dpop+jwt in the headers of the JWTs to ensure
    // that adversaries cannot use JWTs created for other purposes."
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "dpop-typ@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (access_token, _id_token) =
        issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();

    // Manually construct a DPoP proof with wrong typ
    let header = serde_json::json!({
        "typ": "JWT",  // Wrong! Should be "dpop+jwt"
        "alg": "ES256",
        "jwk": dpop_jwk
    });
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());

    let jti = uuid::Uuid::now_v7().to_string();
    let now = jiff::Timestamp::now().as_second();
    let claims = serde_json::json!({
        "jti": jti,
        "htm": "POST",
        "htu": format!("{}/oauth/token", state.config().base_url),
        "iat": now
    });
    let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());

    let signing_input = format!("{}.{}", header_b64, claims_b64);
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let sig = dpop_key
        .sign(&rng, signing_input.as_bytes())
        .expect("Failed to sign");
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
    let bad_proof = format!("{}.{}.{}", header_b64, claims_b64, sig_b64);

    let auth_header = client.basic_auth_header();
    let (status, _body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={}&subject_token_type=urn:ietf:params:oauth:token-type:access_token",
            access_token
        ),
        &[("Authorization", &auth_header), ("DPoP", &bad_proof)],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "DPoP proof with wrong typ must be rejected"
    );
}

#[tokio::test]
async fn test_rfc9449_htm_method_mismatch() {
    // RFC 9449 Section 4.2: DPoP proof with wrong HTTP method must be rejected.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "dpop-htm@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (access_token, _id_token) =
        issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();

    // Create a proof with GET method for a POST endpoint
    let bad_proof = create_dpop_proof(
        &dpop_key,
        &dpop_jwk,
        "GET", // Wrong! Token endpoint uses POST
        &format!("{}/oauth/token", state.config().base_url),
        None,
        None,
    );

    let auth_header = client.basic_auth_header();
    let (status, _body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={}&subject_token_type=urn:ietf:params:oauth:token-type:access_token",
            access_token
        ),
        &[("Authorization", &auth_header), ("DPoP", &bad_proof)],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "DPoP proof with wrong HTTP method must be rejected"
    );
}

#[tokio::test]
async fn test_rfc9449_htu_uri_mismatch() {
    // RFC 9449 Section 4.2: DPoP proof for a different URI must be rejected.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "dpop-htu@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (access_token, _id_token) =
        issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();

    // Create a proof for /oauth/userinfo but use it at /oauth/token
    let bad_proof = create_dpop_proof(
        &dpop_key,
        &dpop_jwk,
        "POST",
        &format!("{}/oauth/userinfo", state.config().base_url), // Wrong URI!
        None,
        None,
    );

    let auth_header = client.basic_auth_header();
    let (status, _body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={}&subject_token_type=urn:ietf:params:oauth:token-type:access_token",
            access_token
        ),
        &[("Authorization", &auth_header), ("DPoP", &bad_proof)],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "DPoP proof for wrong URI must be rejected"
    );
}

#[tokio::test]
async fn test_rfc9449_expired_dpop_proof() {
    // RFC 9449 Section 4.2: DPoP proof with old iat must be rejected.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "dpop-expired@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (access_token, _id_token) =
        issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();

    // Manually construct a proof with iat set to 1 hour ago
    let header = serde_json::json!({
        "typ": "dpop+jwt",
        "alg": "ES256",
        "jwk": dpop_jwk
    });
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());

    let old_iat = jiff::Timestamp::now().as_second() - 3600; // 1 hour ago
    let claims = serde_json::json!({
        "jti": uuid::Uuid::now_v7().to_string(),
        "htm": "POST",
        "htu": format!("{}/oauth/token", state.config().base_url),
        "iat": old_iat
    });
    let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());

    let signing_input = format!("{}.{}", header_b64, claims_b64);
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let sig = dpop_key
        .sign(&rng, signing_input.as_bytes())
        .expect("Failed to sign");
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
    let expired_proof = format!("{}.{}.{}", header_b64, claims_b64, sig_b64);

    let auth_header = client.basic_auth_header();
    let (status, _body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={}&subject_token_type=urn:ietf:params:oauth:token-type:access_token",
            access_token
        ),
        &[("Authorization", &auth_header), ("DPoP", &expired_proof)],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "Expired DPoP proof must be rejected"
    );
}

#[tokio::test]
async fn test_rfc9449_ath_mismatch() {
    // RFC 9449 Section 7.1: DPoP proof with wrong access token hash must be rejected.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "dpop-ath@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    // Get a DPoP-bound token
    let (subject_token, _id_token) =
        issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();
    let token_uri = format!("{}/oauth/token", state.config().base_url);
    let nonce = acquire_dpop_nonce(&app, &dpop_key, &dpop_jwk, "POST", &token_uri).await;

    let dpop_proof =
        create_dpop_proof(&dpop_key, &dpop_jwk, "POST", &token_uri, Some(&nonce), None);

    let auth_header = client.basic_auth_header();
    let exchange_response = http_post_form_full(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={}&subject_token_type=urn:ietf:params:oauth:token-type:access_token",
            subject_token
        ),
        &[
            ("Authorization", &auth_header),
            ("DPoP", &dpop_proof),
        ],
    )
    .await;

    assert_eq!(exchange_response.status, StatusCode::OK);
    let exchange_body: serde_json::Value =
        serde_json::from_str(&exchange_response.body).expect("Valid JSON");
    let dpop_bound_token = exchange_body["access_token"]
        .as_str()
        .expect("access_token present");

    // Acquire nonce for userinfo endpoint, then create a proof with wrong ath
    let userinfo_uri = format!("{}/oauth/userinfo", state.config().base_url);
    let userinfo_nonce = acquire_dpop_nonce(&app, &dpop_key, &dpop_jwk, "GET", &userinfo_uri).await;

    let wrong_ath_proof = create_dpop_proof(
        &dpop_key,
        &dpop_jwk,
        "GET",
        &userinfo_uri,
        Some(&userinfo_nonce),
        Some("completely-wrong-token"),
    );

    let response = http_get_full(
        &app,
        "/oauth/userinfo",
        &[
            ("Authorization", &format!("DPoP {}", dpop_bound_token)),
            ("DPoP", &wrong_ath_proof),
        ],
    )
    .await;

    assert_eq!(
        response.status,
        StatusCode::UNAUTHORIZED,
        "DPoP proof with wrong ath must be rejected: {}",
        response.body
    );
}

// ========================================================================
// Phase 2: Additional DPoP Tests
// ========================================================================

#[tokio::test]
async fn test_rfc9449_dpop_symmetric_algorithm_rejected() {
    // RFC 9449 Section 4.1: DPoP proof signed with symmetric algorithm (HS256)
    // must be rejected.
    //
    // RFC 9449 §11.6: "Implementers MUST ensure that only asymmetric digital
    // signature algorithms (such as ES256) that are deemed secure can be used
    // for signing DPoP proofs."
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "dpop-symm@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (access_token, _) = issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    // Build a DPoP proof with HS256 header (symmetric — must be rejected)
    let fake_jwk = serde_json::json!({
        "kty": "oct",
        "k": URL_SAFE_NO_PAD.encode(b"symmetric-key-for-testing-12345678")
    });
    let header = serde_json::json!({
        "typ": "dpop+jwt",
        "alg": "HS256",
        "jwk": fake_jwk
    });
    let claims = serde_json::json!({
        "jti": uuid::Uuid::now_v7().to_string(),
        "htm": "GET",
        "htu": format!("{}/oauth/userinfo", state.config().base_url),
        "iat": jiff::Timestamp::now().as_second()
    });

    // We can't actually sign this properly since DPoP requires asymmetric keys,
    // but the header declares HS256 which should be caught before signature verification.
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
    let fake_proof = format!("{header_b64}.{claims_b64}.fakesignature");

    let (status, _body) = http_get(
        &app,
        "/oauth/userinfo",
        &[
            ("Authorization", &format!("DPoP {access_token}")),
            ("DPoP", &fake_proof),
        ],
    )
    .await;

    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::BAD_REQUEST,
        "Symmetric algorithm DPoP proof should be rejected, got: {status}"
    );
}

#[tokio::test]
async fn test_rfc9449_dpop_rs256_algorithm_rejected() {
    // RFC 7515 §5.2: "Even if a JWS can be successfully validated, unless the
    // algorithm(s) used in the JWS are acceptable to the application, it
    // SHOULD consider the JWS to be invalid." That is exactly this case: the
    // signature is genuine and would verify, and the proof is refused anyway
    // because RS256 is not an algorithm this application accepts.
    //
    // RS256 is a valid JwsAlgorithm but is not in JwsAlgorithm::FAPI_ALLOWED, so
    // DPoP proofs declaring it must be rejected. This proof carries a REAL RSA
    // keypair and a REAL RS256 signature over the signing input: if the
    // SUPPORTED_ALGORITHMS gate were ever removed, this exact proof would pass
    // signature verification and the request would succeed — so the test fails
    // for the algorithm rejection specifically, not for an incidental
    // malformed-JWK or bad-signature side effect (unlike the HS256 sibling
    // below, which short-circuits at JWK deserialization since HS256 has no
    // asymmetric JWK shape to embed).
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "dpop-rs256@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    // DPoP-bound, so userinfo reaches the proof check.
    let access_token = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            binding: TestBinding::Dpop("unused-jkt"),
            ..Default::default()
        },
    )
    .await;

    use aws_lc_rs::encoding::AsDer;
    use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
    use aws_lc_rs::signature::{KeyPair as _, RSA_PKCS1_SHA256};

    let key_pair = RsaKeyPair::generate(KeySize::Rsa2048).expect("RSA-2048 keygen");
    let spki_der = key_pair.public_key().as_der().expect("SPKI DER");
    let (n_bytes, e_bytes) =
        kms_signer::parse_spki_rsa(spki_der.as_ref()).expect("parse RSA SPKI components");

    let jwk = serde_json::json!({
        "kty": "RSA",
        "n": URL_SAFE_NO_PAD.encode(&n_bytes),
        "e": URL_SAFE_NO_PAD.encode(&e_bytes)
    });
    let header = serde_json::json!({
        "typ": "dpop+jwt",
        "alg": "RS256",
        "jwk": jwk
    });
    let claims = serde_json::json!({
        "jti": uuid::Uuid::now_v7().to_string(),
        "htm": "GET",
        "htu": format!("{}/oauth/userinfo", state.config().base_url),
        "iat": jiff::Timestamp::now().as_second()
    });

    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
    let signing_input = format!("{header_b64}.{claims_b64}");

    let rng = aws_lc_rs::rand::SystemRandom::new();
    let mut sig_bytes = vec![0u8; key_pair.public_modulus_len()];
    key_pair
        .sign(
            &RSA_PKCS1_SHA256,
            &rng,
            signing_input.as_bytes(),
            &mut sig_bytes,
        )
        .expect("RS256 signing");
    let sig_b64 = URL_SAFE_NO_PAD.encode(&sig_bytes);
    let real_proof = format!("{signing_input}.{sig_b64}");

    let (status, body) = http_get(
        &app,
        "/oauth/userinfo",
        &[
            ("Authorization", &format!("DPoP {access_token}")),
            ("DPoP", &real_proof),
        ],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "RS256 DPoP proof must be rejected by the algorithm allowlist: {body}"
    );
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(error["error"], "invalid_dpop_proof");
    assert!(
        error["error_description"]
            .as_str()
            .unwrap_or("")
            .contains("unsupported DPoP algorithm"),
        "rejection must be the algorithm-allowlist error, not a different DPoP failure: {body}"
    );
}

#[tokio::test]
async fn test_rfc9449_dpop_wrong_typ_header() {
    // RFC 9449 Section 4.1: DPoP proof with wrong typ (JWT instead of dpop+jwt)
    // must be rejected.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "dpop-badtyp@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (access_token, _) = issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();

    // Build proof with wrong typ header
    let header = serde_json::json!({
        "typ": "JWT",
        "alg": "ES256",
        "jwk": dpop_jwk
    });
    let claims = serde_json::json!({
        "jti": uuid::Uuid::now_v7().to_string(),
        "htm": "GET",
        "htu": format!("{}/oauth/userinfo", state.config().base_url),
        "iat": jiff::Timestamp::now().as_second()
    });

    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
    let signing_input = format!("{header_b64}.{claims_b64}");
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let sig = dpop_key.sign(&rng, signing_input.as_bytes()).expect("sign");
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
    let proof = format!("{header_b64}.{claims_b64}.{sig_b64}");

    let (status, _) = http_get(
        &app,
        "/oauth/userinfo",
        &[
            ("Authorization", &format!("DPoP {access_token}")),
            ("DPoP", &proof),
        ],
    )
    .await;

    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::BAD_REQUEST,
        "Wrong typ header should be rejected, got: {status}"
    );
}

#[tokio::test]
async fn test_rfc9449_dpop_htm_mismatch() {
    // RFC 9449 Section 4.2: DPoP proof with wrong HTTP method must be rejected.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "dpop-htm@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (access_token, _) = issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();

    // Create proof with POST method but use it on a GET request
    let proof = create_dpop_proof(
        &dpop_key,
        &dpop_jwk,
        "POST", // Wrong method for GET /oauth/userinfo
        &format!("{}/oauth/userinfo", state.config().base_url),
        None,
        Some(&access_token),
    );

    let (status, _) = http_get(
        &app,
        "/oauth/userinfo",
        &[
            ("Authorization", &format!("DPoP {access_token}")),
            ("DPoP", &proof),
        ],
    )
    .await;

    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::BAD_REQUEST,
        "HTM mismatch should be rejected, got: {status}"
    );
}

#[tokio::test]
async fn test_rfc9449_dpop_htu_mismatch() {
    // RFC 9449 Section 4.2: DPoP proof for wrong URI must be rejected.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "dpop-htu@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (access_token, _) = issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();

    // Create proof for /oauth/token but use it on /oauth/userinfo
    let proof = create_dpop_proof(
        &dpop_key,
        &dpop_jwk,
        "GET",
        &format!("{}/oauth/token", state.config().base_url), // Wrong URI
        None,
        Some(&access_token),
    );

    let (status, _) = http_get(
        &app,
        "/oauth/userinfo",
        &[
            ("Authorization", &format!("DPoP {access_token}")),
            ("DPoP", &proof),
        ],
    )
    .await;

    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::BAD_REQUEST,
        "HTU mismatch should be rejected, got: {status}"
    );
}

#[tokio::test]
async fn test_rfc9449_dpop_expired_proof() {
    // RFC 9449 Section 4.2: DPoP proof with old iat should be rejected.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "dpop-expired@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (access_token, _) = issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();

    // Build proof with old iat (older than max_age_seconds=300)
    let old_iat = jiff::Timestamp::now().as_second() - 600; // 10 minutes ago
    let header = serde_json::json!({
        "typ": "dpop+jwt",
        "alg": "ES256",
        "jwk": dpop_jwk
    });
    let ath_hash = aws_lc_rs::digest::digest(&SHA256, access_token.as_bytes());
    let ath = URL_SAFE_NO_PAD.encode(ath_hash.as_ref());
    let claims = serde_json::json!({
        "jti": uuid::Uuid::now_v7().to_string(),
        "htm": "GET",
        "htu": format!("{}/oauth/userinfo", state.config().base_url),
        "iat": old_iat,
        "ath": ath
    });

    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
    let signing_input = format!("{header_b64}.{claims_b64}");
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let sig = dpop_key.sign(&rng, signing_input.as_bytes()).expect("sign");
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
    let proof = format!("{header_b64}.{claims_b64}.{sig_b64}");

    let (status, _) = http_get(
        &app,
        "/oauth/userinfo",
        &[
            ("Authorization", &format!("DPoP {access_token}")),
            ("DPoP", &proof),
        ],
    )
    .await;

    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::BAD_REQUEST,
        "Expired DPoP proof should be rejected, got: {status}"
    );
}

// ========================================================================
// RFC 9449 Section 4.3 — DPoP Nonce Required at Token Endpoint
// ========================================================================

#[tokio::test]
async fn test_rfc9449_dpop_nonce_required_token_endpoint_returns_nonce_header() {
    // RFC 9449 Section 4.3: The token endpoint MUST return error=use_dpop_nonce
    // AND a DPoP-Nonce response header when a DPoP proof without a nonce is submitted.
    // Nonces are always required per RFC 9449 Section 8.
    //
    // RFC 9449 §11.3: "A server MUST NOT accept any DPoP proofs without the
    // nonce claim when a DPoP nonce has been provided to the client." Vouch
    // refuses a nonce-less proof at the token endpoint from the first
    // request, so there is no earlier state to downgrade to.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "dpop-nonce-req@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    // Issue authorization code (no PKCE, no DPoP needed here)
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

    // Build DPoP proof WITHOUT a nonce
    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();
    let dpop_proof = create_dpop_proof(
        &dpop_key,
        &dpop_jwk,
        "POST",
        &format!("{}/oauth/token", state.config().base_url),
        None, // no nonce
        None,
    );

    let auth_header = client.basic_auth_header();
    let response = http_post_form_full(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=authorization_code&code={code}\
             &redirect_uri=https://example.com/callback"
        ),
        &[("Authorization", &auth_header), ("DPoP", &dpop_proof)],
    )
    .await;

    // Must be an error status
    assert!(
        response.status == StatusCode::BAD_REQUEST || response.status == StatusCode::UNAUTHORIZED,
        "Token endpoint must reject DPoP proof without nonce when nonce required, got: {}",
        response.status
    );

    // Must include error=use_dpop_nonce in the body
    let error: serde_json::Value = serde_json::from_str(&response.body).expect("Valid JSON");
    assert_eq!(
        error["error"], "use_dpop_nonce",
        "Error must be use_dpop_nonce when nonce is required, got: {error}"
    );

    // RFC 9449 Section 4.3: Server MUST include DPoP-Nonce response header
    assert!(
        response.headers.get("DPoP-Nonce").is_some(),
        "Server must include DPoP-Nonce header when use_dpop_nonce error is returned"
    );
}

#[tokio::test]
async fn test_rfc9449_dpop_nonce_required_retry_with_nonce_succeeds() {
    // RFC 9449 Section 4.3: After receiving use_dpop_nonce, the client MUST
    // retry with the nonce from the DPoP-Nonce response header.
    // Nonces are always required per RFC 9449 Section 8.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "dpop-nonce-retry@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    // Issue authorization code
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

    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();
    let auth_header = client.basic_auth_header();
    let token_uri = format!("{}/oauth/token", state.config().base_url);

    // Step 1: Request without nonce — capture the DPoP-Nonce header
    let no_nonce_proof = create_dpop_proof(&dpop_key, &dpop_jwk, "POST", &token_uri, None, None);
    let first_response = http_post_form_full(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=authorization_code&code={code}\
             &redirect_uri=https://example.com/callback"
        ),
        &[("Authorization", &auth_header), ("DPoP", &no_nonce_proof)],
    )
    .await;

    // Should get use_dpop_nonce error with DPoP-Nonce header
    assert!(
        first_response.status == StatusCode::BAD_REQUEST
            || first_response.status == StatusCode::UNAUTHORIZED,
        "First request must be rejected: {}",
        first_response.status
    );
    let server_nonce = first_response
        .headers
        .get("DPoP-Nonce")
        .expect("DPoP-Nonce header must be present in error response")
        .to_str()
        .expect("DPoP-Nonce must be valid UTF-8")
        .to_string();

    // DPoP validation fails BEFORE code exchange, so the original code is NOT consumed.
    // Reuse the same code for the retry with the server-provided nonce.

    // Step 2: Retry with the nonce from the response header
    let nonce_proof = create_dpop_proof(
        &dpop_key,
        &dpop_jwk,
        "POST",
        &token_uri,
        Some(&server_nonce),
        None,
    );
    let second_response = http_post_form_full(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=authorization_code&code={code}\
             &redirect_uri=https://example.com/callback"
        ),
        &[("Authorization", &auth_header), ("DPoP", &nonce_proof)],
    )
    .await;

    assert_eq!(
        second_response.status,
        StatusCode::OK,
        "Retry with server-provided nonce must succeed: {}",
        second_response.body
    );
    let token_response: serde_json::Value =
        serde_json::from_str(&second_response.body).expect("Valid JSON");
    assert!(
        token_response.get("access_token").is_some(),
        "Successful retry must return access_token"
    );
}

// ========================================================================
// DPoP at Resource Endpoints WITHOUT Nonce (CLI Pattern)
// ========================================================================

#[tokio::test]
async fn test_dpop_resource_endpoint_without_nonce() {
    // This test replicates the exact pattern the CLI uses after login:
    // 1. Obtain a DPoP-bound access token (via token exchange with nonce)
    // 2. Use the token at a resource endpoint with DPoP proof but NO nonce
    //
    // The CLI never acquires nonces for resource endpoint requests.
    // RFC 9449 allows this: nonces are required at the token endpoint
    // (precomputation defense) but optional at resource endpoints
    // (ath provides token binding).
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "dpop-no-nonce@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    // Step 1: Get a DPoP-bound access token
    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();
    let token_uri = format!("{}/oauth/token", state.config().base_url);

    let (subject_token, _id_token) =
        issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    // Acquire nonce for token endpoint (required there)
    let nonce = acquire_dpop_nonce(&app, &dpop_key, &dpop_jwk, "POST", &token_uri).await;

    let dpop_proof =
        create_dpop_proof(&dpop_key, &dpop_jwk, "POST", &token_uri, Some(&nonce), None);

    let auth_header = client.basic_auth_header();

    let exchange_response = http_post_form_full(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={subject_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header), ("DPoP", &dpop_proof)],
    )
    .await;

    assert_eq!(
        exchange_response.status,
        StatusCode::OK,
        "Token exchange should succeed: {}",
        exchange_response.body
    );
    let exchange_body: serde_json::Value =
        serde_json::from_str(&exchange_response.body).expect("Valid JSON");
    let dpop_bound_token = exchange_body["access_token"]
        .as_str()
        .expect("access_token present");
    assert_eq!(
        exchange_body["token_type"].as_str().unwrap_or(""),
        "DPoP",
        "Token type should be DPoP"
    );

    // Step 2: Use DPoP-bound token at userinfo WITHOUT a nonce
    // This is exactly what the CLI does for resource endpoint requests
    let userinfo_uri = format!("{}/oauth/userinfo", state.config().base_url);
    let resource_proof = create_dpop_proof(
        &dpop_key,
        &dpop_jwk,
        "GET",
        &userinfo_uri,
        None, // NO nonce — this is the CLI pattern
        Some(dpop_bound_token),
    );

    let response = http_get_full(
        &app,
        "/oauth/userinfo",
        &[
            ("Authorization", &format!("DPoP {dpop_bound_token}")),
            ("DPoP", &resource_proof),
        ],
    )
    .await;

    assert_eq!(
        response.status,
        StatusCode::OK,
        "DPoP at resource endpoint without nonce should succeed: {}",
        response.body
    );
    let userinfo: serde_json::Value = serde_json::from_str(&response.body).expect("Valid JSON");
    assert!(userinfo.get("sub").is_some(), "sub claim must be present");
}

#[tokio::test]
async fn test_dpop_resource_endpoint_post_json_without_nonce() {
    // Same as above but with POST + JSON body (matches SSH cert endpoint pattern).
    // The SSH cert endpoint uses extract_resource_token, not userinfo's custom handler.
    // Since SSH CA is not configured in test_app, we expect 503 NOT 401.
    // Getting 503 means DPoP validation passed (401 would mean it failed).
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "dpop-post-nonce@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_client(
        &state.store,
        &user.id,
        TestClientSpec {
            jwks: TestJwks::Shared,
            ..Default::default()
        },
    )
    .await;

    // Step 1: Get a DPoP-bound access token. The subject is a command-line
    // login session: exchange passes its purpose on, so the exchanged token
    // may obtain credentials.
    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();
    let token_uri = format!("{}/oauth/token", state.config().base_url);

    let subject_token = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            client_id: Some(&client.client_id),
            ..Default::default()
        },
    )
    .await;

    let nonce = acquire_dpop_nonce(&app, &dpop_key, &dpop_jwk, "POST", &token_uri).await;

    let dpop_proof =
        create_dpop_proof(&dpop_key, &dpop_jwk, "POST", &token_uri, Some(&nonce), None);

    let auth_header = client.basic_auth_header();

    let exchange_response = http_post_form_full(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={subject_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header), ("DPoP", &dpop_proof)],
    )
    .await;

    assert_eq!(exchange_response.status, StatusCode::OK);
    let exchange_body: serde_json::Value =
        serde_json::from_str(&exchange_response.body).expect("Valid JSON");
    let dpop_bound_token = exchange_body["access_token"]
        .as_str()
        .expect("access_token present");

    // Step 2: Use DPoP-bound token at POST /v1/credentials/ssh (no nonce)
    let ssh_uri = format!("{}/v1/credentials/ssh", state.config().base_url);
    let resource_proof = create_dpop_proof(
        &dpop_key,
        &dpop_jwk,
        "POST",
        &ssh_uri,
        None, // NO nonce
        Some(dpop_bound_token),
    );

    let (status, body) = http_post_json(
        &app,
        "/v1/credentials/ssh",
        r#"{"public_key":"ssh-ed25519 AAAA test@example.com"}"#,
        &[
            ("Authorization", &format!("DPoP {dpop_bound_token}")),
            ("DPoP", &resource_proof),
        ],
    )
    .await;

    // SSH CA is not configured in tests, so we expect 503 (SERVICE_UNAVAILABLE).
    // The critical assertion: NOT 401 (which would mean DPoP validation failed).
    assert_ne!(
        status,
        StatusCode::UNAUTHORIZED,
        "DPoP validation should pass (expect 503 for missing SSH CA, not 401): {body}"
    );
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "Should fail with SSH CA not configured, not auth error: {body}"
    );
}

// ========================================================================
// RFC 9449 + RFC 6749 — public-client and confidential-client token requests
// with DPoP. Covers conformance scenarios 3, 4, 5 (auth=client_id_only).
// ========================================================================

/// RFC 9449 §8 + RFC 7636: A public PKCE client that posts a DPoP proof
/// without a server-issued nonce must be rejected with `use_dpop_nonce`.
/// The response carries the `DPoP-Nonce` header so the client can retry.
#[tokio::test]
async fn test_rfc9449_token_public_client_dpop_use_dpop_nonce() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "public-dpop-nonce@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_public_oauth_client(&state.store, &user.id).await;

    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();
    let jkt = dpop_jkt(&dpop_jwk);

    // PKCE: S256 challenge / verifier.
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = sha256_base64url(verifier);
    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec {
            scope: "openid",
            code_challenge: Some(&challenge),
            dpop_jkt: Some(&jkt),
            ..Default::default()
        },
    )
    .await;

    let token_uri = format!("{}/oauth/token", state.config().base_url);
    let proof_no_nonce = create_dpop_proof(&dpop_key, &dpop_jwk, "POST", &token_uri, None, None);

    let body = format!(
        "grant_type=authorization_code&code={code}\
         &redirect_uri={}&client_id={}&code_verifier={verifier}",
        urlencoding::encode("https://example.com/callback"),
        client.client_id,
    );

    let response =
        http_post_form_full(&app, "/oauth/token", &body, &[("DPoP", &proof_no_nonce)]).await;

    assert_eq!(
        response.status,
        StatusCode::BAD_REQUEST,
        "Public client + DPoP without nonce must return 400: {}",
        response.body
    );
    let json: serde_json::Value = serde_json::from_str(&response.body).expect("Valid JSON");
    assert_eq!(json["error"], "use_dpop_nonce");
    assert!(
        response.headers.get("DPoP-Nonce").is_some(),
        "Response must include DPoP-Nonce header"
    );
}

/// RFC 6749 §2.3: A confidential client cannot authenticate using
/// `client_id` alone. When the client is registered as confidential
/// (e.g., `private_key_jwt`) but the request omits client credentials
/// — even with a DPoP proof present — the token endpoint must respond
/// with `invalid_client` "client authentication required".
#[tokio::test]
async fn test_rfc9449_token_confidential_client_requires_client_auth_with_dpop() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "conf-dpop-noauth@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    // private_key_jwt = confidential, but we won't send the assertion.
    let (client, _pkcs8_bytes) = create_test_jwt_client(&state.store, &user.id).await;

    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();
    let token_uri = format!("{}/oauth/token", state.config().base_url);
    let nonce = acquire_dpop_nonce(&app, &dpop_key, &dpop_jwk, "POST", &token_uri).await;
    let proof = create_dpop_proof(&dpop_key, &dpop_jwk, "POST", &token_uri, Some(&nonce), None);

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

    // Body provides client_id but NO client_assertion and NO Basic header.
    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}&client_id={}",
        urlencoding::encode("https://example.com/callback"),
        client.client_id,
    );

    let (status, response_body) =
        http_post_form(&app, "/oauth/token", &body, &[("DPoP", &proof)]).await;

    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "Confidential client missing client auth must return 401: {response_body}"
    );
    let json: serde_json::Value = serde_json::from_str(&response_body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_client");
    assert!(
        json["error_description"]
            .as_str()
            .unwrap_or("")
            .contains("client authentication"),
        "error_description must mention client authentication: {response_body}"
    );
}

/// RFC 8705 §2.1: A client registered with `tls_client_auth` must present
/// an mTLS client certificate at the token endpoint. Without a cert the
/// server must respond with `invalid_client` "mTLS client certificate
/// required" — even if a DPoP proof is also present.
#[tokio::test]
async fn test_rfc9449_token_mtls_registered_client_without_cert_rejected() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "mtls-noclientcert@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;

    // Build any cert just to derive a subject DN to register against.
    let registered_cert = make_test_cert_der("mtls-registered-client");
    let parsed = mtls::parse_client_certificate(&registered_cert).expect("parse");
    let subject_dn = parsed.subject_dn.expect("subject DN");

    // Manually create an mtls-auth client (no cert-binding required).
    let client_id = create_test_client(
        &state.store,
        &user.id,
        TestClientSpec {
            name: "Test mTLS Token Endpoint Client".to_string(),
            token_endpoint_auth_method: Some(db::TokenEndpointAuthMethod::TlsClientAuth),
            tls_client_auth_subject_dn: Some(subject_dn),
            with_secret: false,
            ..Default::default()
        },
    )
    .await
    .client_id;

    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client_id,
        TestCodeSpec {
            scope: "openid",
            ..Default::default()
        },
    )
    .await;

    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}&client_id={client_id}",
        urlencoding::encode("https://example.com/callback"),
    );

    // No mTLS cert presented.
    let (status, response_body) =
        http_post_form_with_cert(&app, "/oauth/token", &body, &[], None).await;

    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "mTLS-registered client without cert must return 401: {response_body}"
    );
    let json: serde_json::Value = serde_json::from_str(&response_body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_client");
    assert!(
        json["error_description"]
            .as_str()
            .unwrap_or("")
            .contains("mTLS client certificate required"),
        "error_description must reference mTLS cert requirement: {response_body}"
    );
}

// ========================================================================
// RFC 9449 §7.1 — DPoP at the userinfo endpoint: edge cases.
// Covers conformance scenarios for multiple DPoP headers, combined
// mTLS + DPoP, and DPoP-bound token via wrong transport.
// ========================================================================

/// RFC 9449 §7.1: A request MUST NOT contain more than one DPoP header.
/// When two values are supplied, the userinfo endpoint must reject with
/// `400 invalid_dpop_proof` "Request must contain exactly one DPoP header".
#[tokio::test]
async fn test_rfc9449_userinfo_multiple_dpop_headers_rejected() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "userinfo-multi-dpop@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;

    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();
    let jkt = dpop_jkt(&dpop_jwk);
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

    let userinfo_uri = format!("{}/oauth/userinfo", state.config().base_url);
    let proof_a = create_dpop_proof(
        &dpop_key,
        &dpop_jwk,
        "GET",
        &userinfo_uri,
        None,
        Some(&token),
    );
    let proof_b = create_dpop_proof(
        &dpop_key,
        &dpop_jwk,
        "GET",
        &userinfo_uri,
        None,
        Some(&token),
    );

    // Two DPoP header values.
    let (status, body) = http_get(
        &app,
        "/oauth/userinfo",
        &[
            ("Authorization", &format!("DPoP {token}")),
            ("DPoP", &proof_a),
            ("DPoP", &proof_b),
        ],
    )
    .await;

    // RFC 9449 §4.3 item 1 fails; §7.1 answers with a 401 challenge.
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_dpop_proof");
    assert!(
        json["error_description"]
            .as_str()
            .unwrap_or("")
            .contains("exactly one DPoP header"),
        "error_description must mention exactly-one-DPoP: {body}"
    );
}

/// RFC 9449 §7.1 + RFC 8705 §3: A DPoP-bound token must validate at the
/// userinfo endpoint when accompanied by a matching DPoP proof, even if the
/// caller also presents an mTLS client certificate. The certificate is
/// irrelevant when `cnf.jkt` rather than `cnf.x5t#S256` is the binding.
#[tokio::test]
async fn test_rfc9449_userinfo_mtls_and_dpop_combined_succeeds() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "userinfo-mtls-dpop@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;

    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();
    let jkt = dpop_jkt(&dpop_jwk);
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

    // mTLS cert is presented but the token is DPoP-bound (no x5t#S256 in cnf).
    let cert_der = make_test_cert_der("mtls-also-present");

    let userinfo_uri = format!("{}/oauth/userinfo", state.config().base_url);
    let proof = create_dpop_proof(
        &dpop_key,
        &dpop_jwk,
        "GET",
        &userinfo_uri,
        None,
        Some(&token),
    );

    let (status, body) = http_get_with_cert(
        &app,
        "/oauth/userinfo",
        &[
            ("Authorization", &format!("DPoP {token}")),
            ("DPoP", &proof),
        ],
        Some(cert_der),
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "DPoP-bound token with valid proof + mTLS cert must succeed: {body}"
    );
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(
        json["email"].as_str(),
        Some("userinfo-mtls-dpop@example.com")
    );
}

/// RFC 9449 §7.1 + RFC 8705 §5: a DPoP-bound token must validate at the
/// userinfo endpoint when the proof's `htu` targets the *advertised* mTLS-alias
/// URL (`mtls_endpoint_aliases.userinfo_endpoint`, same path on `mtls_port`).
/// Discovery advertises the alias when TLS is configured; `normalize_uri`
/// elides only default ports, so the alias port is not equated to the canonical
/// one — both URIs must be accepted or a discovery-following client is
/// rejected with `invalid_dpop_proof`. TLS is enabled here via the live
/// `ArcSwap` config (the builder re-snapshots per request).
#[tokio::test]
async fn test_rfc9449_userinfo_dpop_accepts_mtls_alias_htu_when_tls_configured() {
    use std::sync::Arc;

    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "userinfo-alias-htu@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;

    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();
    let jkt = dpop_jkt(&dpop_jwk);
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

    // The mTLS alias is advertised only when TLS is fully configured (cert AND key).
    let mut new_config = (**state.config()).clone();
    new_config.tls_cert = Some("/tmp/fake-cert.pem".to_string());
    new_config.tls_key = Some(secrecy::SecretString::from("/tmp/fake-key.pem".to_string()));
    state.config.store(Arc::new(new_config));

    // The advertised alias userinfo URL: base_url with its port replaced by
    // `mtls_port`, plus the same `/oauth/userinfo` path.
    let config = state.config();
    let mut alias_url = url::Url::parse(&config.base_url).expect("base_url parses");
    let _set = alias_url.set_port(Some(config.mtls_port));
    let userinfo_alias_uri = format!(
        "{}{}",
        alias_url.as_str().trim_end_matches('/'),
        "/oauth/userinfo"
    );

    // Proof signed with `htu` = the advertised alias URL, NOT the canonical one.
    let proof = create_dpop_proof(
        &dpop_key,
        &dpop_jwk,
        "GET",
        &userinfo_alias_uri,
        None,
        Some(&token),
    );

    let (status, body) = http_get(
        &app,
        "/oauth/userinfo",
        &[
            ("Authorization", &format!("DPoP {token}")),
            ("DPoP", &proof),
        ],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "DPoP proof targeting the advertised mTLS-alias userinfo URL must be accepted: {body}"
    );
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(
        json["email"].as_str(),
        Some("userinfo-alias-htu@example.com")
    );
}

/// Companion to the above: when TLS is *not* configured the alias is not
/// advertised, so a proof whose `htu` carries the `mtls_port` must still be
/// rejected with `invalid_dpop_proof` (the canonical-only path). Guards
/// against the alias being accepted where it is not advertised.
#[tokio::test]
async fn test_rfc9449_userinfo_dpop_rejects_mtls_alias_htu_when_tls_not_configured() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "userinfo-alias-htu-notls@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;

    let (dpop_key, dpop_jwk) = generate_dpop_key_pair();
    let jkt = dpop_jkt(&dpop_jwk);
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

    // Default test harness has no TLS → the alias is not advertised.
    let config = state.config();
    let mut alias_url = url::Url::parse(&config.base_url).expect("base_url parses");
    let _set = alias_url.set_port(Some(config.mtls_port));
    let userinfo_alias_uri = format!(
        "{}{}",
        alias_url.as_str().trim_end_matches('/'),
        "/oauth/userinfo"
    );

    let proof = create_dpop_proof(
        &dpop_key,
        &dpop_jwk,
        "GET",
        &userinfo_alias_uri,
        None,
        Some(&token),
    );

    let (status, body) = http_get(
        &app,
        "/oauth/userinfo",
        &[
            ("Authorization", &format!("DPoP {token}")),
            ("DPoP", &proof),
        ],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "DPoP proof targeting the unadvertised mTLS-alias userinfo URL must be rejected: {body}"
    );
    let json: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(json["error"], "invalid_dpop_proof");
    assert!(
        json["error_description"]
            .as_str()
            .unwrap_or("")
            .contains("htu claim mismatch"),
        "error_description must name the htu mismatch: {body}"
    );
}

/// RFC 6750 §2.2 + RFC 9449 §7.1: The POST body `access_token` parameter is a
/// Bearer-only transport mechanism. A DPoP-bound token sent via the POST body
/// must be rejected with 401 because the body transport implies the Bearer
/// scheme but the token requires a DPoP proof.
#[tokio::test]
async fn test_rfc9449_userinfo_dpop_bound_token_in_post_body_rejected() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "userinfo-dpop-body@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;

    let (_dpop_key, dpop_jwk) = generate_dpop_key_pair();
    let jkt = dpop_jkt(&dpop_jwk);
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

    let body_str = format!("access_token={}", urlencoding::encode(&token));
    let (status, body) = http_post_form(&app, "/oauth/userinfo", &body_str, &[]).await;

    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "DPoP-bound token via POST body must return 401: {body}"
    );
}

// ========================================================================
// Advertised-vs-enforced drift guards — same shape as
// test_oidc_discovery_grant_types_match_token_parser in oidc_discovery.rs.
// ========================================================================

#[tokio::test]
async fn test_dpop_signing_algs_match_supported_algorithms() {
    let (app, _state) = test_app().await;
    let (status, body) = http_get(&app, "/.well-known/openid-configuration", &[]).await;

    assert_eq!(status, StatusCode::OK);
    let discovery: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let discovered: BTreeSet<String> = discovery["dpop_signing_alg_values_supported"]
        .as_array()
        .expect("dpop_signing_alg_values_supported is an array")
        .iter()
        .map(|v| v.as_str().expect("alg should be string").to_string())
        .collect();

    let supported: BTreeSet<String> = SUPPORTED_ALGORITHMS
        .iter()
        .map(|alg| alg.as_str().to_string())
        .collect();

    assert_eq!(
        discovered, supported,
        "discovery dpop_signing_alg_values_supported must exactly match dpop::SUPPORTED_ALGORITHMS"
    );

    for alg in &discovered {
        assert!(
            alg.parse::<JwsAlgorithm>().is_ok(),
            "discovery advertises a DPoP algorithm JwsAlgorithm cannot parse: {alg}"
        );
    }
}

/// Discovery must advertise exactly `FapiProfile::client_assertion_algorithms_union()`
/// — the same derivation `services/oidc/discovery.rs` calls, over the same
/// `FapiProfile::ALL` that `client.fapi_profile.client_assertion_algorithms()`
/// selects per client — so this list is structurally tied to what the jwt_bearer validator
/// (`services/oidc/jwt_bearer/client_auth.rs`) actually enforces per profile, not
/// separately asserted equal. Per-profile enforcement itself (FAPI clients
/// restricted to `FAPI_ALLOWED`, non-FAPI clients keeping RS256) is proven live by
/// `test_fapi_client_rejects_rs256_assertion` and
/// `test_non_fapi_client_accepts_rs256_assertion` in `tests/rfc7523.rs` (#1003).
#[tokio::test]
async fn test_token_endpoint_auth_signing_algs_match_client_assertion_algorithms_union() {
    let (app, _state) = test_app().await;
    let (status, body) = http_get(&app, "/.well-known/openid-configuration", &[]).await;

    assert_eq!(status, StatusCode::OK);
    let discovery: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let discovered: BTreeSet<String> =
        discovery["token_endpoint_auth_signing_alg_values_supported"]
            .as_array()
            .expect("token_endpoint_auth_signing_alg_values_supported is an array")
            .iter()
            .map(|v| v.as_str().expect("alg should be string").to_string())
            .collect();

    let source: BTreeSet<String> = FapiProfile::client_assertion_algorithms_union()
        .iter()
        .map(|alg| alg.as_str().to_string())
        .collect();

    assert_eq!(
        discovered, source,
        "discovery token_endpoint_auth_signing_alg_values_supported must exactly match \
         FapiProfile::client_assertion_algorithms_union()"
    );

    for alg in &discovered {
        assert!(
            alg.parse::<JwsAlgorithm>().is_ok(),
            "discovery advertises a token endpoint auth algorithm JwsAlgorithm cannot parse: {alg}"
        );
    }
}

// ========================================================================
// DPoP-bound access tokens as the session cookie
// ========================================================================
//
// A cookie cannot carry a DPoP proof, so a DPoP-bound access token in the
// session cookie proves nothing about who holds its key. Accepting it would
// let a stolen `vouch login` token mint an authorization code for any client,
// and redeem it as an unbound token.

/// `/oauth/authorize` treats a DPoP-bound session cookie as signed out: it
/// sends the browser to sign in and issues no code.
#[tokio::test]
async fn test_authorize_ignores_dpop_bound_session_cookie() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "authorize-dpop-cookie@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let (_key, jwk) = generate_dpop_key_pair();
    let jkt = dpop_jkt(&jwk);
    let session = create_test_session_with(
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

    let location = authorize_location_with_session(&app, &client.client_id, &session).await;

    assert!(
        location.starts_with("/login?pending_auth="),
        "a DPoP-bound session cookie must not authenticate /oauth/authorize: {location}"
    );
    assert!(
        !location.contains("code="),
        "no code may be issued: {location}"
    );
}

/// The pending-authorization resume path applies the same rule.
#[tokio::test]
async fn test_authorize_resume_ignores_dpop_bound_session_cookie() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "authorize-resume-dpop@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let pending = authorize_location_with_session(&app, &client.client_id, "").await;
    let pending_id = pending
        .split("pending_auth=")
        .nth(1)
        .expect("signed-out authorize must redirect with pending_auth")
        .split('&')
        .next()
        .expect("pending_auth value");

    let (_key, jwk) = generate_dpop_key_pair();
    let jkt = dpop_jkt(&jwk);
    let session = create_test_session_with(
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
    let resumed = http_get_full(
        &app,
        &format!("/oauth/authorize?pending_auth={pending_id}"),
        &[("Cookie", &format!("__Host-vouch_session={session}"))],
    )
    .await;
    let location = resumed
        .headers
        .get("Location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();

    assert!(
        !location.contains("code="),
        "resuming with a DPoP-bound session cookie must not issue a code: {location}"
    );
}
