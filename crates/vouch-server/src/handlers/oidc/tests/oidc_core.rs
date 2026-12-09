// SPDX-License-Identifier: Apache-2.0 OR MIT
//! OpenID Connect Core 1.0 — ID Token claims, scope filtering, nonce tests.

use super::helpers::*;

// ========================================================================
// OIDC Core 1.0 — ID Token Claims
// ========================================================================

#[tokio::test]
async fn test_oidc_id_token_at_hash_claim() {
    // OIDC Core Section 3.1.3.6: When issued alongside access token,
    // ID token must include at_hash claim.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "at-hash@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (_access_token, id_token) =
        issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let id_claims = decode_jwt_payload(&id_token);
    assert!(
        id_claims.get("at_hash").is_some(),
        "ID token must include at_hash when issued with access token"
    );
    let at_hash = id_claims["at_hash"].as_str().expect("at_hash is a string");
    assert!(!at_hash.is_empty(), "at_hash must not be empty");
}

#[tokio::test]
async fn test_oidc_id_token_nonce_echo() {
    // OIDC Core Section 3.1.2.1: Nonce from auth request must appear in ID token.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "nonce-echo@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let test_nonce = "unique-nonce-value-12345";
    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec {
            scope: "openid",
            nonce: Some(test_nonce),
            ..Default::default()
        },
    )
    .await;

    let auth_header = client.basic_auth_header();
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=authorization_code&code={}&redirect_uri=https://example.com/callback",
            code
        ),
        &[("Authorization", &auth_header)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let id_token = response["id_token"].as_str().expect("id_token present");
    let id_claims = decode_jwt_payload(id_token);

    assert_eq!(
        id_claims["nonce"].as_str(),
        Some(test_nonce),
        "ID token must echo the nonce from the authorization request"
    );
}

#[tokio::test]
async fn test_oidc_id_token_required_claims() {
    // OIDC Core Section 2: ID token must contain iss, sub, aud, exp, iat.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "id-token-claims@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (_access_token, id_token) =
        issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let claims = decode_jwt_payload(&id_token);
    assert!(claims.get("iss").is_some(), "ID token must have iss");
    assert!(claims.get("sub").is_some(), "ID token must have sub");
    assert!(claims.get("aud").is_some(), "ID token must have aud");
    assert!(claims.get("exp").is_some(), "ID token must have exp");
    assert!(claims.get("iat").is_some(), "ID token must have iat");
}

/// The ID token's `exp` must not exceed the access token's `exp` for the same
/// authorization-code token response. Commit addbaecd anchored the access
/// token's `exp` on `ArrivalTime` but left the ID token's `exp` on
/// `Timestamp::now()`, so the two reads lived on different clocks and the ID
/// token's `exp` could drift past the access token's `exp` by the latency
/// between the two mints. With the fix both temporal claims share one arrival
/// instant and have the same lifetime, so the two `exp` values agree.
#[tokio::test]
async fn test_oidc_auth_code_id_token_exp_not_after_access_token_exp() {
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "id-vs-access@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (access_token, id_token) =
        issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let access_claims = decode_jwt_payload(&access_token);
    let id_claims = decode_jwt_payload(&id_token);
    let access_exp = access_claims["exp"]
        .as_i64()
        .expect("access token exp present");
    let id_exp = id_claims["exp"].as_i64().expect("ID token exp present");

    assert!(
        id_exp <= access_exp,
        "ID token exp ({id_exp}) must not exceed the access token exp ({access_exp}) \
         for one token response — both are anchored on the request's arrival"
    );
    // Both derive from the same `arrival.as_second() + expires_in`, so they
    // must be exactly equal (the access token route has no separate round
    // trip that would shift itself relative to arrival).
    assert_eq!(
        id_exp, access_exp,
        "ID token exp and access token exp should agree exactly — both derived \
         from the same arrival instant and the same expires_in"
    );
}

#[tokio::test]
async fn test_oidc_id_token_aud_contains_client_id() {
    // OIDC Core Section 2: Audience must include the requesting client_id.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "id-token-aud@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (_access_token, id_token) =
        issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let claims = decode_jwt_payload(&id_token);
    let aud = &claims["aud"];

    // aud can be a string or an array
    assert!(
        aud.is_string() || aud.is_array(),
        "ID token aud must be a string or array"
    );
    if let Some(aud_str) = aud.as_str() {
        assert_eq!(
            aud_str, client.client_id,
            "ID token aud must match client_id"
        );
    } else if let Some(aud_arr) = aud.as_array() {
        assert!(
            aud_arr
                .iter()
                .any(|a| a.as_str() == Some(&client.client_id)),
            "ID token aud array must include client_id"
        );
    }
}

#[tokio::test]
async fn test_oidc_userinfo_sub_matches_id_token() {
    // OIDC Core Section 5.3.2: UserInfo sub must match ID token sub.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "userinfo-sub@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (access_token, id_token) =
        issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    // Get sub from ID token
    let id_claims = decode_jwt_payload(&id_token);
    let id_sub = id_claims["sub"].as_str().expect("ID token has sub");

    // Get sub from UserInfo
    let (status, body) = http_get(
        &app,
        "/oauth/userinfo",
        &[("Authorization", &format!("Bearer {}", access_token))],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let userinfo: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let userinfo_sub = userinfo["sub"].as_str().expect("UserInfo has sub");

    assert_eq!(id_sub, userinfo_sub, "UserInfo sub must match ID token sub");
}

#[tokio::test]
async fn test_oidc_scope_based_claim_filtering() {
    // OIDC Core Section 5.4: email scope adds email claims.
    // Request with "openid email" scope should include email in ID token.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "scope-filter@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    // Issue with "openid email" scope
    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec::default(),
    )
    .await;

    let auth_header = client.basic_auth_header();
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=authorization_code&code={}&redirect_uri=https://example.com/callback",
            code
        ),
        &[("Authorization", &auth_header)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let id_token = response["id_token"].as_str().expect("id_token");
    let id_claims = decode_jwt_payload(id_token);

    // With email scope, ID token should include email
    assert!(
        id_claims.get("email").is_some(),
        "ID token should include email when email scope is granted"
    );
}

// ========================================================================
// Phase 2: OpenID Connect Core 1.0 — Additional Tests
// ========================================================================

#[tokio::test]
async fn test_oidc_id_token_all_required_claims() {
    // OIDC Core 1.0 Section 2: ID Token must contain required claims.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "idtoken-claims@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (_, id_token) = issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let claims = decode_jwt_payload(&id_token);

    assert!(claims.get("iss").is_some(), "ID token must have iss");
    assert!(claims.get("sub").is_some(), "ID token must have sub");
    assert!(claims.get("aud").is_some(), "ID token must have aud");
    assert!(claims.get("exp").is_some(), "ID token must have exp");
    assert!(claims.get("iat").is_some(), "ID token must have iat");
}

#[tokio::test]
async fn test_oidc_id_token_audience_includes_client_id() {
    // OIDC Core 1.0 Section 2: ID Token aud MUST include the client_id.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "idtoken-aud@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (_, id_token) = issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let claims = decode_jwt_payload(&id_token);
    let aud = claims.get("aud").expect("ID token must have aud");

    // aud can be a string or array
    let aud_contains_client = if let Some(aud_str) = aud.as_str() {
        aud_str == client.client_id
    } else if let Some(aud_arr) = aud.as_array() {
        aud_arr
            .iter()
            .any(|v| v.as_str() == Some(&client.client_id))
    } else {
        false
    };
    assert!(
        aud_contains_client,
        "ID token aud must contain client_id '{}', got: {aud}",
        client.client_id
    );
}

#[tokio::test]
async fn test_oidc_id_token_at_hash() {
    // OIDC Core 1.0 Section 3.1.3.6: When issued alongside access token,
    // ID token should include at_hash.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "idtoken-athash@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (_, id_token) = issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let claims = decode_jwt_payload(&id_token);

    // at_hash is REQUIRED when the ID Token is issued from the Authorization Endpoint
    // with an access_token via the Implicit flow, but OPTIONAL in Authorization Code flow.
    // Check if present (good practice even in code flow).
    if let Some(at_hash) = claims.get("at_hash") {
        assert!(at_hash.is_string(), "at_hash should be a string if present");
    }
    // Not asserting presence since it's optional in authorization code flow
}

#[tokio::test]
async fn test_oidc_userinfo_sub_consistent_with_id_token() {
    // OIDC Core 1.0 Section 5.3.2: UserInfo sub must match ID token sub.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "userinfo-sub@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (access_token, id_token) =
        issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    // Get UserInfo
    let (status, body) = http_get(
        &app,
        "/oauth/userinfo",
        &[("Authorization", &format!("Bearer {access_token}"))],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "UserInfo should succeed: {body}");
    let userinfo: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");

    // Decode ID token sub
    let id_claims = decode_jwt_payload(&id_token);
    let id_sub = id_claims["sub"].as_str().expect("ID token sub");
    let userinfo_sub = userinfo["sub"].as_str().expect("UserInfo sub");

    assert_eq!(userinfo_sub, id_sub, "UserInfo sub must match ID token sub");
}

// OIDC Core Section 5.6: "Normal Claims MUST be supported."
#[tokio::test]
async fn test_oidc_scope_based_claims_email() {
    // OIDC Core 1.0 Section 5.4: email scope adds email claims.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "scope-email@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    // Issue with "openid email" scope
    let (access_token, _) =
        issue_oauth_access_token_with_scope(&app, &state, &user, &auth_id, &client, "openid email")
            .await;

    let (status, body) = http_get(
        &app,
        "/oauth/userinfo",
        &[("Authorization", &format!("Bearer {access_token}"))],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "UserInfo should succeed: {body}");
    let userinfo: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");

    assert!(
        userinfo.get("email").is_some(),
        "email scope should provide email claim"
    );
}

#[tokio::test]
async fn test_oidc_nonce_echo_in_id_token() {
    // OIDC Core 1.0 Section 3.1.2.1: Nonce from auth request appears in ID token.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "nonce-echo@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let nonce_value = "test-nonce-abc123";

    // Issue code with nonce
    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec {
            scope: "openid",
            nonce: Some(nonce_value),
            ..Default::default()
        },
    )
    .await;

    let auth_header = client.basic_auth_header();
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=authorization_code&code={code}\
             &redirect_uri=https://example.com/callback"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "Token exchange should succeed: {body}"
    );
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let id_token = response["id_token"].as_str().expect("id_token present");

    let claims = decode_jwt_payload(id_token);
    assert_eq!(
        claims.get("nonce").and_then(|n| n.as_str()),
        Some(nonce_value),
        "ID token nonce must echo the auth request nonce"
    );
}

// ========================================================================
// OIDC Core 1.0 §15.1 — features every OP implements
// ========================================================================

// OIDC Core §15.1: "OPs MUST support the "display" parameter, as defined in
// Section 3.1.2. (Note that the minimum level of support required for this
// parameter is simply that its use must not result in an error.)" and "OPs
// MUST support requests for preferred languages and scripts for the user
// interface and for Claims via the "ui_locales" and "claims_locales" request
// parameters, as defined in Section 3.1.2. (Note that the minimum level of
// support required for these parameters is simply to have their use not
// result in errors.)"
<<<<<<< HEAD
// OIDC Core Section 3.1.2.2: "As specified in OAuth 2.0 [RFC6749], Authorization Servers SHOULD
// ignore unrecognized request parameters."
=======
>>>>>>> origin/main
#[tokio::test]
async fn test_oidc_display_and_locale_parameters_do_not_cause_errors() {
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "display-locales@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let session_token = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            ..Default::default()
        },
    )
    .await;

    let challenge = sha256_base64url("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");

    // Every `display` value Section 3.1.2.1 defines, then the two locale
    // parameters with a multi-tag preference list.
    for extra in [
        "display=page",
        "display=popup",
        "display=touch",
        "display=wap",
        "ui_locales=fr-CA%20fr%20en",
        "claims_locales=de%20en",
        "display=page&ui_locales=fr-CA%20fr%20en&claims_locales=de%20en",
    ] {
        let response = http_get_full(
            &app,
            &format!(
                "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid\
                 &code_challenge={}&code_challenge_method=S256&{extra}",
                client.client_id,
                urlencoding::encode("https://example.com/callback"),
                challenge,
            ),
            &[("Cookie", &format!("__Host-vouch_session={session_token}"))],
        )
        .await;

        assert!(
            response.status == StatusCode::FOUND || response.status == StatusCode::SEE_OTHER,
            "{extra} must not turn the request into an error, got: {}",
            response.status
        );
        let location = response
            .headers
            .get("Location")
            .expect("Must have Location header")
            .to_str()
            .expect("Valid UTF-8");
        assert!(
            location.contains("code=") && !location.contains("error="),
            "{extra} must still yield an authorization code: {location}"
        );
    }
}

// OIDC Core §15.1: "OPs MUST support returning the time at which the End-User
// authenticated via the "auth_time" Claim, when requested, as defined in
// Section 2." Section 2 defines it as the "Time when the End-User
// authentication occurred. Its value is a JSON number representing the number
// of seconds from 1970-01-01T00:00:00Z as measured in UTC until the
// date/time."
#[tokio::test]
async fn test_oidc_id_token_auth_time_is_the_authentication_instant() {
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "id-token-auth-time@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    // An authentication that happened ten minutes before the code is redeemed,
    // so the claim cannot be mistaken for the issuance time.
    let authenticated_at = jiff::Timestamp::now()
        .checked_sub(jiff::SignedDuration::from_secs(600))
        .expect("in range");
    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec {
            scope: "openid",
            auth_time: Some(authenticated_at),
            ..Default::default()
        },
    )
    .await;

    let auth_header = client.basic_auth_header();
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=authorization_code&code={code}&redirect_uri=https://example.com/callback"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let id_claims = decode_jwt_payload(response["id_token"].as_str().expect("id_token present"));

    assert_eq!(
        id_claims["auth_time"].as_i64(),
        Some(authenticated_at.as_second()),
        "auth_time must be the authentication instant as a JSON number of seconds: {id_claims}"
    );
    assert!(
        id_claims["iat"].as_i64().expect("iat") > authenticated_at.as_second(),
        "the fixture must separate auth_time from iat"
    );
}
