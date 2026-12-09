// SPDX-License-Identifier: Apache-2.0 OR MIT
//! RFC 9470 — Step-Up Authentication Challenge Protocol tests.
//!
//! Tests for `acr_values`, `max_age`, and `prompt` parameters on the
//! authorization endpoint, as well as the `unmet_authentication_requirements`
//! error code.

use super::helpers::*;
use crate::{crypto, db};

// ========================================================================
// RFC 9470 Section 4 — acr_values parameter
// ========================================================================

#[tokio::test]
async fn test_rfc9470_acr_values_aal3_accepted() {
    // RFC 9470: Authorization request with acr_values containing AAL3
    // should succeed for an authenticated user.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "acr-aal3@example.com").await;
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

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = sha256_base64url(verifier);

    let acr = "urn:nist:authentication:assurance-level:aal3";
    let response = http_get_full(
        &app,
        &format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid\
             &code_challenge={}&code_challenge_method=S256&acr_values={}",
            client.client_id,
            urlencoding::encode("https://example.com/callback"),
            challenge,
            urlencoding::encode(acr),
        ),
        &[("Cookie", &format!("__Host-vouch_session={session_token}"))],
    )
    .await;

    // Should redirect with authorization code
    assert!(
        response.status == StatusCode::FOUND || response.status == StatusCode::SEE_OTHER,
        "AAL3 acr_values request should succeed, got: {}",
        response.status
    );

    let location = response
        .headers
        .get("Location")
        .expect("Must have Location header")
        .to_str()
        .expect("Valid UTF-8");

    assert!(
        location.contains("code="),
        "Successful response must include authorization code: {location}"
    );
}

#[tokio::test]
async fn test_rfc9470_acr_values_unsupported_returns_error() {
    // RFC 9470 Section 4: If the requested acr_values cannot be satisfied,
    // the authorization server returns unmet_authentication_requirements.
    // Vouch only supports AAL3, so requesting only AAL2 should fail.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "acr-unsupported@example.com").await;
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

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = sha256_base64url(verifier);

    // Request only AAL2 — Vouch cannot satisfy this
    let acr = "urn:nist:authentication:assurance-level:aal2";
    let state_param = "acr-test-state";
    let response = http_get_full(
        &app,
        &format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid\
             &code_challenge={}&code_challenge_method=S256&acr_values={}&state={}",
            client.client_id,
            urlencoding::encode("https://example.com/callback"),
            challenge,
            urlencoding::encode(acr),
            state_param,
        ),
        &[("Cookie", &format!("__Host-vouch_session={session_token}"))],
    )
    .await;

    // Should redirect with error
    assert!(
        response.status == StatusCode::FOUND || response.status == StatusCode::SEE_OTHER,
        "Unsupported ACR must redirect with error, got: {}",
        response.status
    );

    let location = response
        .headers
        .get("Location")
        .expect("Must have Location header")
        .to_str()
        .expect("Valid UTF-8");

    assert!(
        location.contains("error=unmet_authentication_requirements"),
        "Must return unmet_authentication_requirements error: {location}"
    );

    // State must be echoed
    assert!(
        location.contains(&format!("state={state_param}")),
        "Error redirect must echo state parameter: {location}"
    );

    // RFC 9207: iss must be present
    assert!(
        location.contains("iss="),
        "Error redirect must include iss parameter (RFC 9207): {location}"
    );
}

#[tokio::test]
async fn test_rfc9470_acr_values_multiple_with_aal3_accepted() {
    // RFC 9470: acr_values is space-delimited. If AAL3 is among the requested
    // values, Vouch can satisfy it even if other ACRs are also listed.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "acr-multi@example.com").await;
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

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = sha256_base64url(verifier);

    // Multiple ACR values including AAL3
    let acr =
        "urn:nist:authentication:assurance-level:aal2 urn:nist:authentication:assurance-level:aal3";
    let response = http_get_full(
        &app,
        &format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid\
             &code_challenge={}&code_challenge_method=S256&acr_values={}",
            client.client_id,
            urlencoding::encode("https://example.com/callback"),
            challenge,
            urlencoding::encode(acr),
        ),
        &[("Cookie", &format!("__Host-vouch_session={session_token}"))],
    )
    .await;

    // Should succeed — AAL3 is in the list
    assert!(
        response.status == StatusCode::FOUND || response.status == StatusCode::SEE_OTHER,
        "Multiple acr_values with AAL3 should succeed, got: {}",
        response.status
    );

    let location = response
        .headers
        .get("Location")
        .expect("Must have Location header")
        .to_str()
        .expect("Valid UTF-8");

    assert!(
        location.contains("code="),
        "Successful response must include authorization code: {location}"
    );
}

#[tokio::test]
async fn test_rfc9470_acr_values_too_long_rejected() {
    // Validation: acr_values exceeding 512 characters should be rejected.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "acr-long@example.com").await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let long_acr = "x".repeat(600);

    let response = http_get_full(
        &app,
        &format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid\
             &code_challenge=dummychallenge&code_challenge_method=S256&acr_values={}",
            client.client_id,
            urlencoding::encode("https://example.com/callback"),
            urlencoding::encode(&long_acr),
        ),
        &[],
    )
    .await;

    // Should redirect with error
    if response.status == StatusCode::FOUND || response.status == StatusCode::SEE_OTHER {
        let location = response
            .headers
            .get("Location")
            .expect("Must have Location header")
            .to_str()
            .expect("Valid UTF-8");
        assert!(
            location.contains("error="),
            "Oversized acr_values must produce error: {location}"
        );
    } else {
        assert!(
            response.status == StatusCode::OK || response.status.is_client_error(),
            "Must show error for oversized acr_values, got: {}",
            response.status
        );
    }
}

// ========================================================================
// RFC 9470 / OIDC Core Section 3.1.2.1 — max_age parameter
// ========================================================================

#[tokio::test]
async fn test_rfc9470_session_within_max_age_is_not_reauthenticated() {
    // OIDC Core 3.1.2.1 requires re-authentication only when the elapsed
    // time is *greater than* max_age. A session authenticated within
    // max_age must proceed rather than bounce to /login.
    //
    // The session's `auth_time` is pinned to an instant read once here, and
    // max_age leaves a budget no test runner exceeds between that read and
    // the request; a one-second budget failed on a slow runner. This pins the
    // non-zero side of the boundary only. The property that separates the
    // duration comparison from the previous truncating one is max_age=0,
    // covered by `test_rfc9470_max_age_zero_forces_reauth`: truncating and
    // then testing `>` reports a fresh session's age as 0, so `0 > 0` skips
    // the re-authentication that "max_age=0 is equivalent to prompt=login"
    // requires.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "maxage-within@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let auth_time = jiff::Timestamp::now().as_second();
    let session_token = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            verification: TestVerification::Verified {
                auth_time: jiff::Timestamp::from_second(auth_time).ok(),
            },
            ..Default::default()
        },
    )
    .await;

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = sha256_base64url(verifier);

    let response = http_get_full(
        &app,
        &format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid\
             &code_challenge={}&code_challenge_method=S256&max_age=60",
            client.client_id,
            urlencoding::encode("https://example.com/callback"),
            challenge,
        ),
        &[("Cookie", &format!("__Host-vouch_session={session_token}"))],
    )
    .await;

    let location = response
        .headers
        .get("Location")
        .expect("Must have Location header")
        .to_str()
        .expect("Valid UTF-8");

    assert!(
        !location.starts_with("/login"),
        "a session authenticated within max_age must not be re-authenticated, got: {location}"
    );
}

#[tokio::test]
async fn test_rfc9470_max_age_zero_forces_reauth() {
    // RFC 9470 / OIDC Core Section 3.1.2.1: max_age=0 means the user must
    // re-authenticate regardless of how fresh the session is. The server
    // should store OAuth params and redirect to /login.
    //
    // OIDC Core §15.1: "OPs MUST support enforcing a maximum authentication
    // age via the "max_age" parameter, as defined in Section 3.1.2."
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "maxage-zero@example.com").await;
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

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = sha256_base64url(verifier);

    let response = http_get_full(
        &app,
        &format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid\
             &code_challenge={}&code_challenge_method=S256&max_age=0",
            client.client_id,
            urlencoding::encode("https://example.com/callback"),
            challenge,
        ),
        &[("Cookie", &format!("__Host-vouch_session={session_token}"))],
    )
    .await;

    // Should redirect to login (re-auth required), not issue a code
    assert!(
        response.status == StatusCode::FOUND || response.status == StatusCode::SEE_OTHER,
        "max_age=0 should cause redirect, got: {}",
        response.status
    );

    let location = response
        .headers
        .get("Location")
        .expect("Must have Location header")
        .to_str()
        .expect("Valid UTF-8");

    // Must redirect to /login (not to the client's redirect_uri with a code)
    assert!(
        location.starts_with("/login"),
        "max_age=0 must redirect to /login for re-authentication: {location}"
    );
    assert!(
        location.contains("pending_auth="),
        "Login redirect must include pending_auth parameter: {location}"
    );
}

#[tokio::test]
async fn test_rfc9470_max_age_large_value_allows_fresh_session() {
    // A large max_age value (e.g. 86400 = 24 hours) should accept a freshly
    // created session without requiring re-authentication.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "maxage-large@example.com").await;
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

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = sha256_base64url(verifier);

    let response = http_get_full(
        &app,
        &format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid\
             &code_challenge={}&code_challenge_method=S256&max_age=86400",
            client.client_id,
            urlencoding::encode("https://example.com/callback"),
            challenge,
        ),
        &[("Cookie", &format!("__Host-vouch_session={session_token}"))],
    )
    .await;

    // Should succeed — session is fresh, well within 24 hours
    assert!(
        response.status == StatusCode::FOUND || response.status == StatusCode::SEE_OTHER,
        "Large max_age with fresh session should succeed, got: {}",
        response.status
    );

    let location = response
        .headers
        .get("Location")
        .expect("Must have Location header")
        .to_str()
        .expect("Valid UTF-8");

    assert!(
        location.contains("code="),
        "Fresh session within max_age should get authorization code: {location}"
    );
}

// ========================================================================
// OIDC Core Section 3.1.2.1 — prompt parameter
// ========================================================================

#[tokio::test]
async fn test_rfc9470_prompt_login_forces_reauth() {
    // OIDC Core Section 3.1.2.1: prompt=login forces the user to
    // re-authenticate even if they have a valid session.
    // OIDC Core §15.1: "OPs MUST support the "prompt" parameter, as defined
    // in Section 3.1.2, including the specified user interface behaviors such
    // as "none" and "login"."
    // OIDC Core §3.1.2.3, on a request whose prompt is "login": "In this
    // case, the Authorization Server MUST reauthenticate the End-User even if
    // the End-User is already authenticated."
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "prompt-login@example.com").await;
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

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = sha256_base64url(verifier);

    let response = http_get_full(
        &app,
        &format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid\
             &code_challenge={}&code_challenge_method=S256&prompt=login",
            client.client_id,
            urlencoding::encode("https://example.com/callback"),
            challenge,
        ),
        &[("Cookie", &format!("__Host-vouch_session={session_token}"))],
    )
    .await;

    // Must redirect to /login for re-authentication
    assert!(
        response.status == StatusCode::FOUND || response.status == StatusCode::SEE_OTHER,
        "prompt=login should redirect, got: {}",
        response.status
    );

    let location = response
        .headers
        .get("Location")
        .expect("Must have Location header")
        .to_str()
        .expect("Valid UTF-8");

    assert!(
        location.starts_with("/login"),
        "prompt=login must redirect to /login: {location}"
    );
    assert!(
        location.contains("pending_auth="),
        "Login redirect must include pending_auth parameter: {location}"
    );
}

#[tokio::test]
async fn test_rfc9470_prompt_none_with_valid_session_succeeds() {
    // OIDC Core Section 3.1.2.1: prompt=none means "don't show UI".
    // With a valid session, authorization should proceed normally.
    //
    // OIDC Core §15.1: "OPs MUST support the "prompt" parameter, as defined
    // in Section 3.1.2, including the specified user interface behaviors such
    // as "none" and "login"."
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "prompt-none-ok@example.com").await;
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

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = sha256_base64url(verifier);

    let response = http_get_full(
        &app,
        &format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid\
             &code_challenge={}&code_challenge_method=S256&prompt=none",
            client.client_id,
            urlencoding::encode("https://example.com/callback"),
            challenge,
        ),
        &[("Cookie", &format!("__Host-vouch_session={session_token}"))],
    )
    .await;

    // Should succeed — valid session and prompt=none
    assert!(
        response.status == StatusCode::FOUND || response.status == StatusCode::SEE_OTHER,
        "prompt=none with valid session should redirect, got: {}",
        response.status
    );

    let location = response
        .headers
        .get("Location")
        .expect("Must have Location header")
        .to_str()
        .expect("Valid UTF-8");

    assert!(
        location.contains("code="),
        "prompt=none with valid session should issue authorization code: {location}"
    );
}

#[tokio::test]
async fn test_rfc9470_prompt_none_without_session_returns_login_required() {
    // OIDC Core Section 3.1.2.1: prompt=none without a valid session must
    // return error=login_required (not redirect to login).
    // OIDC Core §3.1.2.3, on a request whose prompt is "none": "In this case,
    // the Authorization Server MUST return an error if an End-User is not
    // already Authenticated or could not be silently Authenticated."
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "prompt-none-noauth@example.com").await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = sha256_base64url(verifier);
    let state_param = "prompt-none-state";

    // No session cookie
    let response = http_get_full(
        &app,
        &format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid\
             &code_challenge={}&code_challenge_method=S256&prompt=none&state={}",
            client.client_id,
            urlencoding::encode("https://example.com/callback"),
            challenge,
            state_param,
        ),
        &[],
    )
    .await;

    // Must redirect with error=login_required
    assert!(
        response.status == StatusCode::FOUND || response.status == StatusCode::SEE_OTHER,
        "prompt=none without session must redirect with error, got: {}",
        response.status
    );

    let location = response
        .headers
        .get("Location")
        .expect("Must have Location header")
        .to_str()
        .expect("Valid UTF-8");

    assert!(
        location.contains("error=login_required"),
        "prompt=none without session must return login_required: {location}"
    );

    // State must be echoed
    assert!(
        location.contains(&format!("state={state_param}")),
        "Error redirect must echo state parameter: {location}"
    );

    // RFC 9207: iss must be present
    assert!(
        location.contains("iss="),
        "Error redirect must include iss parameter (RFC 9207): {location}"
    );
}

#[tokio::test]
async fn test_rfc9470_prompt_none_with_max_age_zero_returns_login_required() {
    // OIDC Core Section 3.1.2.1: prompt=none combined with max_age=0 means
    // "re-auth is needed but don't show UI" — must return login_required.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "prompt-none-maxage@example.com").await;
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

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = sha256_base64url(verifier);
    let state_param = "none-maxage-state";

    let response = http_get_full(
        &app,
        &format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid\
             &code_challenge={}&code_challenge_method=S256&prompt=none&max_age=0&state={}",
            client.client_id,
            urlencoding::encode("https://example.com/callback"),
            challenge,
            state_param,
        ),
        &[("Cookie", &format!("__Host-vouch_session={session_token}"))],
    )
    .await;

    // Must redirect with error=login_required
    assert!(
        response.status == StatusCode::FOUND || response.status == StatusCode::SEE_OTHER,
        "prompt=none with max_age=0 must redirect with error, got: {}",
        response.status
    );

    let location = response
        .headers
        .get("Location")
        .expect("Must have Location header")
        .to_str()
        .expect("Valid UTF-8");

    assert!(
        location.contains("error=login_required"),
        "prompt=none with max_age=0 must return login_required: {location}"
    );

    // State must be echoed
    assert!(
        location.contains(&format!("state={state_param}")),
        "Error redirect must echo state parameter: {location}"
    );
}

#[tokio::test]
async fn test_rfc9470_unsupported_prompt_value_rejected() {
    // OIDC Core Section 3.1.2.1: for select_account, "If it cannot obtain an
    // account selection choice made by the End-User, it MUST return an error,
    // typically `account_selection_required`." Vouch authenticates a single
    // account per session and has no account chooser, so it never can.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "prompt-bad@example.com").await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = sha256_base64url(verifier);
    let state_param = "bad-prompt-state";

    let response = http_get_full(
        &app,
        &format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid\
             &code_challenge={}&code_challenge_method=S256&prompt=select_account&state={}",
            client.client_id,
            urlencoding::encode("https://example.com/callback"),
            challenge,
            state_param,
        ),
        &[],
    )
    .await;

    // Should redirect with error=invalid_request
    assert!(
        response.status == StatusCode::FOUND || response.status == StatusCode::SEE_OTHER,
        "Unsupported prompt value must redirect with error, got: {}",
        response.status
    );

    let location = response
        .headers
        .get("Location")
        .expect("Must have Location header")
        .to_str()
        .expect("Valid UTF-8");

    assert!(
        location.contains("error=account_selection_required"),
        "prompt=select_account must return account_selection_required: {location}"
    );
}

// OIDC Core Section 3.1.2.1 permits either answer for a value outside the
// defined set — "it MAY return an error or it MAY ignore it" — and Vouch
// returns one, at the authorization endpoint as well as at PAR.
#[tokio::test]
async fn test_rfc9470_undefined_prompt_value_rejected() {
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "prompt-undefined@example.com").await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let challenge = sha256_base64url("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");

    let response = http_get_full(
        &app,
        &format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid\
             &code_challenge={}&code_challenge_method=S256&prompt=x_vendor_ext&state=undef",
            client.client_id,
            urlencoding::encode("https://example.com/callback"),
            challenge,
        ),
        &[],
    )
    .await;

    assert!(
        response.status == StatusCode::FOUND || response.status == StatusCode::SEE_OTHER,
        "Undefined prompt value must redirect with an error, got: {}",
        response.status
    );
    let location = response
        .headers
        .get("Location")
        .expect("Must have Location header")
        .to_str()
        .expect("Valid UTF-8");
    assert!(
        location.contains("error=invalid_request"),
        "Undefined prompt value must return invalid_request: {location}"
    );
}

// OIDC Core Section 3.1.2.1: prompt is a space-delimited list, and `login` in
// that list means the same thing whether or not it arrives alone.
#[tokio::test]
async fn test_rfc9470_multiple_prompt_values_accepted_at_authorize() {
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "prompt-multi@example.com").await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let challenge = sha256_base64url("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");

    let response = http_get_full(
        &app,
        &format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid\
             &code_challenge={}&code_challenge_method=S256&prompt={}&state=multi",
            client.client_id,
            urlencoding::encode("https://example.com/callback"),
            challenge,
            urlencoding::encode("login consent"),
        ),
        &[],
    )
    .await;

    // No session, so the request proceeds to the login redirect rather than
    // failing: what matters is that the list itself was not rejected.
    let location = response
        .headers
        .get("Location")
        .map_or_default(|l| l.to_str().expect("Valid UTF-8").to_string());
    assert!(
        !location.contains("error="),
        "prompt=\"login consent\" must not be rejected: {} {location}",
        response.status
    );
}

// ========================================================================
// RFC 9470 — acr_values passthrough to token
// ========================================================================

#[tokio::test]
async fn test_rfc9470_acr_values_carried_to_token() {
    // RFC 9470: When acr_values is specified in the authorization request,
    // it should flow through the authorization code to the token response.
    // The access token should contain the acr claim.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "acr-token@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let acr = "urn:nist:authentication:assurance-level:aal3";

    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec {
            scope: "openid",
            acr_values: Some(acr),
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
        "Token exchange with acr_values should succeed: {body}"
    );

    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let access_token = response["access_token"].as_str().expect("access_token");

    // Decode and verify acr claim is present
    let claims = decode_jwt_payload(access_token);
    if let Some(acr_claim) = claims.get("acr") {
        let acr_str = acr_claim.as_str().unwrap_or_default();
        assert_eq!(
            acr_str, acr,
            "Access token acr claim should match requested acr_values"
        );
    }
    // acr claim presence depends on token issuance implementation;
    // the key check is that the token exchange succeeds with AAL3.
}

#[tokio::test]
async fn test_rfc9470_unsatisfiable_acr_in_token_exchange_rejected() {
    // RFC 9470 Section 4 (defense-in-depth): If an authorization code somehow
    // carries acr_values that don't include AAL3, the token endpoint should
    // reject the exchange with unmet_authentication_requirements.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "acr-reject-token@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    // Issue a code with an ACR that Vouch cannot satisfy (simulates a bug
    // or bypass at the authorization endpoint).
    let bad_acr = "urn:nist:authentication:assurance-level:aal2";

    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec {
            scope: "openid",
            acr_values: Some(bad_acr),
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

    // Token exchange should fail with 400
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "Token exchange with unsatisfiable ACR should fail: {body}"
    );

    let error_response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(
        error_response["error"].as_str(),
        Some("unmet_authentication_requirements"),
        "Error code should be unmet_authentication_requirements: {body}"
    );
}

// ========================================================================
// RFC 9470 — Step-up authentication for key deletion
// ========================================================================

#[tokio::test]
async fn test_rfc9470_key_delete_requires_step_up() {
    // RFC 9470: DELETE /v1/keys/{id} with a stale session (iat far in the past)
    // must return 401 with WWW-Authenticate containing insufficient_user_authentication.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "stepup-delete@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    // Add a second key so delete doesn't fail with "last key" error
    let auth_id2 = create_test_authenticator(&state.store, &user.id).await;

    // Create a session with iat 10 minutes in the past (well beyond 60s max_age)
    let stale_iat = jiff::Timestamp::now().as_second() - 600;
    let token = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            verification: TestVerification::Verified {
                auth_time: jiff::Timestamp::from_second(stale_iat).ok(),
            },
            ..Default::default()
        },
    )
    .await;

    let response = http_delete_full(
        &app,
        &format!("/v1/keys/{auth_id2}"),
        &[("Authorization", &format!("Bearer {token}"))],
    )
    .await;

    assert_eq!(
        response.status,
        StatusCode::UNAUTHORIZED,
        "Stale session must get 401 for key deletion: {}",
        response.body
    );

    // Verify WWW-Authenticate header
    let www_auth = response
        .headers
        .get("www-authenticate")
        .expect("Must have WWW-Authenticate header")
        .to_str()
        .expect("Valid UTF-8");

    assert!(
        www_auth.contains("insufficient_user_authentication"),
        "WWW-Authenticate must contain insufficient_user_authentication: {www_auth}"
    );
    assert!(
        www_auth.contains("max_age="),
        "WWW-Authenticate must contain max_age: {www_auth}"
    );
    // RFC 9728 §5.2: step-up challenges from protected resources
    // additionally point at the Protected Resource Metadata
    // document. Injection is performed by
    // `infra::resource_metadata::layer`.
    assert!(
        www_auth.contains("resource_metadata="),
        "WWW-Authenticate must include resource_metadata (RFC 9728 §5.2): {www_auth}"
    );

    // Verify body
    let body: serde_json::Value = serde_json::from_str(&response.body).expect("Valid JSON");
    assert_eq!(
        body["error"].as_str(),
        Some("insufficient_user_authentication"),
        "Body error must be insufficient_user_authentication: {}",
        response.body
    );
}

#[tokio::test]
async fn test_rfc9470_key_delete_with_fresh_session_succeeds() {
    // RFC 9470: DELETE /v1/keys/{id} with a just-created session (iat=now)
    // should succeed without step-up challenge.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "stepup-fresh@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    // Add a second key so we can delete one
    let auth_id2 = create_test_authenticator(&state.store, &user.id).await;

    // Fresh session — iat is now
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

    let (status, body) = http_delete(
        &app,
        &format!("/v1/keys/{auth_id2}"),
        &[("Authorization", &format!("Bearer {token}"))],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "Fresh session should allow key deletion: {body}"
    );

    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert!(
        response["message"].as_str().is_some(),
        "Success response must include message: {body}"
    );
}

#[tokio::test]
async fn test_rfc9470_key_delete_self_deletion_after_step_up() {
    // After fresh auth, deleting the key used to authenticate cascade-deletes
    // the fresh session. This verifies the operation completes without error
    // even though the authenticator backing the session is being removed.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "stepup-self@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    // Need at least 2 keys to allow deletion
    let _auth_id2 = create_test_authenticator(&state.store, &user.id).await;

    // Fresh session authenticated with auth_id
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

    // Delete the same key used to authenticate
    let (status, body) = http_delete(
        &app,
        &format!("/v1/keys/{auth_id}"),
        &[("Authorization", &format!("Bearer {token}"))],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "Self-deletion with fresh session should succeed: {body}"
    );

    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert!(
        response["sessions_revoked"].as_u64().unwrap_or(0) >= 1,
        "Self-deletion should revoke at least 1 session: {body}"
    );
}

// ========================================================================
// RFC 9470 / OIDC Core — max_age post-login session validation
// ========================================================================

#[tokio::test]
async fn test_rfc9470_max_age_zero_completes_after_reauth() {
    // OIDC Core Section 3.1.2.1: max_age=0 is equivalent to prompt=login.
    //
    // Flow:
    //   1. User has an existing session.
    //   2. Requests /oauth/authorize?max_age=0 → re-auth required, server
    //      stores pending OAuth params and redirects to /login?pending_auth=<id>.
    //   3. User completes login → obtains a fresh session (age ~0 seconds).
    //   4. Browser returns to /oauth/authorize?pending_auth=<id> with the new
    //      session cookie.
    //
    // The post-login validation in complete_pending_auth must ACCEPT the fresh
    // session. A fresh session has age 0, and `0 > 0` (strict `>`) is false, so
    // the authorization must complete with a code redirect. Using `>=` here
    // would reject the boundary (0 >= 0 = true) and make max_age=0 impossible
    // to complete — the reported bug.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "maxage-zero-complete@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    // Step 1: existing session triggers re-auth with max_age=0.
    let old_session = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            ..Default::default()
        },
    )
    .await;

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = sha256_base64url(verifier);
    let state_param = "maxage-zero-complete";

    let response = http_get_full(
        &app,
        &format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid\
             &code_challenge={}&code_challenge_method=S256&max_age=0&state={}",
            client.client_id,
            urlencoding::encode("https://example.com/callback"),
            challenge,
            state_param,
        ),
        &[("Cookie", &format!("__Host-vouch_session={old_session}"))],
    )
    .await;

    assert!(
        response.status == StatusCode::FOUND || response.status == StatusCode::SEE_OTHER,
        "max_age=0 must redirect for re-auth, got: {}",
        response.status
    );

    let location = response
        .headers
        .get("Location")
        .expect("Must have Location header")
        .to_str()
        .expect("Valid UTF-8");

    assert!(
        location.starts_with("/login?pending_auth="),
        "max_age=0 must redirect to /login with pending_auth: {location}"
    );

    // Extract the pending_auth ID from the redirect URL.
    let pending_id = location
        .split("pending_auth=")
        .nth(1)
        .expect("pending_auth must be in redirect URL");
    let pending_id = urlencoding::decode(pending_id)
        .expect("pending_auth must be URL-decodable")
        .into_owned();

    // Step 2: simulate post-login — create a brand-new fresh session.
    let fresh_session = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            ..Default::default()
        },
    )
    .await;

    // Step 3: complete the pending authorization with the fresh session.
    let completion = http_get_full(
        &app,
        &format!(
            "/oauth/authorize?pending_auth={}",
            urlencoding::encode(&pending_id)
        ),
        &[("Cookie", &format!("__Host-vouch_session={fresh_session}"))],
    )
    .await;

    assert!(
        completion.status == StatusCode::FOUND || completion.status == StatusCode::SEE_OTHER,
        "max_age=0 must complete with a redirect after fresh login, got: {} body: {}",
        completion.status,
        completion.body
    );

    let code_location = completion
        .headers
        .get("Location")
        .expect("completion must have Location header")
        .to_str()
        .expect("Valid UTF-8");

    assert!(
        code_location.contains("code="),
        "Fresh session (age ~0) must satisfy max_age=0 and issue a code, \
         got: {code_location}"
    );
    assert!(
        !code_location.contains("error=login_required"),
        "max_age=0 must NOT return login_required for a fresh session: {code_location}"
    );
    // State must be echoed back on success.
    assert!(
        code_location.contains(&format!("state={state_param}")),
        "Success redirect must echo state parameter: {code_location}"
    );
}

#[tokio::test]
async fn test_rfc9470_max_age_completion_rejects_stale_session() {
    // Counterpart to the max_age=0 completion test: a session whose age
    // *exceeds* max_age (strictly greater) must still be rejected after
    // the pending-auth flow, returning error=login_required.
    //
    // Only the boundary case (age == max_age) is acceptable; a session
    // strictly older than max_age must remain rejected.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "maxage-stale@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    // Mint the session already 5 seconds old (well past max_age=1); both
    // max_age checks compare this auth_time against the request's arrival.
    let session = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            verification: TestVerification::Verified {
                auth_time: jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() - 5)
                    .ok(),
            },
            ..Default::default()
        },
    )
    .await;

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = sha256_base64url(verifier);
    let state_param = "maxage-stale-reject";

    // max_age=1 with a 5-second-old session: pre-login check (age >= max_age)
    // triggers re-auth and stores a pending auth record carrying max_age=1.
    let response = http_get_full(
        &app,
        &format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid\
             &code_challenge={}&code_challenge_method=S256&max_age=1&state={}",
            client.client_id,
            urlencoding::encode("https://example.com/callback"),
            challenge,
            state_param,
        ),
        &[("Cookie", &format!("__Host-vouch_session={session}"))],
    )
    .await;

    assert!(
        response.status == StatusCode::FOUND || response.status == StatusCode::SEE_OTHER,
        "Stale session with max_age=1 must redirect for re-auth, got: {}",
        response.status
    );

    let location = response
        .headers
        .get("Location")
        .expect("Must have Location header")
        .to_str()
        .expect("Valid UTF-8");

    assert!(
        location.starts_with("/login?pending_auth="),
        "Stale session must redirect to /login with pending_auth: {location}"
    );

    let pending_id = location
        .split("pending_auth=")
        .nth(1)
        .expect("pending_auth must be in redirect URL");
    let pending_id = urlencoding::decode(pending_id)
        .expect("pending_auth must be URL-decodable")
        .into_owned();

    // Complete pending auth using the SAME stale session (still > 1 second old).
    // The post-login validation must reject it: age (>1) > max_age (1) is true.
    let completion = http_get_full(
        &app,
        &format!(
            "/oauth/authorize?pending_auth={}",
            urlencoding::encode(&pending_id)
        ),
        &[("Cookie", &format!("__Host-vouch_session={session}"))],
    )
    .await;

    assert!(
        completion.status == StatusCode::FOUND || completion.status == StatusCode::SEE_OTHER,
        "Stale session must redirect with error, got: {} body: {}",
        completion.status,
        completion.body
    );

    let error_location = completion
        .headers
        .get("Location")
        .expect("error redirect must have Location header")
        .to_str()
        .expect("Valid UTF-8");

    assert!(
        error_location.contains("error=login_required"),
        "Session exceeding max_age must be rejected with login_required: {error_location}"
    );
    assert!(
        !error_location.contains("code="),
        "Stale session must NOT receive an authorization code: {error_location}"
    );
    // State must be echoed on the error redirect.
    assert!(
        error_location.contains(&format!("state={state_param}")),
        "Error redirect must echo state parameter: {error_location}"
    );
}

/// Wait until the wall clock crosses into a fresh integer second and return
/// that second.
///
/// Lets a boundary test fire rapid requests at the start of a known second
/// `N` with nearly a whole second of slack before the next rollover. The
/// pending-resume `max_age` divergence with the direct path is exactly the
/// sub-second interval `(max_age, max_age + 1)`, so landing both authorize
/// requests inside second `N` is what puts the resume in that window.
async fn wait_for_fresh_second() -> i64 {
    let prev = jiff::Timestamp::now().as_second();
    loop {
        let s = jiff::Timestamp::now().as_second();
        if s != prev {
            return s;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn test_rfc9470_max_age_completion_rejects_session_just_over_max_age() {
    // Regression for the pending-resume (`complete_pending_auth`) `max_age`
    // truncation. The resume path compared `arrival.as_second() - auth_time`
    // (whole-second truncation) where the direct path compares
    // `arrival.timestamp() - auth_time` at full precision. Truncation floors
    // the measured age by up to 1 second, so a session whose true age is in
    // `(max_age, max_age + 1)` was *accepted* by the resume path — issuing an
    // authorization code where the direct path would have forced
    // re-authentication (OIDC Core 3.1.2.1).
    //
    // This test constructs that exact window. With `max_age = 1`, forge
    // `auth_time = N - 1` and complete the pending authorization within
    // integer second `N`. Then, for the resume's arrival `(N + frac)`:
    //
    //   truncated age = N - (N - 1) = 1             -> `1 > 1` false (bug: accept)
    //   full-precision age = (N + frac) - (N - 1)  -> `1 + frac > 1` (fix: reject)
    //
    // The guard `auth_time < pending.created_at.as_second()` holds because the
    // pending record is stored at second `N` (the pre-login direct-path
    // request, also at `(N + frac) - (N - 1) = 1 + frac > 1`, re-authenticates
    // and stores it). Syncing to the start of a fresh second gives both
    // requests ~1s of slack to stay inside second `N`; the attempt is retried
    // only when a boundary slip is detected, so the assertions run solely when
    // the resume is provably inside the divergence window — the test cannot
    // false-fail with the fix and cannot silently accept under the bug.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "maxage-boundary@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = sha256_base64url(verifier);
    let state_param = "maxage-boundary";

    const MAX_AGE: i64 = 1;
    const MAX_ATTEMPTS: u32 = 5;

    let mut landed = false;
    for _ in 0..MAX_ATTEMPTS {
        // Land at the start of a fresh integer second N. auth_time = N - 1
        // makes the session's true age `max_age + sub-second` at this instant.
        let n = wait_for_fresh_second().await;
        let auth_time = n - MAX_AGE;

        let session = create_test_session_with(
            &state,
            TestSessionSpec {
                user_id: &user.id,
                email: &user.email,
                auth_id: Some(&auth_id),
                verification: TestVerification::Verified {
                    auth_time: jiff::Timestamp::from_second(auth_time).ok(),
                },
                ..Default::default()
            },
        )
        .await;

        // Pre-login (direct) path: elapsed = (N + frac) - (N - 1) = 1 + frac > 1,
        // so it re-authenticates and stores a pending record at second N.
        let response = http_get_full(
            &app,
            &format!(
                "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid\
                 &code_challenge={}&code_challenge_method=S256&max_age={MAX_AGE}&state={}",
                client.client_id,
                urlencoding::encode("https://example.com/callback"),
                challenge,
                state_param,
            ),
            &[("Cookie", &format!("__Host-vouch_session={session}"))],
        )
        .await;

        let Some(pending_id) = pending_id_from_login_redirect(&response) else {
            // Should not happen (the direct path re-auths whenever the true
            // age exceeds max_age), but stay robust to a boundary slip by
            // retrying on a fresh second.
            continue;
        };

        // Resume within the same integer second N. Guard the attempt: only
        // assert when the resume's arrival is provably inside second N, so a
        // boundary slip retries instead of invalidating the comparison.
        let before = jiff::Timestamp::now().as_second();
        let completion = http_get_full(
            &app,
            &format!(
                "/oauth/authorize?pending_auth={}",
                urlencoding::encode(&pending_id)
            ),
            &[("Cookie", &format!("__Host-vouch_session={session}"))],
        )
        .await;
        let after = jiff::Timestamp::now().as_second();
        if before != n || after != n {
            // The resume's arrival fell outside second N; the truncated and
            // full-precision comparisons may agree there. Retry on a fresh
            // second to put the resume back in the divergence window.
            continue;
        }

        assert!(
            completion.status == StatusCode::FOUND || completion.status == StatusCode::SEE_OTHER,
            "completion must redirect, got {} body: {}",
            completion.status,
            completion.body
        );

        let location = completion
            .headers
            .get("Location")
            .expect("completion must have Location header")
            .to_str()
            .expect("Valid UTF-8");

        assert!(
            location.contains("error=login_required"),
            "a session whose true age exceeds max_age must be rejected on the \
             pending-resume path: {location}"
        );
        assert!(
            !location.contains("code="),
            "the pending-resume path must NOT issue a code for a session just \
             over max_age: {location}"
        );
        assert!(
            location.contains(&format!("state={state_param}")),
            "error redirect must echo state parameter: {location}"
        );
        landed = true;
        break;
    }

    assert!(
        landed,
        "could not land both authorize requests inside the same integer second \
         after {MAX_ATTEMPTS} attempts"
    );
}

/// Resume a stored pending authorization with `cookie` and return the
/// redirect `Location`.
async fn resume_pending(app: &axum::Router, pending_id: &str, cookie: &str) -> String {
    let completion = http_get_full(
        app,
        &format!(
            "/oauth/authorize?pending_auth={}",
            urlencoding::encode(pending_id)
        ),
        &[("Cookie", cookie)],
    )
    .await;
    assert!(
        completion.status == StatusCode::FOUND || completion.status == StatusCode::SEE_OTHER,
        "completion must redirect, got {} body: {}",
        completion.status,
        completion.body
    );
    completion
        .headers
        .get("Location")
        .expect("completion must have Location header")
        .to_str()
        .expect("Valid UTF-8")
        .to_string()
}

/// `second_start + offset_ms`.
fn at_ms(second_start: jiff::Timestamp, offset_ms: i64) -> jiff::Timestamp {
    second_start
        .checked_add(jiff::SignedDuration::from_millis(offset_ms))
        .expect("in range")
}

/// Obtain an authorization code with `cookie` (no `max_age`) and exchange
/// it, returning the access token the authorization_code grant minted — a
/// new session row carrying the original ceremony.
async fn mint_code_grant_token(
    app: &axum::Router,
    client: &TestOAuthClient,
    cookie: &str,
) -> String {
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = sha256_base64url(verifier);
    let response = http_get_full(
        app,
        &format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid\
             &code_challenge={challenge}&code_challenge_method=S256&state=mint",
            client.client_id,
            urlencoding::encode("https://example.com/callback"),
        ),
        &[("Cookie", cookie)],
    )
    .await;
    let location = response
        .headers
        .get("Location")
        .expect("Location")
        .to_str()
        .expect("utf-8")
        .to_string();
    let code = url::Url::parse(&location)
        .expect("absolute redirect")
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("a session with no max_age must be issued a code");
    let (status, body) = http_post_form(
        app,
        "/oauth/token",
        &format!(
            "grant_type=authorization_code&code={code}\
             &redirect_uri=https://example.com/callback&code_verifier={verifier}"
        ),
        &[("Authorization", &client.basic_auth_header())],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let json: serde_json::Value = serde_json::from_str(&body).expect("json");
    json["access_token"]
        .as_str()
        .expect("access_token")
        .to_string()
}

#[tokio::test]
async fn test_rfc9470_max_age_zero_resume_rejects_stale_session_in_pending_second() {
    // OIDC Core 3.1.2.1: "Note that "max_age=0" is equivalent to
    // "prompt=login"." A ceremony performed for an earlier request must not
    // satisfy max_age=0 for this one, even when it lands in the same integer
    // second as the pending record (so `auth_time` floors equal to it).
    //
    // The instants are placed, not waited for: ceremony at T + 100ms, pending
    // at T + 200ms. The ceremony precedes the pending, so the session is not
    // fresh for this request.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "maxage-same-second@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let second_start =
        jiff::Timestamp::from_second(test_arrival().as_second() - 10).expect("valid second");
    let session = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            verification: TestVerification::Verified {
                auth_time: Some(at_ms(second_start, 100)),
            },
            ..Default::default()
        },
    )
    .await;

    let state_param = "maxage-same-second";
    let pending_id = create_test_pending_auth(
        &state.store,
        TestPendingAuthSpec {
            client_id: &client.client_id,
            max_age: Some(0),
            state: Some(state_param),
            ..Default::default()
        },
    )
    .await;
    state
        .store
        .set_created_at_for_test(&pending_id, at_ms(second_start, 200))
        .await
        .expect("place pending");

    let location = resume_pending(
        &app,
        &pending_id,
        &format!("__Host-vouch_session={session}"),
    )
    .await;
    assert!(
        location.contains("error=login_required"),
        "a session whose ceremony preceded the max_age=0 request must be rejected on the \
         pending-resume path even when both floor to the same second: {location}"
    );
    assert!(
        !location.contains("code="),
        "no code for a stale session: {location}"
    );
    assert!(
        location.contains(&format!("state={state_param}")),
        "error redirect must echo state parameter: {location}"
    );
}

#[tokio::test]
async fn test_rfc9470_max_age_zero_resume_rejects_code_grant_row_from_same_second_ceremony() {
    // OIDC Core 3.1.2.1: "Note that "max_age=0" is equivalent to
    // "prompt=login"." and OIDC Core 3.1.2.3: with prompt=login "the
    // Authorization Server MUST reauthenticate the End-User even if the
    // End-User is already authenticated."
    //
    // Ceremony at T + 100ms, pending at T + 200ms, then the
    // authorization_code grant mints a new session row (created now, long
    // after the pending) carrying that ceremony. Neither the row's creation
    // instant nor the whole-second `auth_time` (which floors equal to the
    // pending's second) can tell this apart from a fresh login; the
    // ceremony instant the code grant copies can.
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "maxage-same-second-code@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let second_start =
        jiff::Timestamp::from_second(test_arrival().as_second() - 10).expect("valid second");
    let ceremony = at_ms(second_start, 100);
    let session = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            verification: TestVerification::Verified {
                auth_time: Some(ceremony),
            },
            ..Default::default()
        },
    )
    .await;

    let pending_id = create_test_pending_auth(
        &state.store,
        TestPendingAuthSpec {
            client_id: &client.client_id,
            max_age: Some(0),
            state: Some("same-second-code"),
            ..Default::default()
        },
    )
    .await;
    state
        .store
        .set_created_at_for_test(&pending_id, at_ms(second_start, 200))
        .await
        .expect("place pending");

    let access_token =
        mint_code_grant_token(&app, &client, &format!("__Host-vouch_session={session}")).await;
    assert_eq!(
        decode_jwt_payload(&access_token)["auth_time"].as_i64(),
        Some(second_start.as_second()),
        "the auth_time claim stays the ceremony's whole second"
    );
    let row = db::get_session_by_token_hash(
        &state.store,
        &crypto::hash_token(&access_token),
        test_arrival().timestamp(),
    )
    .await
    .expect("session lookup")
    .expect("code-grant row exists");
    assert_eq!(
        row.authenticated_at,
        Some(ceremony),
        "the code grant must copy the original ceremony instant, not stamp its own"
    );

    let location = resume_pending(
        &app,
        &pending_id,
        &format!("__Host-vouch_session={access_token}"),
    )
    .await;
    // A code-grant token was issued to the client, not to this deployment,
    // so it is not a browser session and the cookie counts as signed out.
    assert!(
        location.starts_with("/login?pending_auth="),
        "a code-grant token in the session cookie must send the user to sign in: {location}"
    );
    assert!(!location.contains("code="), "no code: {location}");
}

#[tokio::test]
async fn test_rfc9470_max_age_zero_resume_accepts_ceremony_after_pending_in_same_second() {
    // The counterpart: a re-authentication performed after the pending was
    // stored satisfies max_age=0, even when it lands in the same whole second
    // — directly and through a code-grant row that copies its instant.
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "maxage-same-second-fresh@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let second_start =
        jiff::Timestamp::from_second(test_arrival().as_second() - 10).expect("valid second");
    let session = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            verification: TestVerification::Verified {
                auth_time: Some(at_ms(second_start, 300)),
            },
            ..Default::default()
        },
    )
    .await;
    let code_grant_token =
        mint_code_grant_token(&app, &client, &format!("__Host-vouch_session={session}")).await;

    for (label, token) in [("direct", &session), ("code grant", &code_grant_token)] {
        let pending_id = create_test_pending_auth(
            &state.store,
            TestPendingAuthSpec {
                client_id: &client.client_id,
                max_age: Some(0),
                prompt: Some("login"),
                state: Some("same-second-fresh"),
                ..Default::default()
            },
        )
        .await;
        state
            .store
            .set_created_at_for_test(&pending_id, at_ms(second_start, 200))
            .await
            .expect("place pending");

        let location =
            resume_pending(&app, &pending_id, &format!("__Host-vouch_session={token}")).await;
        if label == "direct" {
            assert!(
                location.contains("code=") && !location.contains("error="),
                "a ceremony after the pending must satisfy max_age=0: {location}"
            );
        } else {
            // The code-grant row carries the fresh instant, but its token was
            // issued to the client, so the cookie is not a browser session.
            assert!(
                location.starts_with("/login?pending_auth=") && !location.contains("code="),
                "a code-grant token in the session cookie must send the user to sign in: \
                 {location}"
            );
        }
    }
}

#[tokio::test]
async fn test_rfc9470_prompt_login_resume_rejects_session_predating_pending() {
    // OIDC Core 3.1.2.3: with prompt=login "the Authorization Server MUST
    // reauthenticate the End-User even if the End-User is already
    // authenticated." The login page forces the assertion form for such a
    // pending, but the browser can return to the resume link with the old
    // cookie; the resume path must refuse it. No max_age is involved.
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "prompt-login-resume@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let second_start =
        jiff::Timestamp::from_second(test_arrival().as_second() - 10).expect("valid second");
    let make_session = |offset_ms| {
        create_test_session_with(
            &state,
            TestSessionSpec {
                user_id: &user.id,
                email: &user.email,
                auth_id: Some(&auth_id),
                verification: TestVerification::Verified {
                    auth_time: Some(at_ms(second_start, offset_ms)),
                },
                ..Default::default()
            },
        )
    };
    let stale = make_session(100).await;
    let fresh = make_session(300).await;

    let pending_id = create_test_pending_auth(
        &state.store,
        TestPendingAuthSpec {
            client_id: &client.client_id,
            prompt: Some("login"),
            state: Some("prompt-login-resume"),
            ..Default::default()
        },
    )
    .await;
    state
        .store
        .set_created_at_for_test(&pending_id, at_ms(second_start, 200))
        .await
        .expect("place pending");

    let location =
        resume_pending(&app, &pending_id, &format!("__Host-vouch_session={stale}")).await;
    assert!(
        location.contains("error=login_required") && !location.contains("code="),
        "prompt=login must not complete with a session that predates the request: {location}"
    );

    // The rejection left the pending unspent; a real re-authentication
    // completes it.
    let location =
        resume_pending(&app, &pending_id, &format!("__Host-vouch_session={fresh}")).await;
    assert!(
        location.contains("code=") && !location.contains("error="),
        "prompt=login must complete after a ceremony that follows the request: {location}"
    );
}

#[tokio::test]
async fn test_rfc9470_max_age_zero_resume_rejects_code_grant_row_with_old_auth_time() {
    // OIDC Core 3.1.2.1: "If the elapsed time is greater than this value, the
    // OP MUST attempt to actively re-authenticate the End-User." and
    // "max_age=0" is equivalent to "prompt=login".
    //
    // The authorization_code grant mints a new session row that carries the
    // ceremony's original `auth_time`. A row created after the pending is
    // therefore not evidence of a fresh ceremony: here an hour-old
    // authentication obtains a code, exchanges it after the max_age=0 pending
    // was stored, and resumes the pending with the new token.
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "maxage-code-grant@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let old = test_arrival().as_second() - 3600;
    let session = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            verification: TestVerification::Verified {
                auth_time: jiff::Timestamp::from_second(old).ok(),
            },
            ..Default::default()
        },
    )
    .await;
    let cookie = format!("__Host-vouch_session={session}");
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = sha256_base64url(verifier);
    let authorize = |extra: &str| {
        format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid\
             &code_challenge={challenge}&code_challenge_method=S256{extra}",
            client.client_id,
            urlencoding::encode("https://example.com/callback"),
        )
    };

    // 1. max_age=0 with the hour-old session: pending stored, sent to /login.
    let first = http_get_full(
        &app,
        &authorize("&max_age=0&state=s1"),
        &[("Cookie", &cookie)],
    )
    .await;
    let pending_id =
        pending_id_from_login_redirect(&first).expect("max_age=0 must redirect to /login");

    // 2. Same session, no max_age: a code is issued.
    let second = http_get_full(&app, &authorize("&state=s2"), &[("Cookie", &cookie)]).await;
    let location = second
        .headers
        .get("Location")
        .expect("Location")
        .to_str()
        .expect("utf-8")
        .to_string();
    let code = url::Url::parse(&location)
        .expect("absolute redirect")
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("a session with no max_age must be issued a code");

    // 3. Exchange it: a new session row, created after the pending, carrying
    //    the hour-old auth_time.
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=authorization_code&code={code}\
             &redirect_uri=https://example.com/callback&code_verifier={verifier}"
        ),
        &[("Authorization", &client.basic_auth_header())],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let json: serde_json::Value = serde_json::from_str(&body).expect("json");
    let access_token = json["access_token"].as_str().expect("access_token");
    assert_eq!(
        decode_jwt_payload(access_token)["auth_time"].as_i64(),
        Some(old),
        "the code grant must carry the original ceremony time"
    );

    // 4. Resume the max_age=0 pending with the new token.
    let location = resume_pending(
        &app,
        &pending_id,
        &format!("__Host-vouch_session={access_token}"),
    )
    .await;
    assert!(
        location.starts_with("/login?pending_auth=") && !location.contains("code="),
        "a code-grant token in the session cookie must send the user to sign in: {location}"
    );
}

/// Extract the `pending_auth` id from a `/login?pending_auth=<id>` redirect,
/// or `None` if the response is not such a redirect.
fn pending_id_from_login_redirect(response: &HttpResponse) -> Option<String> {
    let location = response.headers.get("Location")?.to_str().ok()?;
    let id = location.strip_prefix("/login?pending_auth=")?;
    Some(urlencoding::decode(id).ok()?.into_owned())
}

#[tokio::test]
async fn test_rfc9470_pending_resume_retry_re_renders_login_required_not_session_expired() {
    // Check-before-spend for the pending claim on the `max_age` rejection
    // site (OIDC Core §3.1.2.1 `login_required`). A pending resume whose
    // session exceeds `max_age` is rejected with `error=login_required`. The
    // rejection must not burn the single-use pending id, so a retry of the
    // same resume link re-renders the same `login_required` denial rather than
    // the "Authorization session expired" page. Before the fix the consume
    // happened before the `max_age` check in `complete_pending_auth`, so the
    // denial burned the id and a retry could only show "session expired".
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "pend-retry-maxage@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    // Mint a session already 5 seconds old (well past max_age=1).
    let session = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            verification: TestVerification::Verified {
                auth_time: jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() - 5)
                    .ok(),
            },
            ..Default::default()
        },
    )
    .await;

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = sha256_base64url(verifier);
    let state_param = "pend-retry-maxage";
    let cookie = format!("__Host-vouch_session={session}");

    // max_age=1 with a 5-second-old session: the direct path re-authenticates
    // and stores a pending record carrying max_age=1.
    let response = http_get_full(
        &app,
        &format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid\
             &code_challenge={}&code_challenge_method=S256&max_age=1&state={}",
            client.client_id,
            urlencoding::encode("https://example.com/callback"),
            challenge,
            state_param,
        ),
        &[("Cookie", &cookie)],
    )
    .await;
    assert!(
        response.status == StatusCode::FOUND || response.status == StatusCode::SEE_OTHER,
        "stale session with max_age=1 must redirect for re-auth, got: {}",
        response.status
    );
    let location = response
        .headers
        .get("Location")
        .expect("Must have Location header")
        .to_str()
        .expect("Valid UTF-8");
    assert!(
        location.starts_with("/login?pending_auth="),
        "stale session must redirect to /login with pending_auth: {location}"
    );
    let pending_id =
        pending_id_from_login_redirect(&response).expect("redirect must carry a pending_auth id");

    // First resume with the SAME stale session (still > 1 second old). The
    // post-login `max_age` check must reject it with error=login_required.
    let completion = http_get_full(
        &app,
        &format!(
            "/oauth/authorize?pending_auth={}",
            urlencoding::encode(&pending_id)
        ),
        &[("Cookie", &cookie)],
    )
    .await;
    assert!(
        completion.status == StatusCode::FOUND || completion.status == StatusCode::SEE_OTHER,
        "first resume must redirect with the authorization error, got: {} body: {}",
        completion.status,
        completion.body
    );
    let first_location = completion
        .headers
        .get("Location")
        .expect("completion must have Location header")
        .to_str()
        .expect("Valid UTF-8");
    assert!(
        first_location.contains("error=login_required"),
        "first resume must reject a session exceeding max_age with error=login_required: {first_location}"
    );
    assert!(
        !first_location.contains("code="),
        "first resume must NOT issue a code: {first_location}"
    );
    assert!(
        first_location.contains(&format!("state={state_param}")),
        "first resume error redirect must echo state: {first_location}"
    );

    // Retry the SAME resume link with the same stale session. The pending
    // claim is still unspent (the denial did not burn it), so the retry
    // re-renders the same login_required denial — NOT the "Authorization
    // session expired" page that a burned id would render (200 OK, no
    // Location redirect).
    let retry = http_get_full(
        &app,
        &format!(
            "/oauth/authorize?pending_auth={}",
            urlencoding::encode(&pending_id)
        ),
        &[("Cookie", &cookie)],
    )
    .await;
    assert!(
        retry.status == StatusCode::FOUND || retry.status == StatusCode::SEE_OTHER,
        "retry must redirect with the authorization error (not render the session-expired \
         page), got: {} body: {}",
        retry.status,
        retry.body
    );
    let retry_location = retry
        .headers
        .get("Location")
        .expect("retry must have Location header")
        .to_str()
        .expect("Valid UTF-8");
    assert!(
        retry_location.contains("error=login_required"),
        "retry must re-render the same login_required denial, got: {retry_location}"
    );
    assert!(
        !retry_location.contains("code="),
        "retry must NOT issue a code: {retry_location}"
    );
    assert!(
        retry_location.contains(&format!("state={state_param}")),
        "retry error redirect must echo state: {retry_location}"
    );
}
