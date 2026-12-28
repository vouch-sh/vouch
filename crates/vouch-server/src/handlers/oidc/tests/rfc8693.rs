// SPDX-License-Identifier: Apache-2.0 OR MIT
//! RFC 8693 — Token Exchange tests.

use super::helpers::*;
use crate::crypto;
use crate::db::documents::oauth::TokenExchangeDoc;
use crate::db::{self, AuditEventFilter, CreateAuthenticatorParams};
use crate::services::policy::events;
use crate::test_utils::{self, TestSessionSpec};
use aws_lc_rs::signature::EcdsaKeyPair;
use base64::Engine;

#[tokio::test]
async fn test_token_exchange_requires_grant_type() {
    // RFC 8693 Section 2.1: grant_type is required
    let (app, _state) = test_app().await;

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        "grant_type=invalid&subject_token=test",
        &[],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(error["error"], "unsupported_grant_type");
}

#[tokio::test]
async fn test_token_exchange_valid_token_types() {
    // RFC 8693 Section 2.1: All valid subject_token_type URNs should be accepted
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "exchange-types@example.com").await;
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
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client.basic_auth_header();

    let valid_types = [
        "urn:ietf:params:oauth:token-type:access_token",
        "urn:ietf:params:oauth:token-type:id_token",
        "urn:ietf:params:oauth:token-type:jwt",
    ];

    for token_type in valid_types {
        let (status, body) = http_post_form(
            &app,
            "/oauth/token",
            &format!(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={}&subject_token_type={}",
                token, token_type
            ),
            &[("Authorization", &auth_header)],
        )
        .await;

        assert_eq!(
            status,
            StatusCode::OK,
            "Token type {} should be accepted, got: {}",
            token_type,
            body
        );
        let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert!(
            response.get("access_token").is_some(),
            "Response for {} should contain access_token",
            token_type
        );
    }
}

#[tokio::test]
async fn test_token_exchange_invalid_subject_token() {
    // RFC 8693 §2.2.2: "If the request itself is not valid or if either the
    // 'subject_token' or 'actor_token' are invalid for any reason, or are
    // unacceptable based on policy, the authorization server MUST construct
    // an error response, as specified in Section 5.2 of [RFC6749]. The value
    // of the 'error' parameter MUST be the 'invalid_request' error code."
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "exchange-invalid@example.com").await;
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token=invalid&subject_token_type=urn:ietf:params:oauth:token-type:access_token",
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(error["error"], "invalid_request");
}

#[tokio::test]
async fn test_token_exchange_successful() {
    // RFC 8693: Successful token exchange
    let (app, state) = test_app().await;

    // Create a valid subject token and client for authentication
    let user = create_test_user(&state.store, "exchange@example.com").await;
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
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={}&subject_token_type=urn:ietf:params:oauth:token-type:access_token",
            token
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert!(
        response.get("access_token").is_some(),
        "Should return access_token"
    );
    assert!(
        response.get("issued_token_type").is_some(),
        "Should return issued_token_type"
    );
    assert!(
        response.get("token_type").is_some(),
        "Should return token_type"
    );
    assert!(
        response.get("expires_in").is_some(),
        "Should return expires_in"
    );

    // The exchange writes a token_exchange audit event for the subject user.
    let events = state
        .audit
        .query_events(&AuditEventFilter {
            event_types: Some(vec!["token_exchange".to_string()]),
            ..Default::default()
        })
        .await
        .expect("query audit events");
    assert_eq!(events.len(), 1, "one exchange -> one audit event");
    assert_eq!(events[0].user_id.as_deref(), Some(user.id.as_str()));
    let data: serde_json::Value = serde_json::from_str(&events[0].data).expect("event data JSON");
    assert_eq!(data["event_type"], "token_issued");
    assert_eq!(data["client_id"], client.client_id);
    assert_eq!(
        data["issued_token_type"],
        "urn:ietf:params:oauth:token-type:access_token"
    );
}

/// The exchange's audit row records the request's client address, and the
/// policy history built from that row carries it as `input.ip`, so a
/// temporal policy over exchange events can compare addresses. The row used
/// to carry none, which projected every exchange as `ip: ""`.
#[tokio::test]
async fn test_token_exchange_policy_history_carries_client_ip() {
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "exchange-ip@example.com").await;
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
    let client = create_test_oauth_client(&state.store, &user.id).await;

    // `http_post_form` connects from 127.0.0.1 (injected `ConnectInfo`).
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[
            ("Authorization", &client.basic_auth_header()),
            ("User-Agent", "exchange-test-agent"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let events = state
        .audit
        .query_events(&AuditEventFilter {
            event_types: Some(vec!["token_exchange".to_string()]),
            ..Default::default()
        })
        .await
        .expect("query audit events");
    assert_eq!(events.len(), 1, "one exchange -> one audit event");
    let row = events.first().expect("one audit event");
    let data: serde_json::Value = serde_json::from_str(&row.data).expect("event data JSON");
    assert_eq!(data["client_ip"], "127.0.0.1", "{data}");
    assert_eq!(data["user_agent"], "exchange-test-agent", "{data}");

    let event =
        events::history_event(row, "org-1", 0).expect("an exchange row maps to a history event");
    assert_eq!(
        event.field("input", "ip"),
        Some(&dogwood_language::Value::String("127.0.0.1".to_string())),
        "the exchange's policy input must carry the request's client IP"
    );
}

#[tokio::test]
async fn test_token_exchange_scope_downgrade() {
    // RFC 8693 Section 2.2: Can reduce scope, not expand
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "exchange-scope@example.com").await;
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
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client.basic_auth_header();

    // Request a subset of scopes
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={}&subject_token_type=urn:ietf:params:oauth:token-type:access_token&scope=openid",
            token
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let scope = response.get("scope").and_then(|s| s.as_str()).unwrap_or("");
    // Should only have requested scope (openid) not full scope
    assert!(scope.contains("openid") || scope.is_empty());
}

#[tokio::test]
async fn test_token_exchange_uses_subject_scope() {
    // RFC 8693: Token exchange should respect subject token's scope
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "exchange-scope2@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    // Issue token with only "openid" scope
    let (access_token, _id_token) =
        issue_oauth_access_token_with_scope(&app, &state, &user, &auth_id, &client, "openid").await;

    let auth_header = client.basic_auth_header();

    // Exchange and request "openid email" — should only get "openid" (intersection)
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={}&subject_token_type=urn:ietf:params:oauth:token-type:access_token&scope=openid email",
            access_token
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let scope = response.get("scope").and_then(|s| s.as_str()).unwrap_or("");
    assert_eq!(
        scope, "openid",
        "Exchange should intersect with subject token's scope"
    );
}

#[tokio::test]
async fn test_rfc8693_missing_subject_token() {
    // RFC 8693 Section 2.1: Missing subject_token returns invalid_request.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "exchange-missing-subject@example.com").await;
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token_type=urn:ietf:params:oauth:token-type:access_token",
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    // RFC 6749 §5.2: invalid_request covers a request "missing a required
    // parameter". Pairing subject_token with subject_token_type is what makes
    // this reachable — an absent token used to reach the decoder as an empty
    // string and be reported as an invalid token instead.
    assert_eq!(
        error["error"], "invalid_request",
        "Missing subject_token should be rejected as invalid_request, got: {}",
        error["error"]
    );
}

#[tokio::test]
async fn test_rfc8693_missing_subject_token_type() {
    // RFC 8693 Section 2.1: Missing subject_token_type returns invalid_request.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "exchange-missing-type@example.com").await;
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
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={}",
            token
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(
        error["error"], "invalid_request",
        "Missing subject_token_type should be rejected"
    );
}

#[tokio::test]
async fn test_rfc8693_issued_token_type_in_response() {
    // RFC 8693 Section 2.2: Response must include issued_token_type.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "exchange-issued-type@example.com").await;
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
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={}&subject_token_type=urn:ietf:params:oauth:token-type:access_token",
            token
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");

    let issued_type = response["issued_token_type"]
        .as_str()
        .expect("issued_token_type must be present");
    assert!(
        issued_type.starts_with("urn:ietf:params:oauth:token-type:"),
        "issued_token_type must be a valid URN: {}",
        issued_type
    );
}

#[tokio::test]
async fn test_rfc8693_unsupported_requested_token_type() {
    // RFC 8693 Section 2.1: Unsupported requested_token_type returns error.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "exchange-bad-type@example.com").await;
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
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={}&subject_token_type=urn:ietf:params:oauth:token-type:access_token&requested_token_type=urn:invalid:type",
            token
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(
        error["error"], "invalid_request",
        "Unsupported requested_token_type should be rejected"
    );
}

#[tokio::test]
async fn test_rfc8693_delegation_depth_limit() {
    // RFC 8693 / Vouch: Exceeding max delegation depth (5) must be rejected.
    // We test this by performing a chain of token exchanges with actor tokens.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "delegation-depth@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client.basic_auth_header();

    // Get initial OAuth access token
    let (mut subject_token, _) =
        issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    // Create a series of actor tokens (another user)
    let _actor_user = create_test_user(&state.store, "actor@example.com").await;

    // Chain exchanges with actor tokens to build delegation depth.
    // MAX_DELEGATION_DEPTH is 5, so after 5 successful exchanges with actor tokens,
    // the 6th should fail.
    let mut depth = 0;
    let mut failed = false;

    for i in 0..7 {
        // Create a unique actor user for each iteration to avoid session hash collisions
        let actor_email = format!("actor-{}@example.com", i);
        let iter_actor = create_test_user(&state.store, &actor_email).await;
        let iter_actor_auth = create_test_authenticator(&state.store, &iter_actor.id).await;
        let actor_token = create_test_session_with(
            &state,
            TestSessionSpec {
                user_id: &iter_actor.id,
                email: &iter_actor.email,
                auth_id: Some(&iter_actor_auth),
                ..Default::default()
            },
        )
        .await;

        let (status, body) = http_post_form(
            &app,
            "/oauth/token",
            &format!(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={}&subject_token_type=urn:ietf:params:oauth:token-type:access_token&actor_token={}&actor_token_type=urn:ietf:params:oauth:token-type:access_token",
                subject_token, actor_token
            ),
            &[("Authorization", &auth_header)],
        )
        .await;

        if status != StatusCode::OK {
            depth = i;
            failed = true;
            let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
            assert_eq!(
                error["error"], "invalid_request",
                "Delegation depth exceeded should return invalid_request"
            );
            break;
        }

        let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        subject_token = response["access_token"]
            .as_str()
            .expect("access_token present")
            .to_string();
    }

    assert!(
        failed,
        "Delegation chain should be rejected at some point (max depth is 5), got to depth {}",
        depth
    );
}

#[tokio::test]
async fn test_rfc8693_client_auth_required_for_exchange() {
    // RFC 8693: Token exchange requires client authentication.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "exchange-noauth@example.com").await;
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

    // Try token exchange without any client authentication
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={}&subject_token_type=urn:ietf:params:oauth:token-type:access_token",
            token
        ),
        &[],
    )
    .await;

    assert!(
        status == StatusCode::BAD_REQUEST || status == StatusCode::UNAUTHORIZED,
        "Token exchange without client auth should fail, got: {}",
        status
    );
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(
        error["error"], "invalid_client",
        "Token exchange without client auth should return invalid_client"
    );
}

#[tokio::test]
async fn test_rfc8693_issued_token_type_in_exchange_response() {
    // RFC 8693 Section 2.2: Response MUST include issued_token_type.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "exchange-type@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (access_token, _) = issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let auth_header = client.basic_auth_header();
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={access_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(status, StatusCode::OK, "Exchange should succeed: {body}");
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert!(
        response.get("issued_token_type").is_some(),
        "Response must include issued_token_type (RFC 8693 Section 2.2)"
    );
    let issued_type = response["issued_token_type"].as_str().unwrap();
    assert!(
        issued_type.starts_with("urn:ietf:params:oauth:token-type:"),
        "issued_token_type should be a valid URN, got: {issued_type}"
    );
}

#[tokio::test]
async fn test_rfc8693_unsupported_requested_token_type_rejected() {
    // RFC 8693 Section 2.1: Unsupported requested_token_type returns error.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "exchange-unsupported@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (access_token, _) = issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let auth_header = client.basic_auth_header();
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={access_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &requested_token_type=urn:ietf:params:oauth:token-type:saml2"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "Unsupported requested_token_type should fail: {body}"
    );
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(error["error"], "invalid_request");
}

#[tokio::test]
async fn test_rfc8693_requested_token_type_jwt_rejected() {
    // RFC 8693 Section 2.1: `jwt` is accepted as a subject_token_type but is
    // not a type this server issues, so requesting it is rejected rather than
    // silently substituted with an access token (Section 2.2.1 requires
    // `issued_token_type` to name what was actually issued).
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "exchange-jwt-requested@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (access_token, _) = issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let auth_header = client.basic_auth_header();
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={access_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &requested_token_type=urn:ietf:params:oauth:token-type:jwt"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "requested_token_type=jwt should be rejected: {body}"
    );
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(error["error"], "invalid_request");
    assert!(
        error["error_description"]
            .as_str()
            .is_some_and(|d| d.contains("Unsupported requested_token_type")),
        "description should name the parameter: {body}"
    );
}

#[tokio::test]
async fn test_rfc8693_resource_must_be_absolute_uri_without_fragment() {
    // RFC 8693 §2.1: "The value of the 'resource' parameter MUST be an
    // absolute URI, as specified by Section 4.3 of [RFC3986], that MAY
    // include a query component and MUST NOT include a fragment component."
    // RFC 8693 §2.2.2: "If the authorization server is unwilling or unable to
    // issue a token for any target service indicated by the 'resource' or
    // 'audience' parameters, the 'invalid_target' error code SHOULD be used
    // in the error response."
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "exchange-resource-uri@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (access_token, _) = issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;
    let auth_header = client.basic_auth_header();

    for invalid_resource in [
        // Relative reference: not an absolute URI.
        "not-a-valid-uri",
        // Fragment component.
        "https://api.example.com/v1#frag",
    ] {
        let (status, body) = http_post_form(
            &app,
            "/oauth/token",
            &format!(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
                 &subject_token={access_token}\
                 &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
                 &resource={}",
                urlencoding::encode(invalid_resource)
            ),
            &[("Authorization", &auth_header)],
        )
        .await;

        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "resource={invalid_resource} must be rejected: {body}"
        );
        let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert_eq!(
            error["error"], "invalid_target",
            "resource={invalid_resource} must report invalid_target: {body}"
        );
    }

    // A query component is explicitly allowed ("MAY include a query
    // component"), so this exchange must succeed.
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={access_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &resource={}",
            urlencoding::encode("https://api.example.com/v1?tenant=acme")
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "resource with a query component must be accepted: {body}"
    );
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert!(
        response.get("access_token").is_some(),
        "exchange must issue a token: {body}"
    );
}

#[tokio::test]
async fn test_rfc8693_actor_token_delegation_chain() {
    // RFC 8693 Section 2.1: Token exchange with actor token produces nested `act` claims.
    let (app, state) = test_app().await;

    // Create grantor (subject) user
    let grantor = create_test_user(&state.store, "grantor@example.com").await;
    let grantor_auth = create_test_authenticator(&state.store, &grantor.id).await;
    let client = create_test_oauth_client(&state.store, &grantor.id).await;

    // Create grantee (actor) user
    let grantee = create_test_user(&state.store, "grantee@example.com").await;
    let grantee_auth = create_test_authenticator(&state.store, &grantee.id).await;

    // Get tokens for both users
    let (grantor_token, _) =
        issue_oauth_access_token(&app, &state, &grantor, &grantor_auth, &client).await;
    let (grantee_token, _) =
        issue_oauth_access_token(&app, &state, &grantee, &grantee_auth, &client).await;

    let auth_header = client.basic_auth_header();

    // Perform token exchange with actor token
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={grantor_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &actor_token={grantee_token}\
             &actor_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "Token exchange with actor should succeed: {body}"
    );
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let exchanged_token = response["access_token"]
        .as_str()
        .expect("access_token present");

    // Decode the exchanged token and verify `act` claim
    let claims = decode_jwt_payload(exchanged_token);
    assert!(
        claims.get("act").is_some(),
        "Exchanged token should have 'act' claim for delegation chain"
    );
    let act = &claims["act"];
    assert!(
        act.get("sub").is_some(),
        "act claim should contain sub field"
    );
    assert_eq!(
        act["sub"], "grantee@example.com",
        "act.sub should be the grantee email"
    );
}

#[tokio::test]
async fn test_rfc8693_delegated_exchange_records_actor_user_id() {
    // A delegated exchange (actor_token present) must record the actor's
    // user id on the token_exchange audit row, so delegation is attributable
    // to the acting party, not just visible in the issued JWT's `act` claim.
    // The insert is best-effort in production (failures only log a warning);
    // against the test store it always lands.
    let (app, state) = test_app().await;

    let grantor = create_test_user(&state.store, "audit-actor-grantor@example.com").await;
    let grantor_auth = create_test_authenticator(&state.store, &grantor.id).await;
    let client = create_test_oauth_client(&state.store, &grantor.id).await;

    let grantee = create_test_user(&state.store, "audit-actor-grantee@example.com").await;
    let grantee_auth = create_test_authenticator(&state.store, &grantee.id).await;

    let (grantor_token, _) =
        issue_oauth_access_token(&app, &state, &grantor, &grantor_auth, &client).await;
    let (grantee_token, _) =
        issue_oauth_access_token(&app, &state, &grantee, &grantee_auth, &client).await;

    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={grantor_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &actor_token={grantee_token}\
             &actor_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "delegated exchange should succeed: {body}"
    );

    let row = state
        .store
        .find_one::<TokenExchangeDoc>("actor_user_id", &grantee.id)
        .await
        .expect("query token_exchange by actor_user_id")
        .expect("delegated exchange row must record actor_user_id");
    assert_eq!(
        row.data.subject_user_id, grantor.id,
        "audit row must pair the actor with the delegating subject"
    );
    assert_eq!(row.data.actor_user_id.as_deref(), Some(grantee.id.as_str()));
}

#[tokio::test]
async fn test_rfc8693_token_lifetime_capped_by_subject() {
    // RFC 8693 Section 2.2: Exchanged token lifetime should not exceed
    // the remaining lifetime of the subject token.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "exchange-lifetime@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (access_token, _) = issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={access_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(status, StatusCode::OK, "Exchange should succeed: {body}");
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let expires_in = response["expires_in"].as_u64().expect("expires_in present");

    // Decode the subject token to check its remaining lifetime
    let subject_claims = decode_jwt_payload(&access_token);
    let subject_exp = subject_claims["exp"].as_i64().expect("subject exp");
    let now = jiff::Timestamp::now().as_second();
    let subject_remaining = subject_exp.saturating_sub(now);

    // The exchanged token's lifetime should not exceed the subject token's remaining TTL
    assert!(
        expires_in <= u64::try_from(subject_remaining).unwrap_or(0) + 5, // +5s tolerance for test timing
        "Exchanged token lifetime ({expires_in}s) should not exceed subject remaining ({subject_remaining}s)"
    );
}

/// RFC 8693 §2.2.1: `expires_in` "is the lifetime in seconds of the access
/// token" — it describes the token it accompanies. The server's own design
/// (the `expires_in = min(session_hours*3600, subject_remaining)` cap in
/// `exchange_token`, mirrored by the ID-token branch's `.valid_for_seconds`)
/// commits to bounding the *issued* token by the subject token's remaining
/// TTL. The access-token branch must do the same: the issued JWT `exp`, the
/// `sessions.expires_at` row, and the `token_exchange` audit row's
/// `expires_at` must all carry the capped lifetime, not the uncapped
/// `session_hours` one.
///
/// Forges a subject token with `exp = now + 60s` and a matching session row,
/// performs an exchange, and asserts the issued token's decoded `exp`, the
/// `sessions` row's `expires_at`, and the `token_exchange` audit row's
/// `expires_at` all agree on the capped lifetime (~60s) rather than the full
/// `session_hours` (28800s) lifetime.
#[tokio::test]
async fn test_rfc8693_access_token_exp_not_capped_by_subject_ttl() {
    use crate::db::documents::oauth::TokenExchangeDoc;

    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "exchange-cap-exp@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    // Mint a full-lifetime token, then re-sign it as a short-lived subject
    // token (exp = now + 60s) with its own matching session row. This is the
    // shape that makes the subject-TTL cap bind: the subject token's
    // remaining TTL is far below `session_hours * 3600` (28800s).
    let base = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            ..Default::default()
        },
    )
    .await;
    let subject_token =
        forge_short_lived_access_token(&state, &user.id, &user.email, Some(&auth_id), &base, 60)
            .await;

    let auth_header = client.basic_auth_header();
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={subject_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(status, StatusCode::OK, "Exchange should succeed: {body}");
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let issued_token = response["access_token"]
        .as_str()
        .expect("access_token present");
    let reported_expires_in = response["expires_in"].as_u64().expect("expires_in present");

    // (1) The reported `expires_in` must reflect the capped lifetime (~60s),
    //     not the full session_hours (28800s).
    assert!(
        reported_expires_in <= 65,
        "reported expires_in ({reported_expires_in}s) should be capped by the \
         subject token's remaining TTL (~60s), not the full session_hours"
    );

    // (2) The issued access token's actual JWT `exp` claim must agree with
    //     the reported `expires_in` (within test timing slack). Before the
    //     fix this was 28800s while the response reported ~60s.
    let issued_claims = decode_jwt_payload(issued_token);
    let issued_exp = issued_claims["exp"].as_i64().expect("issued exp present");
    let issued_iat = issued_claims["iat"].as_i64().expect("issued iat present");
    let issued_lifetime = issued_exp.saturating_sub(issued_iat);
    assert!(
        issued_lifetime <= 65,
        "issued access token exp ({issued_lifetime}s remaining from iat) should \
         be capped by subject remaining (~60s), not the full session_hours \
         lifetime (28800s)"
    );
    assert_eq!(
        issued_lifetime,
        i64::try_from(reported_expires_in).expect("expires_in fits in i64"),
        "the issued token's actual lifetime ({issued_lifetime}s) must equal the \
         `expires_in` value reported to the client ({reported_expires_in}s)"
    );

    // (3) The issued token must not outlive its subject in absolute terms.
    //     The cap and the mint read one instant — the request's arrival — so
    //     `exp_issued = arrival + min(session, subject_exp - arrival)` is at
    //     or before `subject_exp`. Read from two clocks, the mint's later
    //     stamp pushed `exp_issued` past `subject_exp` by the gap between
    //     them, which the lifetime checks above cannot see: both the issued
    //     `iat` and `exp` shift together.
    let subject_exp = decode_jwt_payload(&subject_token)["exp"]
        .as_i64()
        .expect("subject exp present");
    assert!(
        issued_exp <= subject_exp,
        "issued token exp ({issued_exp}) must not be later than the subject \
         token's exp ({subject_exp}); an exchanged token may never outlive \
         the token it was derived from"
    );

    // (4) The `sessions` row's `expires_at` must match the issued token's
    //     `exp` claim — the two records must not disagree for the same token.
    let issued_hash = crypto::hash_token(issued_token);
    let session = state
        .session_cache
        .get_session_by_token_hash(&state.store, &issued_hash, test_arrival())
        .await
        .expect("session lookup")
        .expect("issued access token must be persisted as a session");
    assert_eq!(
        session.expires_at.as_second(),
        issued_exp,
        "sessions.expires_at ({}) must equal the issued token's JWT exp ({issued_exp})",
        session.expires_at.as_second()
    );

    // (5) The `token_exchange` audit row's `expires_at` must agree with the
    //     issued token's actual `exp` — the audit row and the `sessions` row
    //     must record the same lifetime for one token. `issued_token_hash`
    //     is not indexed, so look the row up by the indexed subject_user_id
    //     and filter for the matching issued token hash.
    let audit_rows = state
        .store
        .find_all::<TokenExchangeDoc>("subject_user_id", &user.id)
        .await
        .expect("query token_exchange by subject_user_id");
    let audit_row = audit_rows
        .into_iter()
        .find(|d| d.data.issued_token_hash == issued_hash)
        .expect("a token_exchange audit row for the issued token must exist");
    assert_eq!(
        audit_row.data.expires_at.as_second(),
        issued_exp,
        "token_exchange audit row expires_at ({}) must equal the issued \
         token's JWT exp ({issued_exp}) — the audit row and the sessions row \
         must agree on one token's lifetime",
        audit_row.data.expires_at.as_second()
    );
}

#[tokio::test]
async fn test_rfc8693_self_delegation_rejected() {
    // Self-delegation (actor == subject) must be rejected to prevent
    // unlimited session generation from a single authentication.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "self-delegate@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    // Issue a token for the same user
    let (user_token, _) = issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let auth_header = client.basic_auth_header();

    // Use the same user's token as both subject and actor
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={user_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &actor_token={user_token}\
             &actor_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "Self-delegation should be rejected: {body}"
    );
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(error["error"], "invalid_request");
    assert!(
        error["error_description"]
            .as_str()
            .is_some_and(|d| d.contains("Self-delegation")),
        "Error should mention self-delegation, got: {body}"
    );
}

/// Delegate a subject in `a.example` to an actor in `actor_domain` and return
/// the token-endpoint response.
async fn delegation_across_orgs(actor_domain: &str) -> (StatusCode, String) {
    let (app, state) = test_app().await;
    let org_a = test_utils::create_test_org(&state.store, "a.example").await;
    let org_b = if actor_domain == "a.example" {
        org_a.clone()
    } else {
        test_utils::create_test_org(&state.store, actor_domain).await
    };
    let subject =
        test_utils::create_test_user_in_org(&state.store, "subject@a.example", &org_a.id, false)
            .await;
    let actor_email = format!("actor@{actor_domain}");
    let actor =
        test_utils::create_test_user_in_org(&state.store, &actor_email, &org_b.id, false).await;
    let subject_auth = create_test_authenticator(&state.store, &subject.id).await;
    let actor_auth = create_test_authenticator(&state.store, &actor.id).await;
    let client = create_test_oauth_client(&state.store, &subject.id).await;
    let (subject_token, _) =
        issue_oauth_access_token(&app, &state, &subject, &subject_auth, &client).await;
    let (actor_token, _) =
        issue_oauth_access_token(&app, &state, &actor, &actor_auth, &client).await;
    http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={subject_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &actor_token={actor_token}\
             &actor_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &client.basic_auth_header())],
    )
    .await
}

#[tokio::test]
async fn test_rfc8693_same_org_delegation_succeeds() {
    // Positive control for the cross-org check below.
    let (status, body) = delegation_across_orgs("a.example").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let claims = decode_jwt_payload(v["access_token"].as_str().expect("access_token"));
    assert_eq!(claims["act"]["sub"], "actor@a.example");
}

// RFC 8693 §2.2.2: "If ... the "subject_token" or "actor_token" are invalid
// for any reason, or are unacceptable based on policy, the authorization
// server MUST construct an error response ... The value of the "error"
// parameter MUST be the "invalid_request" error code." Vouch's policy keeps
// delegation inside one organization (#1617).
#[tokio::test]
async fn test_rfc8693_cross_org_delegation_rejected() {
    let (status, body) = delegation_across_orgs("b.example").await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "cross-org actor accepted: {body}"
    );
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(error["error"], "invalid_request");
    assert!(
        error["error_description"]
            .as_str()
            .is_some_and(|d| d.contains("same organization")),
        "Error should name the organization boundary, got: {body}"
    );
}

#[tokio::test]
async fn test_rfc8693_org_actor_for_orgless_subject_rejected() {
    // A user with no org pairs only with another user with no org (#1617).
    let (app, state) = test_app().await;
    let org = test_utils::create_test_org(&state.store, "a.example").await;
    let subject = create_test_user(&state.store, "orgless@example.com").await;
    assert!(subject.org_id.is_none(), "fixture must have no org");
    let actor =
        test_utils::create_test_user_in_org(&state.store, "actor@a.example", &org.id, false).await;
    let subject_auth = create_test_authenticator(&state.store, &subject.id).await;
    let actor_auth = create_test_authenticator(&state.store, &actor.id).await;
    let client = create_test_oauth_client(&state.store, &subject.id).await;
    let (subject_token, _) =
        issue_oauth_access_token(&app, &state, &subject, &subject_auth, &client).await;
    let (actor_token, _) =
        issue_oauth_access_token(&app, &state, &actor, &actor_auth, &client).await;
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={subject_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &actor_token={actor_token}\
             &actor_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &client.basic_auth_header())],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(error["error"], "invalid_request");
}

#[tokio::test]
async fn test_rfc8693_invalid_actor_token_type() {
    // RFC 8693: Invalid actor_token_type should be rejected.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "exchange-bad-actor-type@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (access_token, _) = issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let auth_header = client.basic_auth_header();
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={access_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &actor_token=some-token\
             &actor_token_type=urn:ietf:params:oauth:token-type:saml2"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert!(
        status == StatusCode::BAD_REQUEST || status == StatusCode::UNAUTHORIZED,
        "Invalid actor_token_type should be rejected, got {status}: {body}"
    );
}

#[tokio::test]
async fn test_rfc8693_actor_token_type_without_actor_token_rejected() {
    // RFC 8693 §2.1: actor_token_type "is REQUIRED when the `actor_token`
    // parameter is present in the request but MUST NOT be included otherwise."
    // That MUST NOT binds the client, so rejecting is our choice — taken so a
    // client that mislabels its request learns about it instead of receiving a
    // token with the parameter silently dropped.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "exchange-lone-actor-type@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (access_token, _) = issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let auth_header = client.basic_auth_header();
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={access_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &actor_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(error["error"], "invalid_request", "{body}");
}

#[tokio::test]
async fn test_rfc8693_actor_token_without_actor_token_type_rejected() {
    // RFC 8693 §2.1: actor_token_type is REQUIRED when actor_token is present.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "exchange-untyped-actor@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;

    let (access_token, _) = issue_oauth_access_token(&app, &state, &user, &auth_id, &client).await;

    let auth_header = client.basic_auth_header();
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={access_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &actor_token=some-token"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(error["error"], "invalid_request", "{body}");
}

#[tokio::test]
async fn test_rfc8693_deactivated_subject_user_rejected() {
    // GH#275: Deactivated user cannot exchange tokens.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "deactivated-exchange@example.com").await;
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
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client.basic_auth_header();

    // Deactivate the user after creating the session
    db::update_user_active_status(&state.store, &user.id, false)
        .await
        .expect("deactivate user");

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    // RFC 8693 §2.2.2: a subject token "unacceptable based on policy"
    // (deactivated user) MUST yield the invalid_request error code.
    assert_eq!(error["error"], "invalid_request");
}

// ========================================================================
// requested_token_type = id_token (Workload Identity Federation)
//
// When the client asks for an ID token, the server mints a clean OIDC ID
// token (ES256) instead of an RFC 9068 access token. This is the assertion
// used by `vouch credential anthropic|openai|k8s`. The ID token is never
// persisted as a session and carries only the standard OIDC claim set.
// ========================================================================

const ID_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:id_token";

#[tokio::test]
async fn test_rfc8693_id_token_request_returns_clean_id_token() {
    // requested_token_type=id_token mints an OIDC ID token whose claims match
    // the subject user, and reports the ID-token issued type with a Bearer
    // token_type (ID tokens are not sender-constrained).
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "wif-basic@example.com").await;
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
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &requested_token_type={ID_TOKEN_TYPE}"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "ID token exchange should succeed: {body}"
    );
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");

    assert_eq!(
        response["issued_token_type"], ID_TOKEN_TYPE,
        "issued_token_type must report id_token"
    );
    // RFC 8693 §2.2.1: "If the issued token is not an access token or usable
    // as an access token, then the "token_type" value "N_A" is used to
    // indicate that an OAuth 2.0 "token_type" identifier is not applicable in
    // that context." The exchanged ID token is a federation assertion, not a
    // credential the client presents to this server.
    assert_eq!(
        response["token_type"], "N_A",
        "an exchanged ID token is not usable as an access token"
    );

    let id_token = response["access_token"]
        .as_str()
        .expect("access_token present");
    let claims = decode_jwt_payload(id_token);

    assert_eq!(
        claims["iss"], "https://test.example.com",
        "issuer is the Vouch base URL"
    );
    assert_eq!(claims["sub"], "wif-basic@example.com");
    assert_eq!(claims["email"], "wif-basic@example.com");
    assert_eq!(claims["email_verified"], true);
    assert_eq!(claims["hardware_verified"], true);
    assert!(
        claims["jti"].as_str().is_some_and(|j| !j.is_empty()),
        "ID token must carry a jti for replay prevention"
    );

    // The ID-token exchange writes a token_exchange audit event too.
    let events = state
        .audit
        .query_events(&AuditEventFilter {
            event_types: Some(vec!["token_exchange".to_string()]),
            ..Default::default()
        })
        .await
        .expect("query audit events");
    assert_eq!(events.len(), 1, "one exchange -> one audit event");
    let data: serde_json::Value = serde_json::from_str(&events[0].data).expect("event data JSON");
    assert_eq!(data["issued_token_type"], ID_TOKEN_TYPE);
    assert!(
        data["scope"].is_null(),
        "ID tokens do not carry OAuth scope"
    );
}

// ========================================================================
// CLI grant_types contract — end-to-end through `/oauth/register`
//
// `vouch credential openai|anthropic` authenticate as the CLI's single FAPI
// client and send `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`
// to mint a Vouch-issued ID-token assertion. Since commit 45b8de2d the server
// enforces RFC 6749 §5.2 `unauthorized_client` in `handle_token_exchange_grant`
// via `OAuthClient::is_authorized_for_grant`, which reads the stored
// `grant_types` at request time — so a CLI client whose registration omits
// `token-exchange` (the pre-fix `[device_code, fido2-assertion]` vector) is
// rejected. The CLI registration (`vouch-cli/src/fapi/registration.rs`) now
// declares `token-exchange`; these tests drive the real `/oauth/register` with
// the CLI's exact `grant_types` vector — pre-fix and post-fix shapes — then
// run the WIF token-exchange the CLI performs, exercising the full
// registration → storage → gate → exchange pipeline.
// ========================================================================

/// Register a CLI-shape FAPI client via the real `/oauth/register` endpoint
/// (open registration), mirroring `vouch-cli/src/fapi/registration.rs`.
///
/// Returns the server-assigned `client_id` paired with the ES256 signing key
/// (pkcs8 bytes) whose public JWK was registered inline, so the caller can
/// build `private_key_jwt` client assertions for `/oauth/token`.
///
/// `dpop_bound_access_tokens` is set `false` (the CLI sets it `true`) to
/// isolate the `grant_types` gate — the contract the CLI depends on — from
/// FAPI sender-constraint enforcement (DPoP), which is independently pinned
/// in `rfc9449.rs`. The `grant_types` vector is the CLI's exact vector.
async fn register_cli_shape_client(app: &axum::Router, grant_types: &[&str]) -> (String, Vec<u8>) {
    let (pkcs8_bytes, jwk) = generate_es256_signing_key();
    let body = serde_json::json!({
        "token_endpoint_auth_method": "private_key_jwt",
        "grant_types": grant_types,
        "response_types": [],
        "dpop_bound_access_tokens": false,
        "jwks": { "keys": [jwk] },
        "client_name": "vouch-cli/test",
        "software_id": "vouch-cli",
        "vouch_platform": "linux",
    });
    let (status, resp) = http_post_json(app, "/oauth/register", &body.to_string(), &[]).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "CLI-shape registration must succeed for grant_types {grant_types:?}: {resp}"
    );
    let json: serde_json::Value = serde_json::from_str(&resp).expect("Valid JSON");
    let client_id = json["client_id"].as_str().expect("client_id").to_string();
    (client_id, pkcs8_bytes)
}

/// The CLI's pre-fix registration (`grant_types` without `token-exchange`) MUST
/// be rejected by the gate with `unauthorized_client` — pinning the
/// exact regression that broke WIF credential commands. This is the CLI's real
/// grant vector (`device_code` + `fido2-assertion`), driven through
/// `/oauth/register`, not the harness-minted default.
#[tokio::test]
async fn test_wif_token_exchange_rejected_when_cli_grant_vector_omits_token_exchange() {
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "wif-cli-grants-buggy@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let subject_token = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            ..Default::default()
        },
    )
    .await;

    let token_endpoint = format!("{}/oauth/token", state.config().base_url);

    // Pre-fix CLI shape: device_code + fido2-assertion, token-exchange OMITTED.
    let (client_id, pkcs8_bytes) = register_cli_shape_client(
        &app,
        &[
            "urn:ietf:params:oauth:grant-type:device_code",
            "urn:ietf:params:oauth:grant-type:fido2-assertion",
        ],
    )
    .await;

    let assertion = build_client_assertion(&client_id, &token_endpoint, &pkcs8_bytes, None);
    let body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
         &subject_token={subject_token}\
         &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
         &requested_token_type={ID_TOKEN_TYPE}\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={assertion}"
    );
    let (status, resp) = http_post_form(&app, "/oauth/token", &body, &[]).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "omitting token-exchange from the CLI grant vector must be rejected: {resp}"
    );
    let json: serde_json::Value = serde_json::from_str(&resp).expect("Valid JSON");
    assert_eq!(
        json["error"], "unauthorized_client",
        "the pre-fix CLI grant vector must yield unauthorized_client: {resp}"
    );
}

/// The CLI's post-fix registration (`grant_types` WITH `token-exchange`) MUST
/// allow the WIF token-exchange to succeed and mint a clean OIDC ID token —
/// proving the fix. The grant vector is the CLI's exact post-fix shape, driven
/// through `/oauth/register`, not the harness-minted default.
#[tokio::test]
async fn test_wif_token_exchange_succeeds_when_cli_grant_vector_includes_token_exchange() {
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "wif-cli-grants-fixed@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let subject_token = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            ..Default::default()
        },
    )
    .await;

    let token_endpoint = format!("{}/oauth/token", state.config().base_url);

    // Post-fix CLI shape: device_code + fido2-assertion + token-exchange.
    let (client_id, pkcs8_bytes) = register_cli_shape_client(
        &app,
        &[
            "urn:ietf:params:oauth:grant-type:device_code",
            "urn:ietf:params:oauth:grant-type:fido2-assertion",
            "urn:ietf:params:oauth:grant-type:token-exchange",
        ],
    )
    .await;

    let assertion = build_client_assertion(&client_id, &token_endpoint, &pkcs8_bytes, None);
    let body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
         &subject_token={subject_token}\
         &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
         &requested_token_type={ID_TOKEN_TYPE}\
         &client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\
         &client_assertion={assertion}"
    );
    let (status, resp) = http_post_form(&app, "/oauth/token", &body, &[]).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the post-fix CLI grant vector (with token-exchange) WIF exchange must succeed: {resp}"
    );
    let json: serde_json::Value = serde_json::from_str(&resp).expect("Valid JSON");
    assert_eq!(
        json["issued_token_type"], ID_TOKEN_TYPE,
        "the issued token must be an OIDC ID token (WIF assertion): {resp}"
    );
    let id_token = json["access_token"].as_str().expect("access_token present");
    let claims = decode_jwt_payload(id_token);
    assert_eq!(claims["sub"], "wif-cli-grants-fixed@example.com");
}

#[tokio::test]
async fn test_rfc8693_id_token_audience_routing() {
    // RFC 8707: the requested audience becomes the ID token's `aud` claim.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "wif-aud@example.com").await;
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
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &requested_token_type={ID_TOKEN_TYPE}\
             &audience=https://my-cluster.example.org"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "ID token exchange should succeed: {body}"
    );
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let id_token = response["access_token"]
        .as_str()
        .expect("access_token present");
    let claims = decode_jwt_payload(id_token);
    assert_eq!(
        claims["aud"], "https://my-cluster.example.org",
        "requested audience must become the aud claim"
    );
}

#[tokio::test]
async fn test_rfc8693_id_token_default_audience_is_issuer() {
    // With no audience requested, the ID token's `aud` falls back to the issuer.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "wif-default-aud@example.com").await;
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
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &requested_token_type={ID_TOKEN_TYPE}"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "ID token exchange should succeed: {body}"
    );
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let id_token = response["access_token"]
        .as_str()
        .expect("access_token present");
    let claims = decode_jwt_payload(id_token);
    assert_eq!(
        claims["aud"], "https://test.example.com",
        "aud defaults to the issuer when no audience is requested"
    );
}

#[tokio::test]
async fn test_rfc8693_id_token_lifetime_capped_at_default() {
    // The ID token lifetime is capped at the 600s federation ceiling even
    // though the subject token (an 8h session) has far more time remaining.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "wif-ttl@example.com").await;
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
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &requested_token_type={ID_TOKEN_TYPE}"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "ID token exchange should succeed: {body}"
    );
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(
        response["expires_in"].as_u64().expect("expires_in present"),
        600,
        "ID token lifetime is capped at the federation ceiling"
    );

    // The exp claim should agree with the reported expires_in (within slop).
    let id_token = response["access_token"]
        .as_str()
        .expect("access_token present");
    let claims = decode_jwt_payload(id_token);
    let exp = claims["exp"].as_i64().expect("exp present");
    let now = jiff::Timestamp::now().as_second();
    let remaining = exp.saturating_sub(now);
    assert!(
        (595..=605).contains(&remaining),
        "exp should be ~600s out, was {remaining}s"
    );
}

#[tokio::test]
async fn test_rfc8693_id_token_not_persisted_as_session() {
    // The minted ID token must not be stored as a session — it is a one-shot
    // federation assertion, never a replayable Vouch credential.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "wif-nosession@example.com").await;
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
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &requested_token_type={ID_TOKEN_TYPE}"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "ID token exchange should succeed: {body}"
    );
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let id_token = response["access_token"]
        .as_str()
        .expect("access_token present");

    let hash = crypto::hash_token(id_token);
    let session = state
        .session_cache
        .get_session_by_token_hash(&state.store, &hash, test_arrival())
        .await
        .expect("session lookup");
    assert!(
        session.is_none(),
        "ID token must not be persisted as a session"
    );
}

/// The exchanged ID token's signed `exp` claim must agree with the
/// `token_exchange` audit row's `expires_at`. Commit addbaecd anchored the
/// audit row's `expires_at` on the request's `arrival` but left
/// `OidcIdTokenClaimsBuilder::build` on `Timestamp::now()`, so the signed
/// JWT and the audit row were stamped from two different clocks and could
/// disagree about the lifetime of one token. The fix threads `arrival` into
/// the builder so both records share one instant; the (incorrect) comment
/// that claimed this was already true is removed.
#[tokio::test]
async fn test_rfc8693_id_token_exp_matches_audit_expires_at() {
    use crate::db::documents::oauth::TokenExchangeDoc;

    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "id-vs-audit@example.com").await;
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
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &requested_token_type={ID_TOKEN_TYPE}"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "ID token exchange should succeed: {body}"
    );
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let id_token = response["access_token"]
        .as_str()
        .expect("access_token present");

    // The signed JWT's `exp` claim.
    let claims = decode_jwt_payload(id_token);
    let exp = claims["exp"].as_i64().expect("ID token exp present");

    // The audit row's `expires_at` (a `jiff::Timestamp`) must equal the
    // signed JWT's `exp` — both stamped from the same arrival instant.
    let issued_hash = crypto::hash_token(id_token);
    let audit_rows = state
        .store
        .find_all::<TokenExchangeDoc>("subject_user_id", &user.id)
        .await
        .expect("query token_exchange by subject_user_id");
    let audit_row = audit_rows
        .into_iter()
        .find(|d| d.data.issued_token_hash == issued_hash)
        .expect("a token_exchange audit row for the issued ID token must exist");
    assert_eq!(
        audit_row.data.expires_at.as_second(),
        exp,
        "token_exchange audit row expires_at ({}) must equal the issued ID \
         token's JWT exp ({exp}) — the audit row records the same lifetime as \
         the signed token, both anchored on the request's arrival",
        audit_row.data.expires_at.as_second(),
    );
}

#[tokio::test]
async fn test_rfc8693_id_token_carries_hardware_aaguid() {
    // The ID token surfaces the backing authenticator's AAGUID so relying
    // parties can pin a hardware model in their trust policy.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "wif-aaguid@example.com").await;
    let aaguid = "ee882879-721c-4913-9775-3dfcce97072a";
    let auth_id = db::create_authenticator(
        &state.store,
        &CreateAuthenticatorParams {
            user_id: &user.id,
            name: "YubiKey 5",
            credential_id: format!("cred-{}", uuid::Uuid::now_v7()).as_bytes(),
            public_key: &[0u8; 32],
            aaguid: Some(aaguid),
            user_handle: Some(user.id.as_bytes()),
            attestation_verified: true,
            counter: 0,
        },
    )
    .await
    .expect("create authenticator with aaguid");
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
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &requested_token_type={ID_TOKEN_TYPE}"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "ID token exchange should succeed: {body}"
    );
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let id_token = response["access_token"]
        .as_str()
        .expect("access_token present");
    let claims = decode_jwt_payload(id_token);
    assert_eq!(
        claims["hardware_aaguid"], aaguid,
        "ID token should carry the authenticator AAGUID"
    );
}

#[tokio::test]
async fn test_rfc8693_id_token_uses_session_aaguid_after_rotation() {
    // Regression for GH#431: the id_token must reflect the AAGUID captured at
    // session creation, not the user's *current* authenticator. Otherwise, a
    // user who rotates security keys retroactively invalidates the federation
    // claims of every still-live session.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "wif-rotation@example.com").await;
    let original_aaguid = "ee882879-721c-4913-9775-3dfcce97072a";
    let auth_id = db::create_authenticator(
        &state.store,
        &CreateAuthenticatorParams {
            user_id: &user.id,
            name: "YubiKey 5 (original)",
            credential_id: format!("cred-{}", uuid::Uuid::now_v7()).as_bytes(),
            public_key: &[0u8; 32],
            aaguid: Some(original_aaguid),
            user_handle: Some(user.id.as_bytes()),
            attestation_verified: true,
            counter: 0,
        },
    )
    .await
    .expect("create original authenticator");

    // Session captures the original AAGUID.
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
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client.basic_auth_header();

    // The invariant: the session-time snapshot survives a change to the
    // authenticator record after the session was created. The key stays
    // present: deleting it revokes the session (see
    // `handlers/session/tests/deleted_key.rs`).
    state
        .store
        .modify::<db::documents::authenticator::AuthenticatorDoc, _>(&auth_id, |data| {
            data.aaguid = Some("00000000-0000-0000-0000-000000000000".to_string());
        })
        .await
        .expect("change the authenticator's AAGUID after the session");

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &requested_token_type={ID_TOKEN_TYPE}"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(status, StatusCode::OK, "exchange should succeed: {body}");
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let id_token = response["access_token"]
        .as_str()
        .expect("access_token present");
    let claims = decode_jwt_payload(id_token);
    assert_eq!(
        claims["hardware_aaguid"], original_aaguid,
        "ID token must reflect the AAGUID captured at session creation, \
         not the user's current authenticator after rotation"
    );
}

#[tokio::test]
async fn test_rfc8693_id_token_carries_hd_for_org_user() {
    // A user in an organization gets the org's domain as the `hd` claim, so
    // relying parties can restrict federation to a corporate domain.
    let (app, state) = test_app().await;

    let org = create_test_org(&state.store, "example.com").await;
    let user = create_test_user_in_org(&state.store, "hduser@example.com", &org.id, false).await;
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
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &requested_token_type={ID_TOKEN_TYPE}"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "ID token exchange should succeed: {body}"
    );
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let id_token = response["access_token"]
        .as_str()
        .expect("access_token present");
    let claims = decode_jwt_payload(id_token);
    assert_eq!(
        claims["hd"], "example.com",
        "ID token should carry the organization domain as hd"
    );
}

#[tokio::test]
async fn test_rfc8693_access_token_request_unaffected_by_id_token_branch() {
    // Regression guard: explicitly requesting an access token still mints an
    // RFC 9068 access token (issued type access_token), not an ID token.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "wif-regression@example.com").await;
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
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &requested_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "Access token exchange should succeed: {body}"
    );
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(
        response["issued_token_type"], "urn:ietf:params:oauth:token-type:access_token",
        "default exchange must still issue an access token"
    );
    // An RFC 9068 access token is persisted as a session; the ID token is not.
    let access_token = response["access_token"]
        .as_str()
        .expect("access_token present");
    let hash = crypto::hash_token(access_token);
    let session = state
        .session_cache
        .get_session_by_token_hash(&state.store, &hash, test_arrival())
        .await
        .expect("session lookup");
    assert!(
        session.is_some(),
        "exchanged access token must be persisted as a session"
    );
}

#[tokio::test]
async fn test_rfc8693_id_token_deactivated_user_rejected() {
    // The deactivation check runs before the ID-token fork, so a deactivated
    // user cannot mint a federation assertion either.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "wif-deactivated@example.com").await;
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
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client.basic_auth_header();

    db::update_user_active_status(&state.store, &user.id, false)
        .await
        .expect("deactivate user");

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &requested_token_type={ID_TOKEN_TYPE}"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    // RFC 8693 §2.2.2: a subject token "unacceptable based on policy"
    // (deactivated user) MUST yield the invalid_request error code.
    assert_eq!(error["error"], "invalid_request");
}

#[tokio::test]
async fn test_rfc8693_id_token_rejects_non_hardware_verified_subject() {
    // A non-hardware-verified subject token (e.g., an enrollment bootstrap
    // session created after upstream SSO but before FIDO2 registration) must
    // not be exchangeable for an ID token. The ID-token claim set hardcodes
    // `hardware_verified: true`, so allowing this exchange would launder a
    // pre-FIDO2 session into a federation assertion that downstream relying
    // parties trust as hardware-attested.
    let (app, state) = test_app().await;

    let user = create_test_user(&state.store, "wif-bootstrap@example.com").await;
    let token = test_utils::create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            verification: TestVerification::NotVerified,
            ..Default::default()
        },
    )
    .await;
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &requested_token_type={ID_TOKEN_TYPE}"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    // RFC 8693 §2.2.2: a subject token "unacceptable based on policy" MUST
    // yield the invalid_request error code.
    assert_eq!(error["error"], "invalid_request");

    // Regression guard: the same subject token must still work for an
    // access-token exchange. The hardware gate is specific to ID-token
    // requests; access-token exchange preserves the original
    // `hardware_verified: false` claim (no laundering possible).
    let (status_at, body_at) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &requested_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;
    assert_eq!(
        status_at,
        StatusCode::OK,
        "access-token exchange must remain available for non-hardware subjects: {body_at}"
    );
}

#[tokio::test]
async fn test_rfc8693_id_token_rejects_actor_token() {
    // The ID-token claim set has no `act` field, so honoring `actor_token`
    // for an ID-token request would silently drop the delegation chain.
    // Refuse the combination explicitly. The access-token path (without
    // `requested_token_type`) continues to honor `actor_token` as tested by
    // `test_rfc8693_actor_token_delegation_chain`.
    let (app, state) = test_app().await;

    let grantor = create_test_user(&state.store, "id-grantor@example.com").await;
    let grantor_auth = create_test_authenticator(&state.store, &grantor.id).await;
    let client = create_test_oauth_client(&state.store, &grantor.id).await;

    let grantee = create_test_user(&state.store, "id-grantee@example.com").await;
    let grantee_auth = create_test_authenticator(&state.store, &grantee.id).await;

    let (grantor_token, _) =
        issue_oauth_access_token(&app, &state, &grantor, &grantor_auth, &client).await;
    let (grantee_token, _) =
        issue_oauth_access_token(&app, &state, &grantee, &grantee_auth, &client).await;

    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={grantor_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &actor_token={grantee_token}\
             &actor_token_type=urn:ietf:params:oauth:token-type:access_token\
             &requested_token_type={ID_TOKEN_TYPE}"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(error["error"], "invalid_request");
}

// RFC 8693 §2.2.1: `scope` is "OPTIONAL if the scope of the issued security
// token is identical to the scope requested by the client; otherwise, it is
// REQUIRED." An ID token carries no scope, so a requested scope can be neither
// issued nor reported, and the request is refused with RFC 6749 §5.2
// `invalid_scope`.
#[tokio::test]
async fn test_rfc8693_id_token_rejects_scope() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "id-scope@example.com").await;
    let auth = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let (subject_token, _) = issue_oauth_access_token(&app, &state, &user, &auth, &client).await;

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={subject_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &requested_token_type={ID_TOKEN_TYPE}\
             &scope=openid"
        ),
        &[("Authorization", &client.basic_auth_header())],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(error["error"], "invalid_scope", "{body}");
}

// RFC 9396 Section 6: "the authorization server ... refuses the request with the
// error code invalid_authorization_details (similar to invalid_scope)". An
// ID token carries only the standard OIDC claim set and no
// `authorization_details`, so a requested set can be neither honored nor
// reported — the same situation as `scope` one block up. Refusing the
// combination explicitly, rather than ignoring the input, keeps the
// ID-token fork's "refuse don't ignore" policy consistent across all three
// optional parameters (`actor_token`, `scope`, `authorization_details`),
// and surfaces a client bug that would otherwise be hidden by a 200 OK.
#[tokio::test]
async fn test_rfc8693_id_token_rejects_authorization_details() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "id-ad@example.com").await;
    let auth = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let (subject_token, _) = issue_oauth_access_token(&app, &state, &user, &auth, &client).await;

    // A known authorization details type (`device_posture`) from RFC 9396 —
    // the same shape the access-token fork narrows. With
    // `requested_token_type=id_token` the parameter is refused outright.
    let details = r#"[{"type":"device_posture","posture_version":1}]"#;
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={subject_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &requested_token_type={ID_TOKEN_TYPE}\
             &authorization_details={}",
            urlencoding::encode(details),
        ),
        &[("Authorization", &client.basic_auth_header())],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(error["error"], "invalid_authorization_details", "{body}");
    // The description must name the unsupported combination so the client is
    // not left to guess which parameter was refused.
    assert!(
        error["error_description"]
            .as_str()
            .is_some_and(|d| d.contains("authorization_details")),
        "Error description must name authorization_details, got: {body}"
    );
    // No token may be issued: the parameter must not be silently ignored.
    assert!(error.get("access_token").is_none(), "{body}");
}

// RFC 9396 Section 5: "The AS MUST refuse to process any unknown authorization
// details type." Before the refusal guard was added, the ID-token fork
// returned before the RFC 9396 block and accepted even an *unknown* type
// with a 200 OK — bypassing the Section 5 gate enforced on the access-token fork
// (see `test_token_exchange_unknown_authorization_details_type_refused` in
// rfc9396.rs). This test pins the gate on the ID-token fork as well.
#[tokio::test]
async fn test_rfc8693_id_token_rejects_unknown_authorization_details_type() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "id-ad-unknown@example.com").await;
    let auth = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let (subject_token, _) = issue_oauth_access_token(&app, &state, &user, &auth, &client).await;

    let unknown = r#"[{"type":"payment_initiation","amount":100}]"#;
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={subject_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &requested_token_type={ID_TOKEN_TYPE}\
             &authorization_details={}",
            urlencoding::encode(unknown),
        ),
        &[("Authorization", &client.basic_auth_header())],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(error["error"], "invalid_authorization_details", "{body}");
    assert!(error.get("access_token").is_none(), "{body}");
}

// ========================================================================
// Issue #550 — Deactivated actor user must be rejected
//
// When a token exchange carries an actor_token, the actor user's active
// flag must be checked symmetrically with the subject user check. A
// deactivated actor must produce an error, not a 200 with an act claim.
// ========================================================================

#[tokio::test]
async fn test_rfc8693_deactivated_actor_user_rejected() {
    // Regression for #550: deactivating the actor user after its session
    // was created must prevent it from being used in a token exchange.
    let (app, state) = test_app().await;

    let subject = create_test_user(&state.store, "actor-subject-550@example.com").await;
    let actor = create_test_user(&state.store, "actor-deactivated-550@example.com").await;
    let subject_auth = create_test_authenticator(&state.store, &subject.id).await;
    let actor_auth = create_test_authenticator(&state.store, &actor.id).await;
    let client = create_test_oauth_client(&state.store, &subject.id).await;

    // Issue tokens for both users before deactivation.
    let (subject_token, _) =
        issue_oauth_access_token(&app, &state, &subject, &subject_auth, &client).await;
    let (actor_token, _) =
        issue_oauth_access_token(&app, &state, &actor, &actor_auth, &client).await;

    // Deactivate the actor user.
    db::update_user_active_status(&state.store, &actor.id, false)
        .await
        .expect("deactivate actor user");

    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={subject_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &actor_token={actor_token}\
             &actor_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "Deactivated actor must be rejected: {body}"
    );
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    // RFC 8693 §2.2.2: an actor token "unacceptable based on policy"
    // (deactivated user) MUST yield the invalid_request error code.
    assert_eq!(
        error["error"], "invalid_request",
        "Must return invalid_request for deactivated actor: {body}"
    );
    assert!(
        error["error_description"]
            .as_str()
            .is_some_and(|d| d.contains("deactivated")),
        "Error description must mention deactivated: {body}"
    );
}

/// RFC 6749 Section 10.5: "the authorization server SHOULD attempt to revoke
/// all access tokens already granted based on the compromised authorization
/// code." An exchanged token derives its authority from the subject token, so
/// a token exchanged from an authorization-code token was granted based on
/// that code and must be revoked when the code is replayed — otherwise an
/// exchange launders a compromised code into a token that outlives it.
#[tokio::test]
async fn test_token_exchange_inherits_the_subject_s_authorization_code() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "exchange-replay@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client.basic_auth_header();

    // Redeem an authorization code, then exchange the resulting token.
    let code = issue_code(
        &state,
        &user,
        &auth_id,
        &client.client_id,
        TestCodeSpec::default(),
    )
    .await;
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
    assert_eq!(status, StatusCode::OK, "code exchange failed: {body}");
    let subject_token =
        serde_json::from_str::<serde_json::Value>(&body).expect("Valid JSON")["access_token"]
            .as_str()
            .expect("access_token")
            .to_string();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={subject_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "token exchange failed: {body}");
    let exchanged =
        serde_json::from_str::<serde_json::Value>(&body).expect("Valid JSON")["access_token"]
            .as_str()
            .expect("access_token")
            .to_string();

    // A session from a grant with no single-use code must survive the replay.
    let unrelated = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            ..Default::default()
        },
    )
    .await;

    let (status, _) = http_post_form(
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
        StatusCode::BAD_REQUEST,
        "the replayed code must be denied"
    );

    for (token, label) in [
        (&subject_token, "the subject token"),
        (&exchanged, "the exchanged token"),
    ] {
        let (status, _) = http_get(
            &app,
            "/oauth/userinfo",
            &[("Authorization", &format!("Bearer {token}"))],
        )
        .await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{label} must be revoked with the replayed code"
        );
    }
    assert_token_alive(&app, &unrelated, "a session from a grant with no code").await;
}

// ========================================================================
// Actor token session lookup — error propagation parity with the subject
// token lookup (issue #540 pattern).
//
// The actor session lookup must distinguish:
//   * Ok(None) — session missing/revoked → `invalid_request` (RFC 8693 §2.2.2)
//   * Err(_)   — store failure          → `ServiceError::Internal` (500)
//
// The `Ok(None)` arm is exercised here by issuing a real actor token and
// deleting its backing session before the exchange. The `Err` arm is not
// reachable end-to-end via `state.db.close()`: with the pool closed the
// handler's client-auth lookup, the subject session lookup, and the
// subject's (uncached) `db::get_user_by_id` all run before the actor
// session lookup and would surface a 500 first. The isolated `Err`-arm
// regression test uses the test-only `SessionCache::inject_fault` seam so
// only the actor token hash faults while the subject path keeps the open
// pool (see `test_rfc8693_actor_session_store_error_returns_internal`).
// ========================================================================

/// A validly-decoded actor token whose backing session has been removed
/// must produce `invalid_request` ("Actor token session not found or
/// revoked") per RFC 8693 §2.2.2, not a 500. Exercises the `Ok(None)` arm
/// of the actor session lookup — the same call site whose `Err` handling
/// the fix tightens.
#[tokio::test]
async fn test_rfc8693_actor_session_not_found_returns_invalid_request() {
    let (app, state) = test_app().await;

    // Subject (grantor) with a stored, valid access token.
    let grantor = create_test_user(&state.store, "actor-notfound-grantor@example.com").await;
    let grantor_auth = create_test_authenticator(&state.store, &grantor.id).await;
    let client = create_test_oauth_client(&state.store, &grantor.id).await;
    let (grantor_token, _) =
        issue_oauth_access_token(&app, &state, &grantor, &grantor_auth, &client).await;

    // Grantee (actor): issue a real token, then delete its backing session so
    // the actor session lookup returns `Ok(None)`.
    let grantee = create_test_user(&state.store, "actor-notfound-grantee@example.com").await;
    let grantee_auth = create_test_authenticator(&state.store, &grantee.id).await;
    let (grantee_token, _) =
        issue_oauth_access_token(&app, &state, &grantee, &grantee_auth, &client).await;

    let grantee_hash = crypto::hash_token(&grantee_token);
    state
        .session_cache
        .delete_by_token_hash(&state.store, &grantee_hash)
        .await
        .expect("delete actor session");

    let auth_header = client.basic_auth_header();
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={grantor_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &actor_token={grantee_token}\
             &actor_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "missing actor session must return invalid_request, got: {body}"
    );
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(
        error["error"], "invalid_request",
        "missing actor session must report invalid_request: {body}"
    );
    assert!(
        error["error_description"]
            .as_str()
            .is_some_and(|d| d.contains("Actor token session not found or revoked")),
        "error_description must name the actor session: {body}"
    );
}

/// Regression: a *store failure* during the actor token session lookup must
/// surface as `500 Internal Server Error`, not `invalid_grant`.
///
/// `state.db.close()` cannot isolate this branch: with the pool closed the
/// handler's client-auth lookup, the subject session lookup, and the subject
/// user lookup all run first and would return 500 via the subject path. Instead
/// we use the test-only `SessionCache::inject_fault` seam to make the actor
/// token hash fail with a store error while every other lookup uses the live,
/// open pool.
///
/// Against the pre-fix `!matches!(.., Ok(Some(_)))` code this returns the
/// OAuth error for a missing session (the bug); against the fixed
/// `.map_err(Internal)?.ok_or_else(..)?` code it returns 500. This is the
/// only test that discriminates the fix from the bug.
#[tokio::test]
async fn test_rfc8693_actor_session_store_error_returns_internal() {
    let (app, state) = test_app().await;

    // Distinct subject (grantor) and actor (grantee) users.
    let grantor = create_test_user(&state.store, "actor-fault-grantor@example.com").await;
    let grantor_auth = create_test_authenticator(&state.store, &grantor.id).await;
    let client = create_test_oauth_client(&state.store, &grantor.id).await;
    let (grantor_token, _) =
        issue_oauth_access_token(&app, &state, &grantor, &grantor_auth, &client).await;

    let grantee = create_test_user(&state.store, "actor-fault-grantee@example.com").await;
    let grantee_auth = create_test_authenticator(&state.store, &grantee.id).await;
    let (grantee_token, _) =
        issue_oauth_access_token(&app, &state, &grantee, &grantee_auth, &client).await;

    // Fault only the actor session lookup; the subject path keeps using the
    // open pool and succeeds.
    let grantee_hash = crypto::hash_token(&grantee_token);
    state.session_cache.inject_fault(grantee_hash);

    let auth_header = client.basic_auth_header();
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={grantor_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &actor_token={grantee_token}\
             &actor_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "store failure during actor session lookup must return 500, not an \
         OAuth token error; got: {body}"
    );
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_ne!(
        error["error"], "invalid_request",
        "DB error must not be reported as invalid_request: {body}"
    );
    assert_ne!(
        error["error"], "invalid_grant",
        "DB error must not be reported as invalid_grant: {body}"
    );
}

// ========================================================================
// RFC 8707 resource_uris allowlist enforcement on token exchange.
//
// Token exchange is reachable directly at /oauth/token with no prior
// /authorize or PAR "front door", so the authenticated client's registered
// `resource_uris` allowlist must be enforced inside the handler, matching
// the check that the front doors perform. These tests pin that behavior for
// both the RFC 9068 access-token fork and the OIDC ID-token (WIF) fork.
// ========================================================================

/// Helper: build a confidential client restricted to a single registered
/// audience.
async fn make_restricted_client(
    state: &std::sync::Arc<crate::AppState>,
    user_id: &str,
) -> TestOAuthClient {
    create_test_client(
        &state.store,
        user_id,
        TestClientSpec {
            resource_uris: vec!["https://api.example.com".to_string()],
            ..Default::default()
        },
    )
    .await
}

#[tokio::test]
async fn test_rfc8693_resource_uris_rejects_unregistered_audience_access_token() {
    // A client narrowed to `resource_uris: ["https://api.example.com"]` must
    // NOT mint an RFC 9068 access token for an unregistered audience.
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "rur-at-reject@example.com").await;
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
    let client = make_restricted_client(&state, &user.id).await;
    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &audience=https://victim.example.com"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "restricted client must not mint a token for an unregistered audience: {body}"
    );
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(
        error["error"], "invalid_target",
        "unregistered audience must report invalid_target: {body}"
    );
    assert!(
        error["error_description"]
            .as_str()
            .is_some_and(|d| d.contains("not registered for this client")),
        "description must name the allowlist violation: {body}"
    );
}

#[tokio::test]
async fn test_rfc8693_resource_uris_rejects_unregistered_audience_id_token() {
    // The OIDC ID-token (Workload Identity Federation) fork must also reject
    // an unregistered audience. These ID tokens are presented to external
    // relying parties (Kubernetes API server, Vault, cloud WIF) that trust the
    // issuer to enforce the per-client audience boundary.
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "rur-id-reject@example.com").await;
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
    let client = make_restricted_client(&state, &user.id).await;
    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &requested_token_type={ID_TOKEN_TYPE}\
             &audience=https://victim.example.com"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "restricted client must not mint an ID token for an unregistered audience: {body}"
    );
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(
        error["error"], "invalid_target",
        "unregistered audience must report invalid_target: {body}"
    );
}

#[tokio::test]
async fn test_rfc8693_resource_uris_rejects_unregistered_resource() {
    // The `resource` parameter (RFC 8707) is an alternate spelling of the
    // audience; it must be gated by the same allowlist.
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "rur-res-reject@example.com").await;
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
    let client = make_restricted_client(&state, &user.id).await;
    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &resource=https://victim.example.com"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "restricted client must not mint a token for an unregistered resource: {body}"
    );
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(
        error["error"], "invalid_target",
        "unregistered resource must report invalid_target: {body}"
    );
}

#[tokio::test]
async fn test_rfc8693_resource_uris_rejects_matched_unregistered_audience_and_resource() {
    // When `audience` and `resource` are both supplied and equal (so the
    // self-consistency check passes) but the shared value is not on the
    // allowlist, the allowlist check — not the consistency check — must
    // still reject the request.
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "rur-match-reject@example.com").await;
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
    let client = make_restricted_client(&state, &user.id).await;
    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &audience=https://victim.example.com\
             &resource=https://victim.example.com"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "matched-but-unregistered audience/resource must be rejected: {body}"
    );
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(
        error["error"], "invalid_target",
        "matched-but-unregistered values must report invalid_target: {body}"
    );
    // The allowlist message (not the "must match" consistency message) must win.
    assert!(
        error["error_description"]
            .as_str()
            .is_some_and(|d| d.contains("not registered for this client")),
        "description must name the allowlist violation, not the consistency check: {body}"
    );
}

#[tokio::test]
async fn test_rfc8693_resource_uris_allows_registered_audience_access_token() {
    // Happy path: a restricted client requesting a *registered* audience on
    // the access-token fork must succeed and the issued `aud` must equal the
    // registered value. Gates against the fix over-rejecting valid requests.
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "rur-at-allow@example.com").await;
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
    let client = make_restricted_client(&state, &user.id).await;
    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &audience=https://api.example.com"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "registered audience must be accepted on the access-token fork: {body}"
    );
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let access_token = response["access_token"]
        .as_str()
        .expect("access_token present");
    let claims = decode_jwt_payload(access_token);
    assert_eq!(
        claims["aud"], "https://api.example.com",
        "issued access token's aud must be the registered audience"
    );
}

#[tokio::test]
async fn test_rfc8693_resource_uris_allows_registered_audience_id_token() {
    // Happy path: a restricted client requesting a *registered* audience on
    // the ID-token (WIF) fork must succeed and the issued `aud` must equal
    // the registered value.
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "rur-id-allow@example.com").await;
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
    let client = make_restricted_client(&state, &user.id).await;
    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &requested_token_type={ID_TOKEN_TYPE}\
             &audience=https://api.example.com"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "registered audience must be accepted on the ID-token fork: {body}"
    );
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let id_token = response["access_token"]
        .as_str()
        .expect("access_token present");
    let claims = decode_jwt_payload(id_token);
    assert_eq!(
        claims["aud"], "https://api.example.com",
        "issued ID token's aud must be the registered audience"
    );
}

#[tokio::test]
async fn test_rfc8693_resource_uris_permissive_client_allows_arbitrary_audience() {
    // A client with an empty `resource_uris` (the permissive default) must
    // still be able to mint a token for any audience — `is_valid_resource_uri`
    // short-circuits to `true` when the allowlist is empty. Guards against
    // the fix accidentally rejecting the permissive default.
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "rur-permissive@example.com").await;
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
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &audience=https://arbitrary.example.com"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "permissive (empty resource_uris) client must accept arbitrary audience: {body}"
    );
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let access_token = response["access_token"]
        .as_str()
        .expect("access_token present");
    let claims = decode_jwt_payload(access_token);
    assert_eq!(
        claims["aud"], "https://arbitrary.example.com",
        "permissive client's token aud must be the requested arbitrary audience"
    );
}

#[tokio::test]
async fn test_rfc8693_resource_uris_rejects_inherited_narrowed_audience_access_token() {
    // When no `audience` parameter is supplied and the subject token is
    // narrowed (its `aud` differs from its own `client_id`), the
    // access-token fork inherits the subject's audience into the issued
    // token. That inherited audience must still be checked against the
    // exchanging client's `resource_uris` allowlist — omitting `audience`
    // must not step around the allowlist that an explicit request faces.
    // RFC 8693 §2.2.2: a subject token "unacceptable based on policy" gets
    // "the "invalid_request" error code".
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "inherited-aud@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;

    // Permissive client (empty resource_uris) — issues the narrowed subject.
    let client_a = create_test_oauth_client(&state.store, &user.id).await;

    // Subject token narrowed to an audience outside the restricted client's
    // registration.
    let subject = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            client_id: Some(&client_a.client_id),
            audience: Some("https://forbidden.example"),
            ..Default::default()
        },
    )
    .await;

    // Restricted client: resource_uris = ["https://api.example.com"]
    let client_c = make_restricted_client(&state, &user.id).await;
    let auth_header = client_c.basic_auth_header();

    // Leg 1: no audience parameter — inherited audience path.
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={subject}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "restricted client must not mint a token for an unregistered \
         inherited audience: {body}"
    );
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(
        error["error"], "invalid_request",
        "inherited audience not on resource_uris must report invalid_request: {body}"
    );

    // Leg 2: explicit audience=https://forbidden.example — must also be
    // rejected (this path was already guarded by resolve_token_audience).
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={subject}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &audience=https%3A%2F%2Fforbidden.example"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "restricted client must not mint a token for an unregistered \
         audience: {body}"
    );
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(
        error["error"], "invalid_target",
        "unregistered audience must report invalid_target: {body}"
    );
}

#[tokio::test]
async fn test_rfc8693_resource_uris_allows_inherited_audience_when_registered() {
    // Happy path for the inherited-audience guard: a restricted client
    // exchanges a narrowed subject whose `aud` is on the client's
    // `resource_uris` allowlist. The guard must not over-reject this
    // case — the issued token should carry the inherited audience.
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "inherited-ok@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;

    // Permissive client issues the narrowed subject.
    let client_a = create_test_oauth_client(&state.store, &user.id).await;

    let subject = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            client_id: Some(&client_a.client_id),
            audience: Some("https://api.example.com"),
            ..Default::default()
        },
    )
    .await;

    // Restricted client whose allowlist includes the subject's audience.
    let client_c = make_restricted_client(&state, &user.id).await;
    let auth_header = client_c.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={subject}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "restricted client must accept an inherited audience that is on \
         its resource_uris allowlist: {body}"
    );
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let access_token = response["access_token"]
        .as_str()
        .expect("access_token present");
    let claims = decode_jwt_payload(access_token);
    assert_eq!(
        claims["aud"], "https://api.example.com",
        "issued access token's aud must be the inherited audience"
    );
}

#[tokio::test]
async fn test_rfc8693_resource_uris_permissive_client_allows_inherited_narrowed_audience() {
    // A permissive client (empty resource_uris) must still be able to
    // inherit a narrowed subject's audience with no `audience` parameter —
    // `is_valid_resource_uri` short-circuits to `true` when the allowlist is
    // empty. Guards against the fix breaking the permissive inherited path.
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "inherited-perm@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;

    let client_a = create_test_oauth_client(&state.store, &user.id).await;

    let subject = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            client_id: Some(&client_a.client_id),
            audience: Some("https://forbidden.example"),
            ..Default::default()
        },
    )
    .await;

    // Permissive client (empty resource_uris) — any audience is allowed.
    let client_b = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client_b.basic_auth_header();

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={subject}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "permissive client must accept inherited narrowed audience: {body}"
    );
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let access_token = response["access_token"]
        .as_str()
        .expect("access_token present");
    let claims = decode_jwt_payload(access_token);
    assert_eq!(
        claims["aud"], "https://forbidden.example",
        "permissive client's inherited token aud must be the subject's audience"
    );
}

// ========================================================================
// `logout_invalidates_exchange` applied to the actor token (the temporal
// half of the #550 "mirroring" gap).
//
// The subject path already evaluates `logout_invalidates_exchange` against
// the subject's `user_id`. Before this fix, the actor path ran only the
// structural checks (decode, session row, `user.active`, self-delegation,
// depth) and never consulted the policy engine, so a still-signed,
// still-row-backed access token belonging to a browser-logged-out user
// could be presented as the `actor_token` and mint a derivative RFC 9068
// token whose `act.sub` names the logged-out victim.
//
// Browser logout (`POST /logout` / RP-initiated logout) deletes only the
// cookie session row and records a `Logout` audit event; the access-token
// session rows survive, so `get_session_by_token_hash` still returns
// `Ok(Some(..))`. The `Logout` event is exactly what
// `logout_invalidates_exchange` consumes, and exactly what the actor path
// ignored. These tests seed the `Logout` (and an anchoring `Login`) for the
// actor user the same way `POST /logout` would, leaving the actor token's
// session row present, so they exercise the temporal policy half that the
// structural-only checks never covered.
//
// Only `logout_invalidates_exchange` maps onto the actor — the other
// ExchangeToken policies (`exchange_ip_consistency`,
// `token_exchange_step_up`, `exchange_rate_limit`) reason about the
// *request* or the *subject's* history, so applying them to the actor would
// ban cross-IP delegations and require the actor to have logged in within
// 15m. The fix must reject a logged-out actor without over-blocking a
// logged-in one.
// ========================================================================

/// Seed a `Login` (success) audit event at `mins_ago` for `user_id`.
///
/// `logout_invalidates_exchange` anchors on a successful `Login`; without
/// one the `since` idiom cannot hold from either side and the forbid fires,
/// which would mask whether a denial came from the subject or the actor.
/// The authorization-code flow the test fixtures use records
/// `oauth_token_issued` (an `IssueToken` action) but never `Login`, so the
/// `Login` row must be seeded explicitly for any user the policy evaluates.
async fn seed_login_success(state: &std::sync::Arc<crate::AppState>, user_id: &str, mins_ago: i64) {
    let ts = jiff::Timestamp::now()
        .checked_sub(jiff::Span::new().minutes(mins_ago))
        .expect("backdate login audit event");
    state
        .audit
        .insert_user_event_for_test(db::AuditEventKind::LoginSuccess, user_id, ts, "{}")
        .await
        .expect("seed login_success audit event");
}

/// Seed a `Logout` audit event at `mins_ago` for `user_id`, mirroring the
/// `Logout` row `POST /logout` records. Unlike CLI logout / admin revocation,
/// browser logout does NOT cascade to access-token session rows, so the
/// actor token's session row is left intact by design.
async fn seed_logout(state: &std::sync::Arc<crate::AppState>, user_id: &str, mins_ago: i64) {
    let ts = jiff::Timestamp::now()
        .checked_sub(jiff::Span::new().minutes(mins_ago))
        .expect("backdate logout audit event");
    state
        .audit
        .insert_user_event_for_test(db::AuditEventKind::Logout, user_id, ts, "{}")
        .await
        .expect("seed logout audit event");
}

/// A delegated exchange presenting a *logged-out* user's still-valid access
/// token as the `actor_token` must be rejected with `invalid_request` when
/// the org has `logout_invalidates_exchange` enabled. Before the fix the
/// actor path ran no temporal policy, so the `Logout` the victim just
/// produced was consumed for the subject half and ignored for the actor
/// half.
#[tokio::test]
async fn test_rfc8693_logged_out_actor_rejected_under_logout_invalidates_exchange() {
    let (app, state) = test_app().await;

    let org = create_test_org(&state.store, "actor-logout.invalidates.example").await;
    db::set_preconfigured_active(
        &state.store,
        &org.id,
        vec!["logout_invalidates_exchange".to_string()],
    )
    .await
    .expect("enable logout_invalidates_exchange");

    // Attacker is the subject: a legitimate, still-logged-in user whose
    // token the exchange is performed *for* (`sub` of the issued token).
    let attacker = create_test_user_in_org(
        &state.store,
        "attacker-actor-logout@example.com",
        &org.id,
        false,
    )
    .await;
    let attacker_auth = create_test_authenticator(&state.store, &attacker.id).await;
    let client = create_test_oauth_client(&state.store, &attacker.id).await;
    let (attacker_token, _) =
        issue_oauth_access_token(&app, &state, &attacker, &attacker_auth, &client).await;
    // The subject policy gate evaluates `logout_invalidates_exchange` against
    // the attacker: needs a `Login` with no subsequent `Logout` to allow.
    seed_login_success(&state, &attacker.id, 30).await;

    // Victim is the actor: their access-token session row is still present
    // (browser-only logout deletes only the cookie row), the token still
    // verifies, and `user.active` is true — but a `Logout` has occurred
    // since their last `Login`, which is the signal the policy consumes.
    let victim = create_test_user_in_org(
        &state.store,
        "victim-actor-logout@example.com",
        &org.id,
        false,
    )
    .await;
    let victim_auth = create_test_authenticator(&state.store, &victim.id).await;
    let (victim_token, _) =
        issue_oauth_access_token(&app, &state, &victim, &victim_auth, &client).await;
    seed_login_success(&state, &victim.id, 30).await;
    seed_logout(&state, &victim.id, 10).await;

    let auth_header = client.basic_auth_header();
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={attacker_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &actor_token={victim_token}\
             &actor_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "exchange with a logged-out actor must be rejected: {body}"
    );
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    // RFC 8693 §2.2.2: an actor token "unacceptable based on policy" MUST
    // yield the invalid_request error code.
    assert_eq!(
        error["error"], "invalid_request",
        "logged-out actor must report invalid_request: {body}"
    );
}

/// A delegated exchange presenting a *logged-in* user's access token as the
/// `actor_token` must still succeed when `logout_invalidates_exchange` is
/// enabled — the fix must not over-block valid delegations. The actor has a
/// `Login` and no subsequent `Logout`, so the policy's `since` idiom holds
/// and the forbid does not fire.
#[tokio::test]
async fn test_rfc8693_logged_in_actor_accepted_under_logout_invalidates_exchange() {
    let (app, state) = test_app().await;

    let org = create_test_org(&state.store, "actor-logged-in.invalidates.example").await;
    db::set_preconfigured_active(
        &state.store,
        &org.id,
        vec!["logout_invalidates_exchange".to_string()],
    )
    .await
    .expect("enable logout_invalidates_exchange");

    let attacker = create_test_user_in_org(
        &state.store,
        "attacker-actor-in@example.com",
        &org.id,
        false,
    )
    .await;
    let attacker_auth = create_test_authenticator(&state.store, &attacker.id).await;
    let client = create_test_oauth_client(&state.store, &attacker.id).await;
    let (attacker_token, _) =
        issue_oauth_access_token(&app, &state, &attacker, &attacker_auth, &client).await;
    seed_login_success(&state, &attacker.id, 30).await;

    let actor =
        create_test_user_in_org(&state.store, "actor-still-in@example.com", &org.id, false).await;
    let actor_auth = create_test_authenticator(&state.store, &actor.id).await;
    let (actor_token, _) =
        issue_oauth_access_token(&app, &state, &actor, &actor_auth, &client).await;
    // A Login with NO subsequent Logout — the actor is still logged in.
    seed_login_success(&state, &actor.id, 30).await;

    let auth_header = client.basic_auth_header();
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={attacker_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &actor_token={actor_token}\
             &actor_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "exchange with a logged-in actor must succeed when \
         logout_invalidates_exchange is enabled: {body}"
    );
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let exchanged_token = response["access_token"]
        .as_str()
        .expect("access_token present");
    let claims = decode_jwt_payload(exchanged_token);
    // The `act` chain still carries the logged-in actor, proving the
    // delegation path is intact and the policy did not silently drop it.
    assert_eq!(
        claims["act"]["sub"], "actor-still-in@example.com",
        "the logged-in actor must appear in the act claim: {body}"
    );
}

/// When `logout_invalidates_exchange` is NOT enabled, a logged-out actor's
/// token must still be accepted — the policy is opt-in per org, and the
/// absence of the policy must leave the pre-fix behavior (structural checks
/// only) intact. Guards against the fix accidentally denying actor tokens
/// unconditionally.
#[tokio::test]
async fn test_rfc8693_logged_out_actor_accepted_without_logout_invalidates_exchange() {
    let (app, state) = test_app().await;

    let org = create_test_org(&state.store, "actor-no-policy.example").await;
    // The org has NO active policies — `logout_invalidates_exchange` is not
    // installed, so the actor path's temporal gate is a no-op.

    let attacker = create_test_user_in_org(
        &state.store,
        "attacker-no-policy@example.com",
        &org.id,
        false,
    )
    .await;
    let attacker_auth = create_test_authenticator(&state.store, &attacker.id).await;
    let client = create_test_oauth_client(&state.store, &attacker.id).await;
    let (attacker_token, _) =
        issue_oauth_access_token(&app, &state, &attacker, &attacker_auth, &client).await;

    let victim =
        create_test_user_in_org(&state.store, "victim-no-policy@example.com", &org.id, false).await;
    let victim_auth = create_test_authenticator(&state.store, &victim.id).await;
    let (victim_token, _) =
        issue_oauth_access_token(&app, &state, &victim, &victim_auth, &client).await;
    // The victim has logged out, but the policy is not enabled, so the
    // Logout audit event must not block the exchange.
    seed_login_success(&state, &victim.id, 30).await;
    seed_logout(&state, &victim.id, 10).await;

    let auth_header = client.basic_auth_header();
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={attacker_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &actor_token={victim_token}\
             &actor_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "without logout_invalidates_exchange enabled the logged-out actor \
         must still be accepted: {body}"
    );
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert!(
        response.get("access_token").is_some(),
        "exchange must issue a token: {body}"
    );
}

// ========================================================================
// Supplementary coverage for the guarantees the original three tests did
// not directly assert: the *subject*-side rejection, the org-less actor
// exemption, and the re-login remediation path.
// ========================================================================

/// Subject path still blocks a logged-out subject under the policy.
///
/// The same pre-logout token presented as the `subject_token` (no
/// `actor_token`) under an org with `logout_invalidates_exchange` enabled
/// MUST be rejected. This is the pre-existing behavior of
/// `evaluate_exchange_policies` (which has always evaluated the subject);
/// the fix must not weaken it. Confirms the asymmetry described in the bug
/// report: the subject half was never broken, only the actor half.
#[tokio::test]
async fn test_rfc8693_logged_out_subject_rejected_under_logout_invalidates_exchange() {
    let (app, state) = test_app().await;

    let org = create_test_org(&state.store, "subject-logout.invalidates.example").await;
    db::set_preconfigured_active(
        &state.store,
        &org.id,
        vec!["logout_invalidates_exchange".to_string()],
    )
    .await
    .expect("enable logout_invalidates_exchange");

    let victim =
        create_test_user_in_org(&state.store, "victim-subject@example.com", &org.id, false).await;
    let victim_auth = create_test_authenticator(&state.store, &victim.id).await;
    let client = create_test_oauth_client(&state.store, &victim.id).await;
    let (victim_token, _) =
        issue_oauth_access_token(&app, &state, &victim, &victim_auth, &client).await;
    // The victim's access-token session row is still present (browser-only
    // logout deletes the cookie row, not the access-token row), but a
    // `Logout` has occurred since their last `Login` — the signal the
    // subject path's `evaluate_exchange_policies` consumes.
    seed_login_success(&state, &victim.id, 30).await;
    seed_logout(&state, &victim.id, 10).await;

    let auth_header = client.basic_auth_header();
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={victim_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "exchange with a logged-out subject must be rejected: {body}"
    );
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(
        error["error"], "invalid_request",
        "logged-out subject must report invalid_request: {body}"
    );
}

/// An actor whose `user.org_id` is `None` is exempt from the actor
/// policy gate, mirroring the subject path, which skips
/// `evaluate_exchange_policies` when `subject_user.org_id` is `None`.
///
/// The policy is per-org, so a user with no org has no active config to
/// consult. The fix's `if let Some(ref actor_org_id) = actor_user.org_id`
/// guard skips the evaluation entirely. Even with a seeded `Logout`, an
/// org-less actor's token MUST be accepted — guards against the fix
/// accidentally denying actor tokens for users with no org.
#[tokio::test]
async fn test_rfc8693_org_less_actor_exempt_from_logout_invalidates_exchange() {
    let (app, state) = test_app().await;

    // Subject: also org-less, since delegation never crosses an org
    // boundary and an org-less actor pairs only with an org-less subject
    // (#1617).
    let subject = create_test_user(&state.store, "org-less-subject@example.com").await;
    let subject_auth = create_test_authenticator(&state.store, &subject.id).await;
    let client = create_test_oauth_client(&state.store, &subject.id).await;
    let (subject_token, _) =
        issue_oauth_access_token(&app, &state, &subject, &subject_auth, &client).await;
    seed_login_success(&state, &subject.id, 30).await;

    // Actor: NO org (create_test_user does not set org_id), with a seeded
    // Login+Logout. Because `actor_user.org_id` is `None`, the actor policy
    // gate is skipped — the exchange MUST succeed.
    let actor = create_test_user(&state.store, "org-less-actor@example.com").await;
    let actor_auth = create_test_authenticator(&state.store, &actor.id).await;
    let (actor_token, _) =
        issue_oauth_access_token(&app, &state, &actor, &actor_auth, &client).await;
    seed_login_success(&state, &actor.id, 30).await;
    seed_logout(&state, &actor.id, 10).await;

    let auth_header = client.basic_auth_header();
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={subject_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &actor_token={actor_token}\
             &actor_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "an org-less actor must be exempt from logout_invalidates_exchange: {body}"
    );
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert!(
        response.get("access_token").is_some(),
        "exchange must issue a token for the org-less actor: {body}"
    );
}

/// Re-login after logout re-enables the actor.
///
/// The `logout_invalidates_exchange` policy's `since` idiom
/// (`!Logout since Login{result:true}`) re-anchors on a new
/// `Login{result:true}` recorded AFTER the `Logout`, so the forbid stops
/// firing. A `Login` → `Logout` → `Login{result:true}` sequence for the
/// actor MUST allow the subsequent exchange — the policy's designed
/// remediation path.
#[tokio::test]
async fn test_rfc8693_relogin_after_logout_re_enables_actor() {
    let (app, state) = test_app().await;

    let org = create_test_org(&state.store, "relogin.invalidates.example").await;
    db::set_preconfigured_active(
        &state.store,
        &org.id,
        vec!["logout_invalidates_exchange".to_string()],
    )
    .await
    .expect("enable logout_invalidates_exchange");

    let subject =
        create_test_user_in_org(&state.store, "subject-relogin@example.com", &org.id, false).await;
    let subject_auth = create_test_authenticator(&state.store, &subject.id).await;
    let client = create_test_oauth_client(&state.store, &subject.id).await;
    let (subject_token, _) =
        issue_oauth_access_token(&app, &state, &subject, &subject_auth, &client).await;
    seed_login_success(&state, &subject.id, 30).await;

    let actor =
        create_test_user_in_org(&state.store, "actor-relogin@example.com", &org.id, false).await;
    let actor_auth = create_test_authenticator(&state.store, &actor.id).await;
    let (actor_token, _) =
        issue_oauth_access_token(&app, &state, &actor, &actor_auth, &client).await;
    // Login → Logout → Login{result:true}: the re-anchoring login is the
    // most recent event, so the `!Logout since Login{result:true}` idiom
    // no longer holds and the forbid does not fire.
    seed_login_success(&state, &actor.id, 30).await;
    seed_logout(&state, &actor.id, 20).await;
    seed_login_success(&state, &actor.id, 1).await;

    let auth_header = client.basic_auth_header();
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={subject_token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &actor_token={actor_token}\
             &actor_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header)],
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "a re-login after logout must re-enable the actor: {body}"
    );
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let exchanged_token = response["access_token"]
        .as_str()
        .expect("access_token present");
    let claims = decode_jwt_payload(exchanged_token);
    assert_eq!(
        claims["act"]["sub"], "actor-relogin@example.com",
        "the re-logged-in actor must appear in the act claim: {body}"
    );
}

// ========================================================================
// Sender-constrained subject and actor tokens
// ========================================================================
//
// RFC 8693 §1 leaves proof-of-possession to deployment policy. Vouch applies
// the RFC 9449 §7.1 resource-server check to the tokens an exchange consumes:
// a sender-constrained subject or actor token is accepted only with the key
// its `cnf` names, and the issued token stays bound to that key.

/// A hardware-verified subject token bound to a fresh DPoP key, with that key.
async fn dpop_bound_subject(
    state: &std::sync::Arc<crate::AppState>,
    label: &str,
) -> (String, EcdsaKeyPair, serde_json::Value) {
    let user = create_test_user(&state.store, &format!("{label}@example.com")).await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let (key, jwk) = generate_dpop_key_pair();
    let jkt = dpop_jkt(&jwk);
    let token = create_test_session_with(
        state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            binding: test_utils::TestBinding::Dpop(&jkt),
            ..Default::default()
        },
    )
    .await;
    (token, key, jwk)
}

/// A DPoP proof for `POST /oauth/token` signed by `key`, carrying a fresh
/// server nonce.
async fn token_endpoint_proof(
    app: &axum::Router,
    state: &std::sync::Arc<crate::AppState>,
    key: &EcdsaKeyPair,
    jwk: &serde_json::Value,
) -> String {
    let token_uri = format!("{}/oauth/token", state.config().base_url);
    let nonce = acquire_dpop_nonce(app, key, jwk, "POST", &token_uri).await;
    create_dpop_proof(key, jwk, "POST", &token_uri, Some(&nonce), None)
}

/// The advisory's reproduction: an unauthenticated dynamic registration of a
/// non-FAPI token-exchange client, then an exchange of a DPoP-bound subject
/// token with no DPoP proof. RFC 8693 §2.2.2: an unacceptable subject token
/// MUST be reported as `invalid_request`. Neither token type may be minted.
#[tokio::test]
async fn test_exchange_rejects_dpop_bound_subject_without_proof() {
    let (app, state) = test_app().await;
    let (subject, _key, _jwk) = dpop_bound_subject(&state, "bound-no-proof").await;

    let registration = serde_json::json!({
        "client_name": "probe",
        "grant_types": ["urn:ietf:params:oauth:grant-type:token-exchange"],
        "response_types": [],
        "token_endpoint_auth_method": "client_secret_basic",
    });
    let (status, body) =
        http_post_json(&app, "/oauth/register", &registration.to_string(), &[]).await;
    assert_eq!(status, StatusCode::CREATED, "registration: {body}");
    let registered: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!(
            "{}:{}",
            registered["client_id"].as_str().expect("client_id"),
            registered["client_secret"].as_str().expect("client_secret"),
        ))
    );

    for requested in [
        "urn:ietf:params:oauth:token-type:access_token",
        ID_TOKEN_TYPE,
    ] {
        let (status, body) = http_post_form(
            &app,
            "/oauth/token",
            &format!(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
                 &subject_token={subject}\
                 &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
                 &requested_token_type={requested}"
            ),
            &[("Authorization", &basic)],
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "a DPoP-bound subject token must not be exchanged without a proof \
             ({requested}): {body}"
        );
        let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert_eq!(error["error"], "invalid_request", "{body}");
        assert!(
            error["error_description"]
                .as_str()
                .is_some_and(|d| d.starts_with("subject_token:")),
            "the error must name the subject token: {body}"
        );
    }
}

/// A proof signed by a different key does not prove possession of the
/// subject token's key, and must not rebind the token to the new key.
#[tokio::test]
async fn test_exchange_rejects_dpop_bound_subject_with_other_key() {
    let (app, state) = test_app().await;
    let (subject, _key, _jwk) = dpop_bound_subject(&state, "bound-other-key").await;
    let owner = create_test_user(&state.store, "bound-other-key-client@example.com").await;
    let client = create_test_oauth_client(&state.store, &owner.id).await;
    let (other_key, other_jwk) = generate_dpop_key_pair();
    let proof = token_endpoint_proof(&app, &state, &other_key, &other_jwk).await;

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={subject}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[
            ("Authorization", &client.basic_auth_header()),
            ("DPoP", &proof),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(error["error"], "invalid_request", "{body}");
    assert_eq!(
        error["error_description"],
        "subject_token: DPoP proof key does not match token binding"
    );
}

/// The holder of the subject token's key may exchange it. The issued access
/// token stays bound to that key, so it is refused as a bearer token; an ID
/// token (the CLI's WIF path) is still issued.
#[tokio::test]
async fn test_exchange_of_dpop_bound_subject_with_matching_proof_stays_bound() {
    let (app, state) = test_app().await;
    let (subject, key, jwk) = dpop_bound_subject(&state, "bound-matching").await;
    let owner = create_test_user(&state.store, "bound-matching-client@example.com").await;
    let client = create_test_oauth_client(&state.store, &owner.id).await;
    let auth_header = client.basic_auth_header();

    let proof = token_endpoint_proof(&app, &state, &key, &jwk).await;
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={subject}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &auth_header), ("DPoP", &proof)],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(response["token_type"], "DPoP", "{body}");
    let issued = response["access_token"].as_str().expect("access_token");
    assert_eq!(
        decode_jwt_payload(issued)["cnf"]["jkt"],
        dpop_jkt(&jwk),
        "the exchanged token must stay bound to the subject token's key"
    );

    let (status, body) = http_get(
        &app,
        "/api/v1/applications",
        &[("Authorization", &format!("Bearer {issued}"))],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the exchanged token must not work as a bearer token: {body}"
    );
    assert!(
        body.contains("Sender-constrained tokens must use DPoP authorization scheme"),
        "the refusal must be the sender-constraint check: {body}"
    );

    let proof = token_endpoint_proof(&app, &state, &key, &jwk).await;
    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={subject}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &requested_token_type={ID_TOKEN_TYPE}"
        ),
        &[("Authorization", &auth_header), ("DPoP", &proof)],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "ID-token exchange with the key: {body}"
    );
}

/// A certificate-bound subject token is exchanged only over a connection
/// presenting that certificate, whether or not the requesting client opted
/// into certificate-bound tokens, and the issued token keeps the binding.
#[tokio::test]
async fn test_exchange_of_mtls_bound_subject_requires_its_certificate() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "bound-mtls@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let cert_der = test_utils::test_client_ca().issue("bound-mtls");
    let thumbprint = cert_thumbprint(&cert_der);
    let subject = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            binding: test_utils::TestBinding::Mtls(&thumbprint),
            ..Default::default()
        },
    )
    .await;
    let client = create_test_oauth_client(&state.store, &user.id).await;
    let auth_header = client.basic_auth_header();
    let form = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
         &subject_token={subject}\
         &subject_token_type=urn:ietf:params:oauth:token-type:access_token"
    );

    let other_der = test_utils::test_client_ca().issue("bound-mtls-other");
    for (cert, expected) in [
        (
            None,
            "subject_token: mTLS certificate required for certificate-bound token",
        ),
        (
            Some(other_der),
            "subject_token: Client certificate does not match token binding",
        ),
    ] {
        let (status, body) = http_post_form_with_cert(
            &app,
            "/oauth/token",
            &form,
            &[("Authorization", &auth_header)],
            cert,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert_eq!(error["error_description"], expected, "{body}");
    }

    let (status, body) = http_post_form_with_cert(
        &app,
        "/oauth/token",
        &form,
        &[("Authorization", &auth_header)],
        Some(cert_der),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let issued = response["access_token"].as_str().expect("access_token");
    assert_eq!(
        decode_jwt_payload(issued)["cnf"]["x5t#S256"],
        thumbprint.as_str(),
        "the exchanged token must stay bound to the subject token's certificate"
    );
}

/// A DPoP-bound actor token proves the actor only with the actor's key.
#[tokio::test]
async fn test_exchange_rejects_dpop_bound_actor_without_proof() {
    let (app, state) = test_app().await;
    let subject_user = create_test_user(&state.store, "actor-bound-subject@example.com").await;
    let subject_auth = create_test_authenticator(&state.store, &subject_user.id).await;
    let subject = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &subject_user.id,
            email: &subject_user.email,
            auth_id: Some(&subject_auth),
            ..Default::default()
        },
    )
    .await;
    let (actor, _key, _jwk) = dpop_bound_subject(&state, "actor-bound-actor").await;
    let client = create_test_oauth_client(&state.store, &subject_user.id).await;

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
             &subject_token={subject}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &actor_token={actor}\
             &actor_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
        &[("Authorization", &client.basic_auth_header())],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    assert_eq!(
        error["error_description"],
        "actor_token: Missing DPoP proof header for sender-constrained token"
    );
}

/// Form body for an access-token exchange, with `extra` appended verbatim.
fn exchange_form(subject_token: &str, extra: &str) -> String {
    format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
         &subject_token={subject_token}\
         &subject_token_type=urn:ietf:params:oauth:token-type:access_token{extra}"
    )
}

/// The `error_description` of a 400 exchange response.
fn exchange_rejection(status: StatusCode, body: &str) -> String {
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let error: serde_json::Value = serde_json::from_str(body).expect("Valid JSON");
    assert_eq!(error["error"], "invalid_request", "{body}");
    error["error_description"]
        .as_str()
        .expect("error_description")
        .to_string()
}

/// An unbound, hardware-verified access token for a fresh user.
async fn unbound_token(state: &std::sync::Arc<crate::AppState>, label: &str) -> String {
    let user = create_test_user(&state.store, &format!("{label}@example.com")).await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    create_test_session_with(
        state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            ..Default::default()
        },
    )
    .await
}

/// A DPoP-bound subject token presented with a client certificate but no
/// DPoP proof: DPoP takes precedence, so the certificate proves nothing.
#[tokio::test]
async fn test_exchange_rejects_dpop_bound_subject_with_only_certificate() {
    let (app, state) = test_app().await;
    let (subject, _key, _jwk) = dpop_bound_subject(&state, "bound-cert-only").await;
    let owner = create_test_user(&state.store, "bound-cert-only-client@example.com").await;
    let client = create_test_oauth_client(&state.store, &owner.id).await;

    let (status, body) = http_post_form_with_cert(
        &app,
        "/oauth/token",
        &exchange_form(&subject, ""),
        &[("Authorization", &client.basic_auth_header())],
        Some(test_utils::test_client_ca().issue("bound-cert-only")),
    )
    .await;
    assert_eq!(
        exchange_rejection(status, &body),
        "subject_token: Missing DPoP proof header for sender-constrained token"
    );
}

/// An ID token (the WIF path) is minted only for the holder of the subject
/// token's key.
#[tokio::test]
async fn test_exchange_rejects_id_token_request_with_other_key() {
    let (app, state) = test_app().await;
    let (subject, _key, _jwk) = dpop_bound_subject(&state, "bound-id-token-other").await;
    let owner = create_test_user(&state.store, "bound-id-token-client@example.com").await;
    let client = create_test_oauth_client(&state.store, &owner.id).await;
    let (other_key, other_jwk) = generate_dpop_key_pair();
    let proof = token_endpoint_proof(&app, &state, &other_key, &other_jwk).await;

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &exchange_form(&subject, &format!("&requested_token_type={ID_TOKEN_TYPE}")),
        &[
            ("Authorization", &client.basic_auth_header()),
            ("DPoP", &proof),
        ],
    )
    .await;
    assert_eq!(
        exchange_rejection(status, &body),
        "subject_token: DPoP proof key does not match token binding"
    );
}

/// A client registered for DPoP-bound tokens (RFC 9449 §5
/// `dpop_bound_access_tokens`) cannot receive a certificate-bound token, so
/// it may not exchange a certificate-bound subject token.
#[tokio::test]
async fn test_exchange_rejects_certificate_bound_subject_for_dpop_client() {
    let (app, state) = test_app().await;
    let user = create_test_user(&state.store, "dpop-client-mtls-subject@example.com").await;
    let auth_id = create_test_authenticator(&state.store, &user.id).await;
    let cert_der = test_utils::test_client_ca().issue("dpop-client-mtls-subject");
    let thumbprint = cert_thumbprint(&cert_der);
    let subject = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &user.id,
            email: &user.email,
            auth_id: Some(&auth_id),
            binding: test_utils::TestBinding::Mtls(&thumbprint),
            ..Default::default()
        },
    )
    .await;
    let client = test_utils::create_test_client(
        &state.store,
        &user.id,
        test_utils::TestClientSpec {
            dpop_bound_access_tokens: true,
            ..Default::default()
        },
    )
    .await;
    let (key, jwk) = generate_dpop_key_pair();
    let proof = token_endpoint_proof(&app, &state, &key, &jwk).await;

    let (status, body) = http_post_form_with_cert(
        &app,
        "/oauth/token",
        &exchange_form(&subject, ""),
        &[
            ("Authorization", &client.basic_auth_header()),
            ("DPoP", &proof),
        ],
        Some(cert_der),
    )
    .await;
    assert_eq!(
        exchange_rejection(status, &body),
        "subject_token: client requires DPoP-bound access tokens, \
         but the token is certificate-bound"
    );
}

/// RFC 8693 §4.4 `may_act` is how a subject token authorizes an actor that
/// does not hold its key. Vouch does not implement `may_act`, so a
/// sender-constrained subject token cannot be delegated, even by a request
/// that proves the subject's key.
#[tokio::test]
async fn test_exchange_rejects_delegation_of_bound_subject() {
    let (app, state) = test_app().await;
    let (subject, key, jwk) = dpop_bound_subject(&state, "delegate-bound-subject").await;
    let actor = unbound_token(&state, "delegate-bound-subject-actor").await;
    let owner = create_test_user(&state.store, "delegate-bound-client@example.com").await;
    let client = create_test_oauth_client(&state.store, &owner.id).await;
    let proof = token_endpoint_proof(&app, &state, &key, &jwk).await;

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &exchange_form(
            &subject,
            &format!(
                "&actor_token={actor}\
                 &actor_token_type=urn:ietf:params:oauth:token-type:access_token"
            ),
        ),
        &[
            ("Authorization", &client.basic_auth_header()),
            ("DPoP", &proof),
        ],
    )
    .await;
    assert_eq!(
        exchange_rejection(status, &body),
        "subject_token: a sender-constrained subject token cannot be delegated"
    );
}

/// RFC 8693 §2.1: the actor "will be the party that is authorized to use the
/// requested security token". A DPoP-bound actor proves its key, and the
/// issued token is bound to it.
#[tokio::test]
async fn test_delegated_token_is_bound_to_dpop_actor_key() {
    let (app, state) = test_app().await;
    let subject = unbound_token(&state, "delegate-dpop-subject").await;
    let (actor, key, jwk) = dpop_bound_subject(&state, "delegate-dpop-actor").await;
    let owner = create_test_user(&state.store, "delegate-dpop-client@example.com").await;
    let client = create_test_oauth_client(&state.store, &owner.id).await;
    let proof = token_endpoint_proof(&app, &state, &key, &jwk).await;

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &exchange_form(
            &subject,
            &format!(
                "&actor_token={actor}\
                 &actor_token_type=urn:ietf:params:oauth:token-type:access_token"
            ),
        ),
        &[
            ("Authorization", &client.basic_auth_header()),
            ("DPoP", &proof),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let issued = response["access_token"].as_str().expect("access_token");
    assert_eq!(decode_jwt_payload(issued)["cnf"]["jkt"], dpop_jkt(&jwk));
}

/// A certificate-bound actor is bound into the issued token even when the
/// requesting client did not opt into certificate-bound tokens.
#[tokio::test]
async fn test_delegated_token_is_bound_to_certificate_actor() {
    let (app, state) = test_app().await;
    let subject = unbound_token(&state, "delegate-mtls-subject").await;
    let actor_user = create_test_user(&state.store, "delegate-mtls-actor@example.com").await;
    let actor_auth = create_test_authenticator(&state.store, &actor_user.id).await;
    let cert_der = test_utils::test_client_ca().issue("delegate-mtls-actor");
    let thumbprint = cert_thumbprint(&cert_der);
    let actor = create_test_session_with(
        &state,
        TestSessionSpec {
            user_id: &actor_user.id,
            email: &actor_user.email,
            auth_id: Some(&actor_auth),
            binding: test_utils::TestBinding::Mtls(&thumbprint),
            ..Default::default()
        },
    )
    .await;
    let client = create_test_oauth_client(&state.store, &actor_user.id).await;
    let form = exchange_form(
        &subject,
        &format!(
            "&actor_token={actor}\
             &actor_token_type=urn:ietf:params:oauth:token-type:access_token"
        ),
    );
    let auth_header = client.basic_auth_header();

    let (status, body) = http_post_form_with_cert(
        &app,
        "/oauth/token",
        &form,
        &[("Authorization", &auth_header)],
        None,
    )
    .await;
    assert_eq!(
        exchange_rejection(status, &body),
        "actor_token: mTLS certificate required for certificate-bound token"
    );

    let (status, body) = http_post_form_with_cert(
        &app,
        "/oauth/token",
        &form,
        &[("Authorization", &auth_header)],
        Some(cert_der),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let response: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
    let issued = response["access_token"].as_str().expect("access_token");
    assert_eq!(
        decode_jwt_payload(issued)["cnf"]["x5t#S256"],
        thumbprint.as_str()
    );
}

/// A DPoP-bound actor token is refused with a proof from a different key.
#[tokio::test]
async fn test_exchange_rejects_dpop_bound_actor_with_other_key() {
    let (app, state) = test_app().await;
    let subject = unbound_token(&state, "delegate-other-key-subject").await;
    let (actor, _key, _jwk) = dpop_bound_subject(&state, "delegate-other-key-actor").await;
    let owner = create_test_user(&state.store, "delegate-other-key-client@example.com").await;
    let client = create_test_oauth_client(&state.store, &owner.id).await;
    let (other_key, other_jwk) = generate_dpop_key_pair();
    let proof = token_endpoint_proof(&app, &state, &other_key, &other_jwk).await;

    let (status, body) = http_post_form(
        &app,
        "/oauth/token",
        &exchange_form(
            &subject,
            &format!(
                "&actor_token={actor}\
                 &actor_token_type=urn:ietf:params:oauth:token-type:access_token"
            ),
        ),
        &[
            ("Authorization", &client.basic_auth_header()),
            ("DPoP", &proof),
        ],
    )
    .await;
    assert_eq!(
        exchange_rejection(status, &body),
        "actor_token: DPoP proof key does not match token binding"
    );
}
