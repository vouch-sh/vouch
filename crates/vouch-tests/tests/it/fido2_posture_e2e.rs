// SPDX-License-Identifier: Apache-2.0 OR MIT
//! End-to-end FIDO2 assertion grant tests with device posture policies.
//!
//! These tests exercise the full `/oauth/fido2/challenge` → `/oauth/token`
//! (FIDO2 assertion grant) flow using the software `IntegrationMockDevice`,
//! with the OsRecency posture policy active. They verify that the bug fix
//! (comparing `os_build` instead of `os_version` for Windows) works
//! end-to-end through the policy gate in `fido2_grant.rs`.

#![expect(
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test code: panicking on an assertion failure is the point"
)]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use vouch_server::db::{self, CreateAuthenticatorParams};
use vouch_server::test_utils::TestHarness;
use vouch_tests::IntegrationMockDevice;

// ── Helpers ──────────────────────────────────────────────────────────────

use vouch_server::db::TokenEndpointAuthMethod;
use vouch_server::infra::metrics;
/// Build a `private_key_jwt` client assertion (ES256 JWT) for the token endpoint.
use vouch_server::test_utils::build_client_assertion;
use vouch_server::test_utils::{self, TestOAuthClient};

/// Create an OAuth client configured for `private_key_jwt` with inline JWKS.
/// `resource_uris` is the client's RFC 8707 resource allowlist.
async fn create_jwt_client(
    harness: &TestHarness,
    user_id: &str,
    resource_uris: &[&str],
) -> (TestOAuthClient, Vec<u8>) {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    use vouch_server::test_utils::{TestClientSpec, TestJwks};

    let rng = aws_lc_rs::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .expect("generate ES256 key");
    let pkcs8 = pkcs8.as_ref().to_vec();

    let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8)
        .expect("parse ES256 key");

    // Build JWKS from the public key
    let public_key_bytes = key_pair.public_key().as_ref();
    let x = URL_SAFE_NO_PAD.encode(&public_key_bytes[1..33]);
    let y = URL_SAFE_NO_PAD.encode(&public_key_bytes[33..65]);
    let jwks = serde_json::json!({
        "keys": [{
            "kty": "EC",
            "crv": "P-256",
            "alg": "ES256",
            "kid": "test-key-1",
            "x": x,
            "y": y,
        }]
    });

    let client = test_utils::create_test_client(
        &harness.state.store,
        user_id,
        TestClientSpec {
            name: "FIDO2 Grant Test Client".to_string(),
            jwks: TestJwks::Custom(jwks),
            token_endpoint_auth_method: Some(TokenEndpointAuthMethod::PrivateKeyJwt),
            resource_uris: resource_uris.iter().map(|r| (*r).to_string()).collect(),
            ..Default::default()
        },
    )
    .await;

    (client, pkcs8)
}

/// Register a mock FIDO2 device as an authenticator for a user in the DB.
async fn register_mock_device_in_db(
    harness: &TestHarness,
    user_id: &str,
    device: &IntegrationMockDevice,
) -> String {
    let user_handle = uuid::Uuid::parse_str(user_id)
        .expect("user_id must be a UUID")
        .as_bytes()
        .to_vec();

    db::create_authenticator(
        &harness.state.store,
        &CreateAuthenticatorParams {
            user_id,
            name: "Mock FIDO2 Key",
            credential_id: &device.credential_id(),
            public_key: &device.inner_public_key_cose(),
            aaguid: None,
            user_handle: Some(&user_handle),
            attestation_verified: false,
            counter: 0,
        },
    )
    .await
    .expect("Failed to create authenticator for mock device")
}

/// Get a challenge + state JWT from `/oauth/fido2/challenge`, authenticating
/// as `client` via `private_key_jwt` so the returned state is bound to the
/// client that will redeem it.
async fn get_challenge(
    harness: &TestHarness,
    client: &TestOAuthClient,
    pkcs8: &[u8],
) -> (Vec<u8>, String) {
    let client_assertion = build_client_assertion(
        &client.client_id,
        "https://test.example.com/oauth/token",
        pkcs8,
        None,
    );
    let body = format!(
        "client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer\
         &client_assertion={client_assertion}"
    );
    let response = harness
        .post_form("/oauth/fido2/challenge", &body)
        .await
        .expect("Failed to get challenge");
    assert_eq!(response.status, 200, "Challenge endpoint must return 200");
    let resp: serde_json::Value = response.json().expect("Valid JSON");
    let challenge_str = resp["challenge"]
        .as_str()
        .expect("challenge must be a string");
    let state = resp["state"]
        .as_str()
        .expect("state must be a string")
        .to_string();
    // Challenge is base64url-encoded
    let challenge = URL_SAFE_NO_PAD
        .decode(challenge_str)
        .expect("challenge must be valid base64url");
    (challenge, state)
}

/// Everything a FIDO2 assertion exchange needs, bundled so call sites read
/// as named fields instead of eight positional arguments.
struct AssertionExchange<'a> {
    harness: &'a TestHarness,
    device: &'a IntegrationMockDevice,
    challenge: &'a [u8],
    state_jwt: &'a str,
    user_id: &'a str,
    client: &'a TestOAuthClient,
    pkcs8: &'a [u8],
    authorization_details: Option<&'a str>,
    resource: Option<&'a str>,
}

/// Build the assertion payload and exchange it for an access token.
async fn exchange_fido2_assertion(
    AssertionExchange {
        harness,
        device,
        challenge,
        state_jwt,
        user_id,
        client,
        pkcs8,
        authorization_details,
        resource,
    }: AssertionExchange<'_>,
) -> (u16, serde_json::Value) {
    // The mock device signs the assertion
    let auth_result = device
        .authenticate("test.example.com", challenge)
        .expect("Mock device authentication failed");

    // user_handle must be the UUID bytes of the user_id
    let user_handle = uuid::Uuid::parse_str(user_id)
        .expect("user_id must be a UUID")
        .as_bytes()
        .to_vec();

    let assertion_payload = serde_json::json!({
        "state": state_jwt,
        "credential_id": URL_SAFE_NO_PAD.encode(&auth_result.credential_id),
        "authenticator_data": URL_SAFE_NO_PAD.encode(&auth_result.authenticator_data),
        "signature": URL_SAFE_NO_PAD.encode(&auth_result.signature),
        "client_data_json": URL_SAFE_NO_PAD.encode(&auth_result.client_data_json),
        "user_handle": URL_SAFE_NO_PAD.encode(&user_handle),
    });
    let assertion =
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&assertion_payload).expect("JSON encode"));

    let client_assertion = build_client_assertion(
        &client.client_id,
        "https://test.example.com/oauth/token",
        pkcs8,
        None,
    );

    let mut body = format!(
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Afido2-assertion\
         &assertion={assertion}\
         &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer\
         &client_assertion={client_assertion}"
    );
    if let Some(resource) = resource {
        body.push_str(&format!("&resource={}", urlencoding::encode(resource)));
    }
    if let Some(ad) = authorization_details {
        body.push_str(&format!(
            "&authorization_details={}",
            urlencoding::encode(ad)
        ));
    }

    let response = harness
        .post_form("/oauth/token", &body)
        .await
        .expect("Failed to post token");
    let status = response.status.as_u16();
    let json: serde_json::Value = response.json().unwrap_or(serde_json::Value::Null);
    (status, json)
}

/// Return the `oauth_token_issued` audit event(s) for `user_id`.
///
/// `record_oauth_event` is awaited before `/oauth/token` returns its
/// response, so the row is already visible by the time the caller queries.
async fn token_issued_events(harness: &TestHarness, user_id: &str) -> Vec<db::AuditEvent> {
    harness
        .state
        .audit
        .query_events(&db::AuditEventFilter {
            event_types: Some(vec!["oauth_token_issued".to_string()]),
            user_id: Some(user_id.to_string()),
            ..Default::default()
        })
        .await
        .expect("query audit events")
}

// ── Tests ────────────────────────────────────────────────────────────────

/// Windows 11 24H2 with OsRecency active must successfully obtain a token.
///
/// Before the fix, the 4-component `os_version` ("10.0.26100.0") caused
/// `semver()` to error, which propagated through `||` and denied the grant.
/// After the fix, the policy compares `int(os_build) >= 26100`, which works.
#[tokio::test]
async fn test_fido2_grant_windows_24h2_os_recency_passes() {
    let harness = TestHarness::new().await;

    // Set up an org + user + authenticator
    let org = harness
        .create_org("windows-24h2.example.com")
        .await
        .expect("Failed to create org");
    let user = harness
        .create_user_in_org("win-24h2@example.com", &org.id, false)
        .await
        .expect("Failed to create user");

    // Register the mock device in the DB
    let device = IntegrationMockDevice::new();
    let _auth_id = register_mock_device_in_db(&harness, &user.id, &device).await;

    // Activate the OsRecency preconfigured policy for this org
    db::set_preconfigured_active(
        &harness.state.store,
        &org.id,
        vec!["os_recency".to_string()],
    )
    .await
    .expect("Failed to activate OsRecency");

    // Create a JWT client for private_key_jwt auth
    let (client, pkcs8) = create_jwt_client(&harness, &user.id, &[]).await;

    // Get a challenge
    let (challenge, state) = get_challenge(&harness, &client, &pkcs8).await;

    // Build Windows 11 24H2 posture (4-component os_version + os_build)
    let posture_json = serde_json::json!([{
        "type": "device_posture",
        "posture_version": 1,
        "os": "windows",
        "os_version": "10.0.26100.0",
        "os_build": "26100",
    }])
    .to_string();

    // Exchange the FIDO2 assertion with the posture data
    let (status, json) = exchange_fido2_assertion(AssertionExchange {
        harness: &harness,
        device: &device,
        challenge: &challenge,
        state_jwt: &state,
        user_id: &user.id,
        client: &client,
        pkcs8: &pkcs8,
        authorization_details: Some(&posture_json),
        resource: None,
    })
    .await;

    assert_eq!(
        status, 200,
        "Windows 11 24H2 FIDO2 grant with OsRecency must succeed. Response: {json}"
    );
    assert!(
        json.get("access_token").is_some(),
        "Should have access_token: {json}"
    );
}

/// Windows 11 23H2 (build 22631) with OsRecency active must be denied.
#[tokio::test]
async fn test_fido2_grant_windows_23h2_os_recency_denied() {
    let harness = TestHarness::new().await;

    let org = harness
        .create_org("windows-23h2.example.com")
        .await
        .expect("Failed to create org");
    let user = harness
        .create_user_in_org("win-23h2@example.com", &org.id, false)
        .await
        .expect("Failed to create user");

    let device = IntegrationMockDevice::new();
    let _auth_id = register_mock_device_in_db(&harness, &user.id, &device).await;

    db::set_preconfigured_active(
        &harness.state.store,
        &org.id,
        vec!["os_recency".to_string()],
    )
    .await
    .expect("Failed to activate OsRecency");

    let (client, pkcs8) = create_jwt_client(&harness, &user.id, &[]).await;
    let (challenge, state) = get_challenge(&harness, &client, &pkcs8).await;

    // Windows 11 23H2 (build 22631) — below the 26100 threshold
    let posture_json = serde_json::json!([{
        "type": "device_posture",
        "posture_version": 1,
        "os": "windows",
        "os_version": "10.0.22631.0",
        "os_build": "22631",
    }])
    .to_string();

    let (status, json) = exchange_fido2_assertion(AssertionExchange {
        harness: &harness,
        device: &device,
        challenge: &challenge,
        state_jwt: &state,
        user_id: &user.id,
        client: &client,
        pkcs8: &pkcs8,
        authorization_details: Some(&posture_json),
        resource: None,
    })
    .await;

    assert_eq!(
        status, 400,
        "Windows 11 23H2 FIDO2 grant with OsRecency must be denied. Response: {json}"
    );
    let error = json["error"].as_str().unwrap_or("");
    assert!(
        error == "access_denied",
        "Expected access_denied, got: {error} (full: {json})"
    );
}

/// macOS 15 with OsRecency active must still pass (no regression).
#[tokio::test]
async fn test_fido2_grant_macos_15_os_recency_passes() {
    let harness = TestHarness::new().await;

    let org = harness
        .create_org("macos-15.example.com")
        .await
        .expect("Failed to create org");
    let user = harness
        .create_user_in_org("macos15@example.com", &org.id, false)
        .await
        .expect("Failed to create user");

    let device = IntegrationMockDevice::new();
    let _auth_id = register_mock_device_in_db(&harness, &user.id, &device).await;

    db::set_preconfigured_active(
        &harness.state.store,
        &org.id,
        vec!["os_recency".to_string()],
    )
    .await
    .expect("Failed to activate OsRecency");

    let (client, pkcs8) = create_jwt_client(&harness, &user.id, &[]).await;
    let (challenge, state) = get_challenge(&harness, &client, &pkcs8).await;

    // macOS 15.3.1 posture — os_build is absent on macOS (not collected)
    let posture_json = serde_json::json!([{
        "type": "device_posture",
        "posture_version": 1,
        "os": "macos",
        "os_version": "15.3.1",
    }])
    .to_string();

    let (status, json) = exchange_fido2_assertion(AssertionExchange {
        harness: &harness,
        device: &device,
        challenge: &challenge,
        state_jwt: &state,
        user_id: &user.id,
        client: &client,
        pkcs8: &pkcs8,
        authorization_details: Some(&posture_json),
        resource: None,
    })
    .await;

    assert_eq!(
        status, 200,
        "macOS 15.3.1 FIDO2 grant with OsRecency must succeed (no regression). Response: {json}"
    );
    assert!(
        json.get("access_token").is_some(),
        "Should have access_token: {json}"
    );
}

/// FIDO2 grant with no posture data but OsRecency active must be denied
/// (posture data is required when policies are active).
#[tokio::test]
async fn test_fido2_grant_os_recency_no_posture_denied() {
    let harness = TestHarness::new().await;

    let org = harness
        .create_org("no-posture.example.com")
        .await
        .expect("Failed to create org");
    let user = harness
        .create_user_in_org("no-posture@example.com", &org.id, false)
        .await
        .expect("Failed to create user");

    let device = IntegrationMockDevice::new();
    let _auth_id = register_mock_device_in_db(&harness, &user.id, &device).await;

    db::set_preconfigured_active(
        &harness.state.store,
        &org.id,
        vec!["os_recency".to_string()],
    )
    .await
    .expect("Failed to activate OsRecency");

    let (client, pkcs8) = create_jwt_client(&harness, &user.id, &[]).await;
    let (challenge, state) = get_challenge(&harness, &client, &pkcs8).await;

    // No authorization_details — posture data is required
    let (status, json) = exchange_fido2_assertion(AssertionExchange {
        harness: &harness,
        device: &device,
        challenge: &challenge,
        state_jwt: &state,
        user_id: &user.id,
        client: &client,
        pkcs8: &pkcs8,
        authorization_details: None,
        resource: None,
    })
    .await;

    assert_eq!(
        status, 400,
        "FIDO2 grant with OsRecency active but no posture data must be denied. Response: {json}"
    );
    let error = json["error"].as_str().unwrap_or("");
    assert!(
        error == "access_denied",
        "Expected access_denied, got: {error} (full: {json})"
    );
}

/// A successful FIDO2 grant records an `oauth_token_issued` audit event
/// carrying the user id and grant type.
#[tokio::test]
async fn test_fido2_grant_records_token_issued_audit_event() {
    let harness = TestHarness::new().await;
    let user = harness
        .create_user("issued-audit@example.com")
        .await
        .expect("Failed to create user");

    let device = IntegrationMockDevice::new();
    let _auth_id = register_mock_device_in_db(&harness, &user.id, &device).await;
    let (client, pkcs8) = create_jwt_client(&harness, &user.id, &[]).await;
    let (challenge, state) = get_challenge(&harness, &client, &pkcs8).await;

    let (status, json) = exchange_fido2_assertion(AssertionExchange {
        harness: &harness,
        device: &device,
        challenge: &challenge,
        state_jwt: &state,
        user_id: &user.id,
        client: &client,
        pkcs8: &pkcs8,
        authorization_details: None,
        resource: None,
    })
    .await;
    assert_eq!(status, 200, "FIDO2 grant must succeed: {json}");

    let rows = token_issued_events(&harness, &user.id).await;
    assert_eq!(
        rows.len(),
        1,
        "the grant must write exactly one oauth_token_issued row"
    );
    assert!(
        rows[0].data.contains("fido2-assertion"),
        "the audit payload must carry the grant type: {}",
        rows[0].data
    );

    // Both audit writes are awaited in flow order, so the UUIDv7 ids must
    // show the login before the token it authorized.
    let login_rows = harness
        .state
        .audit
        .query_events(&db::AuditEventFilter {
            event_types: Some(vec!["login_success".to_string()]),
            user_id: Some(user.id.clone()),
            ..Default::default()
        })
        .await
        .expect("query audit events");
    assert_eq!(
        login_rows.len(),
        1,
        "the grant must record one login_success"
    );
    assert!(
        login_rows[0].id < rows[0].id,
        "login_success ({}) must precede oauth_token_issued ({})",
        login_rows[0].id,
        rows[0].id
    );
}

/// A failure after the assertion verified is the server's: the grant answers
/// 500, records `login_failed` naming the verified user as a server fault,
/// and records no `login_success`, which temporal policies treat as proof of
/// a completed hardware login. The org-domain read before issuance fails
/// here because the org document no longer decodes.
#[tokio::test]
async fn test_fido2_grant_issuance_fault_records_server_fault_not_success() {
    let harness = TestHarness::new().await;
    let org = harness
        .create_org("issuance-fault.example.com")
        .await
        .expect("org");
    let user = harness
        .create_user_in_org("issuance-fault@issuance-fault.example.com", &org.id, false)
        .await
        .expect("user in org");

    let device = IntegrationMockDevice::new();
    let _auth_id = register_mock_device_in_db(&harness, &user.id, &device).await;
    let (client, pkcs8) = create_jwt_client(&harness, &user.id, &[]).await;
    let (challenge, state) = get_challenge(&harness, &client, &pkcs8).await;
    test_utils::corrupt_document(&harness.state.store, &org.id).await;

    let (status, json) = exchange_fido2_assertion(AssertionExchange {
        harness: &harness,
        device: &device,
        challenge: &challenge,
        state_jwt: &state,
        user_id: &user.id,
        client: &client,
        pkcs8: &pkcs8,
        authorization_details: None,
        resource: None,
    })
    .await;
    assert_eq!(
        status, 500,
        "a post-verification fault is a server error: {json}"
    );

    let events = |event_type: &str| {
        let filter = db::AuditEventFilter {
            event_types: Some(vec![event_type.to_string()]),
            ..Default::default()
        };
        let audit = harness.state.audit.clone();
        async move {
            audit
                .query_events(&filter)
                .await
                .expect("query audit events")
        }
    };
    assert!(
        events("login_success").await.is_empty(),
        "no login_success without an issued token"
    );
    let failed = events("login_failed").await;
    assert_eq!(failed.len(), 1, "one login_failed row: {failed:?}");
    assert_eq!(failed[0].user_id, None, "a server fault is not attributed");
    let data: serde_json::Value = serde_json::from_str(&failed[0].data).expect("event JSON");
    assert_eq!(data["fault_user_id"], user.id.as_str(), "{data}");
    assert!(token_issued_events(&harness, &user.id).await.is_empty());
}

/// The FIDO2 assertion grant must stamp the access-token `auth_time` claim
/// from the ceremony-receipt instant (`LoginAssertionResult::verified_at`),
/// not a fresh `Timestamp::now()` captured later in the handler — the
/// `LoginAssertionResult::verified_at` doc contract the browser-login and
/// device-code flows already honor.
///
/// This is the achievable analog of the device-code grant's
/// `test_device_grant_auth_time_is_ceremony_instant_not_poll_instant`. The
/// FIDO2 grant stamps `verified_at` inside `verify_assertion_inner` with no
/// `for_test`-style injection seam, so the assertion is range-bound to the
/// request window plus the `iat <= auth_time` ordering invariant, rather
/// than pinned to an injected instant. It catches regressions where the
/// claim is omitted, set to epoch, future-dated, or set outside the request
/// window; pinning the exact ceremony instant requires the test-seam
/// follow-up noted in the test plan.
#[tokio::test]
async fn test_fido2_grant_access_token_auth_time_is_ceremony_instant() {
    let harness = TestHarness::new().await;
    let user = harness
        .create_user("auth-time@example.com")
        .await
        .expect("Failed to create user");

    let device = IntegrationMockDevice::new();
    let _auth_id = register_mock_device_in_db(&harness, &user.id, &device).await;
    let (client, pkcs8) = create_jwt_client(&harness, &user.id, &[]).await;
    let (challenge, state) = get_challenge(&harness, &client, &pkcs8).await;

    // Bracket the exchange with integer-second wall-clock captures.
    // `iat` is stamped from the request's ArrivalTime (captured at middleware
    // before assertion verification); `auth_time` is stamped at ceremony
    // receipt inside `verify_login_assertion`. Both therefore fall inside
    // `[t_before, t_after]`, and `iat <= auth_time` must hold.
    let t_before = jiff::Timestamp::now().as_second();
    let (status, json) = exchange_fido2_assertion(AssertionExchange {
        harness: &harness,
        device: &device,
        challenge: &challenge,
        state_jwt: &state,
        user_id: &user.id,
        client: &client,
        pkcs8: &pkcs8,
        authorization_details: None,
        resource: None,
    })
    .await;
    let t_after = jiff::Timestamp::now().as_second();
    assert_eq!(status, 200, "FIDO2 grant must succeed: {json}");

    let access_token = json["access_token"]
        .as_str()
        .expect("access_token must be a JWT string");

    // JWT payload is the middle segment, base64url-encoded JSON.
    let parts: Vec<&str> = access_token.split('.').collect();
    assert!(
        parts.len() >= 2,
        "access_token must be a JWT: {access_token}",
    );
    let payload = URL_SAFE_NO_PAD
        .decode(parts[1])
        .expect("JWT payload must be valid base64url");
    let claims: serde_json::Value =
        serde_json::from_slice(&payload).expect("JWT payload must be valid JSON");

    // OIDC Core §2: `auth_time` is "Time when the End-User authentication
    // occurred." Must be present and an integer Unix second within the
    // request window — the ceremony receipt, not a value outside it.
    let auth_time = claims["auth_time"]
        .as_i64()
        .expect("auth_time must be an integer Unix second");
    assert!(
        t_before <= auth_time && auth_time <= t_after,
        "auth_time ({auth_time}) must be within the request window \
         [{t_before}, {t_after}] — it should be the ceremony-receipt instant"
    );

    // `iat` is stamped from the request's `ArrivalTime` (captured at the
    // outermost middleware layer, before assertion verification), so `iat <=
    // auth_time` must hold — the ceremony-receipt instant cannot precede the
    // request arrival that triggered it.
    let iat = claims["iat"]
        .as_i64()
        .expect("iat must be an integer Unix second");
    assert!(
        iat <= auth_time,
        "iat ({iat}) must not be later than auth_time ({auth_time})"
    );
    assert!(
        t_before <= iat && iat <= t_after,
        "iat ({iat}) must be within the request window [{t_before}, {t_after}]"
    );
}

/// A successful FIDO2 grant for an org member stamps the org's domain into
/// the `oauth_token_issued` event's `email_domain` — the hot-path formula
/// (`fido2_grant.rs`) must reproduce what the full lookup would have done.
#[tokio::test]
async fn test_fido2_grant_records_org_email_domain_on_token_issued_event() {
    let harness = TestHarness::new().await;
    let org = harness
        .create_org("login-audit.example.com")
        .await
        .expect("Failed to create org");
    let user = harness
        .create_user_in_org("member@login-audit.example.com", &org.id, false)
        .await
        .expect("Failed to create user");

    let device = IntegrationMockDevice::new();
    let _auth_id = register_mock_device_in_db(&harness, &user.id, &device).await;
    let (client, pkcs8) = create_jwt_client(&harness, &user.id, &[]).await;
    let (challenge, state) = get_challenge(&harness, &client, &pkcs8).await;

    let (status, json) = exchange_fido2_assertion(AssertionExchange {
        harness: &harness,
        device: &device,
        challenge: &challenge,
        state_jwt: &state,
        user_id: &user.id,
        client: &client,
        pkcs8: &pkcs8,
        authorization_details: None,
        resource: None,
    })
    .await;
    assert_eq!(status, 200, "FIDO2 grant must succeed: {json}");

    let rows = token_issued_events(&harness, &user.id).await;
    assert_eq!(
        rows.len(),
        1,
        "the grant must write exactly one oauth_token_issued row"
    );
    assert_eq!(
        rows[0].email_domain.as_deref(),
        Some("login-audit.example.com"),
        "org member login must stamp the org's domain onto the audit event"
    );
}

/// Same assertion as above, but for a SCIM-provisioned user: `create_scim_user`
/// sets `org_domain` at creation, unlike `create_user_in_org` (used by
/// every other test in this file), which leaves it unset and forces the
/// fallback lookup. Both paths must stamp the same audit `email_domain`.
#[tokio::test]
async fn test_fido2_grant_records_org_email_domain_for_scim_provisioned_user() {
    let harness = TestHarness::new().await;
    let org = harness
        .create_org("scim-audit.example.com")
        .await
        .expect("Failed to create org");
    let user = db::create_scim_user(
        &harness.state.store,
        Some(&org.id),
        "scim-member@scim-audit.example.com",
        Some("SCIM Member"),
        None,
        true,
    )
    .await
    .expect("Failed to create SCIM user");

    let device = IntegrationMockDevice::new();
    let _auth_id = register_mock_device_in_db(&harness, &user.id, &device).await;
    let (client, pkcs8) = create_jwt_client(&harness, &user.id, &[]).await;
    let (challenge, state) = get_challenge(&harness, &client, &pkcs8).await;

    let (status, json) = exchange_fido2_assertion(AssertionExchange {
        harness: &harness,
        device: &device,
        challenge: &challenge,
        state_jwt: &state,
        user_id: &user.id,
        client: &client,
        pkcs8: &pkcs8,
        authorization_details: None,
        resource: None,
    })
    .await;
    assert_eq!(status, 200, "FIDO2 grant must succeed: {json}");

    let rows = token_issued_events(&harness, &user.id).await;
    assert_eq!(
        rows.len(),
        1,
        "the grant must write exactly one oauth_token_issued row"
    );
    assert_eq!(
        rows[0].email_domain.as_deref(),
        Some("scim-audit.example.com"),
        "a stored org_domain must produce the same audit stamp as the fallback path"
    );
}

/// A posture-denied grant records `login_failed`, never `login_success` —
/// temporal step-up policies treat `login_success` as proof of a completed,
/// policy-compliant hardware login, so the denied attempt must not refresh
/// the recency window on the token-exchange path.
#[tokio::test]
async fn test_posture_denied_grant_records_login_failed_not_success() {
    let harness = TestHarness::new().await;
    let org = harness
        .create_org("denied-audit.example.com")
        .await
        .expect("Failed to create org");
    let user = harness
        .create_user_in_org("denied-audit@example.com", &org.id, false)
        .await
        .expect("Failed to create user");
    let device = IntegrationMockDevice::new();
    let _auth_id = register_mock_device_in_db(&harness, &user.id, &device).await;
    db::set_preconfigured_active(
        &harness.state.store,
        &org.id,
        vec!["os_recency".to_string()],
    )
    .await
    .expect("Failed to activate OsRecency");
    let (client, pkcs8) = create_jwt_client(&harness, &user.id, &[]).await;
    let (challenge, state) = get_challenge(&harness, &client, &pkcs8).await;

    // Windows 23H2 fails the os_recency floor (build < 26100).
    let posture_json = serde_json::json!([{
        "type": "device_posture",
        "posture_version": 1,
        "os": "windows",
        "os_version": "10.0.22631.0",
        "os_build": "22631",
    }])
    .to_string();
    let (status, json) = exchange_fido2_assertion(AssertionExchange {
        harness: &harness,
        device: &device,
        challenge: &challenge,
        state_jwt: &state,
        user_id: &user.id,
        client: &client,
        pkcs8: &pkcs8,
        authorization_details: Some(&posture_json),
        resource: None,
    })
    .await;
    assert_eq!(status, 400, "grant must be denied: {json}");

    // The audit write is awaited before the grant responds.
    let query = |kind: &'static str| {
        let audit = harness.state.audit.clone();
        let user_id = user.id.clone();
        async move {
            audit
                .query_events(&db::AuditEventFilter {
                    event_types: Some(vec![kind.to_string()]),
                    user_id: Some(user_id),
                    ..Default::default()
                })
                .await
                .expect("query audit events")
        }
    };
    let failed_rows = query("login_failed").await;
    assert_eq!(
        failed_rows.len(),
        1,
        "denied attempt must record login_failed"
    );
    assert!(
        failed_rows[0].data.contains("posture policy denied"),
        "failure reason must name the posture policy: {}",
        failed_rows[0].data
    );
    let success_rows = query("login_success").await;
    assert!(
        success_rows.is_empty(),
        "denied attempt must not record login_success"
    );
}

/// Fetch the `policy_denied` audit event for the user; the write is
/// awaited by the policy gate, so it is visible immediately.
async fn policy_denied_audit(harness: &TestHarness, user_id: &str) -> db::AuditEvent {
    let rows = harness
        .state
        .audit
        .query_events(&db::AuditEventFilter {
            event_types: Some(vec!["policy_denied".to_string()]),
            user_id: Some(user_id.to_string()),
            ..Default::default()
        })
        .await
        .expect("query audit events");
    rows.into_iter()
        .next()
        .unwrap_or_else(|| panic!("no policy_denied audit event found for user {user_id}"))
}

/// A custom posture policy deny through the full HTTP router must record the
/// actual policy name in the `policy_denied` audit event — not the generic
/// "custom" label. The user-facing error must also name the policy.
#[tokio::test]
async fn custom_policy_denial_records_name_in_audit_and_error() {
    let harness = TestHarness::new().await;

    let org = harness
        .create_org("custom-audit.example.com")
        .await
        .expect("Failed to create org");
    let user = harness
        .create_user_in_org("custom-audit@example.com", &org.id, false)
        .await
        .expect("Failed to create user");

    let device = IntegrationMockDevice::new();
    register_mock_device_in_db(&harness, &user.id, &device).await;

    // Create and activate a custom posture policy with a distinctive name.
    let policy = db::create_custom_policy(
        &harness.state.store,
        db::CreateCustomPolicyParams {
            name: "Test Audit Policy",
            description: None,
            policy_text: "forbid (principal, action == Vouch::Action::\"IssueToken\", resource) unless { context.device.disk_encryption_enabled };",
            org_id: &org.id,
            builder_spec: None,
        },
    )
    .await
    .expect("Failed to create custom policy");
    db::update_custom_policy(
        &harness.state.store,
        &policy.id,
        &org.id,
        db::UpdateCustomPolicyParams {
            name: None,
            description: db::FieldUpdate::Keep,
            policy_text: None,
            active: Some(true),
            builder_spec: db::FieldUpdate::Keep,
        },
    )
    .await
    .expect("Failed to activate custom policy");

    let (client, pkcs8) = create_jwt_client(&harness, &user.id, &[]).await;
    let (challenge, state) = get_challenge(&harness, &client, &pkcs8).await;

    // Posture without disk encryption → denied by the custom policy.
    let posture_json = serde_json::json!([{
        "type": "device_posture",
        "posture_version": 1,
        "os": "macos",
        "os_version": "15.3.1",
        "disk_encryption_enabled": false,
    }])
    .to_string();

    let (status, json) = exchange_fido2_assertion(AssertionExchange {
        harness: &harness,
        device: &device,
        challenge: &challenge,
        state_jwt: &state,
        user_id: &user.id,
        client: &client,
        pkcs8: &pkcs8,
        authorization_details: Some(&posture_json),
        resource: None,
    })
    .await;

    assert_eq!(
        status, 400,
        "FIDO2 grant must be denied by custom policy. Response: {json}"
    );
    assert!(
        json["error"].as_str() == Some("access_denied"),
        "Expected access_denied error, got: {json}"
    );

    // Step 4: Verify the audit record carries the actual policy name.
    let audit_row = policy_denied_audit(&harness, &user.id).await;
    let audit_data: serde_json::Value =
        serde_json::from_str(&audit_row.data).expect("audit data is valid JSON");
    assert_eq!(
        audit_data["policy"].as_str(),
        Some("Test Audit Policy"),
        "audit record must carry the actual custom policy name, not 'custom': {}",
        audit_data
    );
    assert_eq!(
        audit_data["action"].as_str(),
        Some("issue_token"),
        "audit record must carry the issue_token action: {}",
        audit_data
    );

    // Step 5: Verify the user-facing error message also names the policy.
    let error_description = json["error_description"].as_str().unwrap_or("");
    assert!(
        error_description.contains("Test Audit Policy"),
        "user-facing error must name the custom policy 'Test Audit Policy', got: {error_description}"
    );

    // Step 6: Verify Prometheus metrics used the generic "custom" label.
    let handle = metrics::install_recorder().expect("prometheus recorder");
    let metrics_text = handle.render();
    assert!(
        metrics_text.contains("vouch_policy_decisions_total"),
        "metrics must include vouch_policy_decisions_total, got:\n{metrics_text}"
    );
    assert!(
        metrics_text.contains(r#"outcome="deny""#) && metrics_text.contains(r#"policy="custom""#),
        "metrics must record the deny with the generic 'custom' label (cardinality control), got:\n{metrics_text}"
    );
}

/// A preconfigured policy deny through the full HTTP router must record the
/// slug in the audit record, and metrics must use the same slug.
#[tokio::test]
async fn preconfigured_policy_denial_records_slug_in_audit_and_metrics() {
    let harness = TestHarness::new().await;

    let org = harness
        .create_org("preconfigured-audit.example.com")
        .await
        .expect("Failed to create org");
    let user = harness
        .create_user_in_org("preconfigured-audit@example.com", &org.id, false)
        .await
        .expect("Failed to create user");

    let device = IntegrationMockDevice::new();
    register_mock_device_in_db(&harness, &user.id, &device).await;

    db::set_preconfigured_active(
        &harness.state.store,
        &org.id,
        vec!["disk_encryption".to_string()],
    )
    .await
    .expect("Failed to activate disk_encryption");

    let (client, pkcs8) = create_jwt_client(&harness, &user.id, &[]).await;
    let (challenge, state) = get_challenge(&harness, &client, &pkcs8).await;

    // Posture without disk encryption → denied by the preconfigured policy.
    let posture_json = serde_json::json!([{
        "type": "device_posture",
        "posture_version": 1,
        "os": "macos",
        "os_version": "15.3.1",
        "disk_encryption_enabled": false,
    }])
    .to_string();

    let (status, json) = exchange_fido2_assertion(AssertionExchange {
        harness: &harness,
        device: &device,
        challenge: &challenge,
        state_jwt: &state,
        user_id: &user.id,
        client: &client,
        pkcs8: &pkcs8,
        authorization_details: Some(&posture_json),
        resource: None,
    })
    .await;

    assert_eq!(
        status, 400,
        "FIDO2 grant must be denied by disk_encryption. Response: {json}"
    );

    // Verify the audit record carries the slug.
    let audit_row = policy_denied_audit(&harness, &user.id).await;
    let audit_data: serde_json::Value =
        serde_json::from_str(&audit_row.data).expect("audit data is valid JSON");
    assert_eq!(
        audit_data["policy"].as_str(),
        Some("disk_encryption"),
        "audit record must carry the preconfigured slug, not a generic label: {}",
        audit_data
    );

    // Verify metrics use the slug too.
    let handle = metrics::install_recorder().expect("prometheus recorder");
    let metrics_text = handle.render();
    assert!(
        metrics_text.contains(r#"outcome="deny""#)
            && metrics_text.contains(r#"policy="disk_encryption""#),
        "metrics must record the deny with the preconfigured slug label, got:\n{metrics_text}"
    );
}

// RFC 8707 §2.2: `resource` on an access token request applies "for all grant
// types", and §2 says the AS "SHOULD audience-restrict issued access tokens
// to the resource(s) indicated".
#[tokio::test]
async fn test_fido2_grant_resource_sets_audience() {
    let harness = TestHarness::new().await;
    let user = harness
        .create_user("fido2-resource@example.com")
        .await
        .expect("Failed to create user");
    let device = IntegrationMockDevice::new();
    let _auth_id = register_mock_device_in_db(&harness, &user.id, &device).await;
    let resource = "https://api.example.com/";
    let (client, pkcs8) = create_jwt_client(&harness, &user.id, &[resource]).await;
    let (challenge, state) = get_challenge(&harness, &client, &pkcs8).await;

    let (status, json) = exchange_fido2_assertion(AssertionExchange {
        harness: &harness,
        device: &device,
        challenge: &challenge,
        state_jwt: &state,
        user_id: &user.id,
        client: &client,
        pkcs8: &pkcs8,
        authorization_details: None,
        resource: Some(resource),
    })
    .await;
    assert_eq!(status, 200, "FIDO2 grant must succeed: {json}");

    let access_token = json["access_token"].as_str().expect("access_token");
    let payload = access_token.split('.').nth(1).expect("JWT payload");
    let claims: serde_json::Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(payload)
            .expect("JWT payload must be valid base64url"),
    )
    .expect("JWT payload must be valid JSON");
    assert_eq!(claims["aud"], resource, "{claims}");
}

// RFC 8707 §2: a resource the client did not register is rejected with
// `invalid_target`.
#[tokio::test]
async fn test_fido2_grant_unregistered_resource_is_invalid_target() {
    let harness = TestHarness::new().await;
    let user = harness
        .create_user("fido2-bad-resource@example.com")
        .await
        .expect("Failed to create user");
    let device = IntegrationMockDevice::new();
    let _auth_id = register_mock_device_in_db(&harness, &user.id, &device).await;
    let (client, pkcs8) =
        create_jwt_client(&harness, &user.id, &["https://other.example.com/"]).await;
    let (challenge, state) = get_challenge(&harness, &client, &pkcs8).await;

    let (status, json) = exchange_fido2_assertion(AssertionExchange {
        harness: &harness,
        device: &device,
        challenge: &challenge,
        state_jwt: &state,
        user_id: &user.id,
        client: &client,
        pkcs8: &pkcs8,
        authorization_details: None,
        resource: Some("https://api.example.com/"),
    })
    .await;
    assert_eq!(status, 400, "{json}");
    assert_eq!(json["error"], "invalid_target", "{json}");
}

/// With App Attest required and the `client_attestation` policy active, a login
/// completes only for the client that is attested.
#[tokio::test]
async fn test_fido2_grant_client_attestation_policy() {
    use vouch_common::posture::OperatingSystem;
    use vouch_server::test_utils::{TestClientSpec, TestJwks};

    let harness = TestHarness::new().await;
    let mut config = (**harness.state.config()).clone();
    config.require_app_attest = true;
    harness.state.config.store(std::sync::Arc::new(config));

    let org = harness
        .create_org("attested.example.com")
        .await
        .expect("create org");
    let user = harness
        .create_user_in_org("user@attested.example.com", &org.id, false)
        .await
        .expect("create user");
    let device = IntegrationMockDevice::new();
    register_mock_device_in_db(&harness, &user.id, &device).await;
    db::set_preconfigured_active(
        &harness.state.store,
        &org.id,
        vec!["client_attestation".to_string()],
    )
    .await
    .expect("activate policy");

    let (unattested, pkcs8) = create_jwt_client(&harness, &user.id, &[]).await;
    let stored = db::get_oauth_client_by_client_id(&harness.state.store, &unattested.client_id)
        .await
        .expect("query client")
        .expect("client exists");
    let jwks = stored
        .keys
        .as_ref()
        .and_then(db::ClientKeys::inline)
        .expect("inline keys");
    let attested = test_utils::create_test_client(
        &harness.state.store,
        &user.id,
        TestClientSpec {
            jwks: TestJwks::Custom(serde_json::to_value(jwks).expect("serialize JWKS")),
            token_endpoint_auth_method: Some(TokenEndpointAuthMethod::PrivateKeyJwt),
            os: Some(OperatingSystem::MacOs),
            attested_jkt: jwks.keys[0].thumbprint(),
            ..Default::default()
        },
    )
    .await;

    for (client, expected) in [(&unattested, Some("access_denied")), (&attested, None)] {
        let (challenge, state_jwt) = get_challenge(&harness, client, &pkcs8).await;
        let (_, body) = exchange_fido2_assertion(AssertionExchange {
            harness: &harness,
            device: &device,
            challenge: &challenge,
            state_jwt: &state_jwt,
            user_id: &user.id,
            client,
            pkcs8: &pkcs8,
            authorization_details: None,
            resource: None,
        })
        .await;
        let error = body.get("error").and_then(|e| e.as_str());
        assert_eq!(error, expected, "{body}");
        assert_eq!(body.get("access_token").is_some(), expected.is_none());
    }
}
