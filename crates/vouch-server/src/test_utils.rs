// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Test utilities for RFC compliance testing.
//!
//! This module provides shared test infrastructure for handler tests.

// Tests are allowed to use expect/unwrap on failures
#![expect(
    clippy::expect_used,
    reason = "test code: panic on assertion failure is acceptable"
)]
use arc_swap::ArcSwap;
use axum::{
    Router,
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode},
};
use secrecy::SecretString;
use std::net::SocketAddr;
use std::sync::Arc;
use tower::ServiceExt;

use crate::crypto::alg::JwsAlgorithm;
use crate::crypto::app_attest::{self, AppAttestTrust};
use crate::crypto::document_crypto::{HpkeDocumentCrypto, PlaintextDocumentCrypto};
use crate::db::audit::AuditStore;
use crate::db::store::DocumentStore;
#[cfg(test)]
use crate::db::store::ModifyTestHook;
use crate::db::{CreateOAuthClientParams, Domain, Pool, RegistrationSource};
use crate::infra::router::build_app;

use crate::arrival::ArrivalTime;
use crate::config::{
    BaseUrl, IdpConfig, LogFormat, NonEmptySecret, OidcProviderConfig, ServerConfig,
};
use crate::crypto::document_crypto::DocumentCrypto;
use crate::crypto::jwt::StateTokenSigner;
use crate::crypto::keys::OidcSigningKey;
use crate::crypto::validity::numeric_date;
use crate::db::CreateAuthenticatorParams;
use crate::db::CreatePendingOAuthParams;
use crate::db::CreateScimTokenParams;
use crate::db::CreateSessionParams;
use crate::db::documents::oauth::ResponseMode;
use crate::db::documents::organization::OrganizationDoc;
use crate::db::pool::PoolConfig;
use crate::db::{
    self, AccessScope, AuditEventFilter, ClientKeys, FapiProfile, OAuthClientType, Organization,
    ScimScope, ScimScopeSet, SessionCache, SessionPurpose, TokenEndpointAuthMethod, User,
};
use crate::infra::conn_caps::ConnCapConfig;
use crate::services::auth::NoClientAuth;
use crate::services::idp::ConfiguredIdp;
use crate::services::oidc::ScopeSet;
use crate::services::oidc::grant_type::OAuthGrantType;
use crate::services::oidc::mtls::{CertThumbprint, ClientCertTrust};
use crate::services::policy;
use crate::{AppState, crypto, handlers};
use vouch_common::AaguidPolicy;
use vouch_common::posture::OperatingSystem;
use vouch_httpsig::SignatureBuilder;
use vouch_httpsig::algorithm::ecdsa_p256::EcdsaP256Signer;
use vouch_httpsig::digest;

mod harness;
pub use harness::TestHarness;

/// Create an in-memory SQLite database with migrations for testing.
pub async fn test_db() -> Pool {
    let pool = Pool::connect("sqlite::memory:", &PoolConfig::default())
        .await
        .expect("Failed to create test database");

    // Run migrations based on database type
    match &pool {
        Pool::Sqlite(p) => sqlx::migrate!("./migrations/sqlite")
            .run(p)
            .await
            .expect("Failed to run migrations"),
        Pool::Postgres(p) => sqlx::migrate!("./migrations/postgres")
            .run(p)
            .await
            .expect("Failed to run migrations"),
    }

    pool
}

/// Create a test configuration with sensible defaults.
pub fn test_config() -> ServerConfig {
    ServerConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        database_url: "sqlite::memory:".to_string(),
        rp_id: "test.example.com".to_string(),
        rp_name: "Test RP".to_string(),
        jwt_secret: SecretString::from("test_jwt_secret_must_be_at_least_32_characters_long"),
        session_hours: 8,
        idps: vec![IdpConfig::Oidc(OidcProviderConfig {
            id: "google".to_string(),
            issuer_url: "https://accounts.google.com".to_string(),
            client_id: "test-client-id".to_string(),
            client_secret: SecretString::from("test-client-secret"),
        })],
        base_url: BaseUrl::new("https://test.example.com"),
        device_code_expires_seconds: 600,
        device_poll_interval_seconds: 5,
        allowed_domains: Some(vec!["example.com".to_string()]),
        org_name: Some("Test Org".to_string()),
        resource_name: Some("Vouch".to_string()),
        resource_documentation: Some("https://vouch.sh/docs/".to_string()),
        resource_policy_uri: Some("https://vouch.sh/privacy/".to_string()),
        resource_tos_uri: Some("https://vouch.sh/terms/".to_string()),
        security_contact: "security@vouch.sh".to_string(),
        cli_download_macos: None,
        cli_download_linux: None,
        cli_download_windows: None,
        ssh_ca_key_path: None,
        ssh_ca_key: None,
        ssh_ca_kms_key_id: None,
        oidc_signing_key: None,
        oidc_signing_kms_key_id: None,
        oidc_rsa_signing_key: None,
        oidc_rsa_signing_kms_key_id: None,
        jwt_hmac_kms_key_id: None,
        kms_account_id: None,
        mtls_port: 8443,
        dpop_max_age_seconds: 300,
        cleanup_interval_minutes: 0, // Disabled for tests
        auth_events_retention_days: 90,
        oauth_events_retention_days: 30,
        cors_origins: None,
        github_app_id: None,
        github_app_name: None,
        github_app_key: None,
        github_webhook_secret: None,
        github_app_client_id: None,
        github_app_client_secret: None,
        tls_cert: None,
        tls_key: None,
        s3_config_bucket: None,
        s3_config_key: "config/vouch-server.json".to_string(),
        s3_config_region: None,
        s3_config_poll_interval: 60,
        aws_region: None,
        aws_az: None,
        aws_partition: None,
        aws_use_fips_endpoint: None,
        jwt_assertion_max_lifetime_seconds: 300,
        allowed_aaguids: AaguidPolicy::Any,
        require_app_attest: false,
        log_format: LogFormat::Text,
        trusted_proxies: Vec::new(),
        proxy_protocol: false,
        connection_caps: ConnCapConfig::DEFAULT,
        metrics_bearer_token: None,
        certification_test_token: None,
        extra_ca_certs: None,
        mtls_client_ca_certs: None,
        pool_config: PoolConfig::default(),
        session_cache_max_capacity: 10_000,
        session_cache_ttl_secs: 30,
    }
}

/// The arrival stamp for a test that drives a service function directly,
/// standing in for the router middleware that would supply one.
///
/// Use [`crate::arrival::ArrivalTime::for_test`] with an explicit instant
/// instead whenever the test is *about* a time boundary.
#[expect(
    clippy::disallowed_methods,
    reason = "test fixtures construct their own instants"
)]
#[must_use]
pub fn test_arrival() -> ArrivalTime {
    ArrivalTime::for_test(jiff::Timestamp::now())
}

/// The instant `unix_seconds` names, for boundary tests written against
/// integer-second claim values.
#[must_use]
pub fn at_second(unix_seconds: i64) -> jiff::Timestamp {
    jiff::Timestamp::from_second(unix_seconds).expect("test timestamp in range")
}

/// Create a test AppState with in-memory database.
pub async fn test_app_state() -> Arc<AppState> {
    test_app_state_with_idps(Vec::new()).await
}

/// Create a test AppState seeded with the given upstream IdPs.
///
/// Used by tests that exercise multi-IdP code paths (chooser rendering,
/// provider slug validation, etc.) without standing up real IdP metadata.
pub async fn test_app_state_with_idps(idps: Vec<ConfiguredIdp>) -> Arc<AppState> {
    build_test_app_state(idps, |_| {}).await
}

/// Build an [`AppState`] for tests, invoking `configure_store` on the document
/// store before it is wired into state.
///
/// Lets handler-level tests install the `modify` test hook
/// ([`DocumentStore::set_modify_test_hook`]) to deterministically reproduce
/// OCC races through the full axum router, without each test reconstructing
/// the entire state by hand.
pub async fn build_test_app_state<F>(idps: Vec<ConfiguredIdp>, configure_store: F) -> Arc<AppState>
where
    F: FnOnce(&mut DocumentStore),
{
    build_test_app_state_with_http_client(idps, configure_store, reqwest::Client::new()).await
}

/// Build an [`AppState`] for tests with a custom outbound HTTP client.
///
/// Used by tests that exercise server-side fetches of client-controlled URLs
/// (e.g. an OIDC Core §6.2 `request_uri` HTTPS fetch) against an in-process TLS
/// mock: the test injects a `reqwest::Client` that trusts the mock's
/// self-signed certificate, while the rest of the state is built exactly as
/// [`build_test_app_state`] builds it.
pub async fn build_test_app_state_with_http_client<F>(
    idps: Vec<ConfiguredIdp>,
    configure_store: F,
    http_client: reqwest::Client,
) -> Arc<AppState>
where
    F: FnOnce(&mut DocumentStore),
{
    let pool = test_db().await;
    let config = test_config();

    let rp_origin = url::Url::parse(&config.base_url).expect("Invalid RP origin");
    let webauthn = webauthn_rs::WebauthnBuilder::new(&config.rp_id, &rp_origin)
        .expect("Failed to create WebauthnBuilder")
        .rp_name(&config.rp_name)
        .build()
        .expect("Failed to build Webauthn");

    // Generate OIDC signing key for tests
    let oidc_key = OidcSigningKey::generate().expect("Failed to generate test OIDC key");

    let crypto: Arc<dyn DocumentCrypto> = Arc::new(PlaintextDocumentCrypto);
    let mut store = DocumentStore::new(pool.clone(), crypto.clone());
    configure_store(&mut store);
    let audit = AuditStore::new(pool.clone(), crypto);

    // Register the first-party client whose JWKS holds the shared test signing
    // key, so transparently-signed `/v1/*` test requests verify.
    register_test_httpsig_client(&store, &config.base_url).await;

    Arc::new(AppState {
        db: pool,
        store,
        audit,
        config: Arc::new(ArcSwap::from_pointee(config)),
        webauthn,
        ssh_ca: None,
        oidc_key,
        oidc_rsa_key: None,
        state_signer: StateTokenSigner::local(
            b"test_jwt_secret_must_be_at_least_32_characters_long".to_vec(),
        ),
        github_app: None,
        http_client,
        session_cache: SessionCache::new(10_000, 30),
        org_keys_cache: Default::default(),
        policy: Default::default(),
        idps,
        client_cert_trust: Some(test_client_ca().trust()),
        app_attest_trust: test_app_attest_ca().trust(),
    })
}

/// Create a test AppState with an RSA signing key provisioned.
///
/// Used by tests that exercise the RS256 `id_token_hint` verification branch.
/// Mirrors `test_app_state_with_idps` but sets `oidc_rsa_key` to a freshly
/// generated RSA-3072 key pair.
pub async fn test_app_state_with_rsa_key() -> Arc<AppState> {
    use crate::crypto::keys::OidcRsaSigningKey;

    let pool = test_db().await;
    let config = test_config();

    let rp_origin = url::Url::parse(&config.base_url).expect("Invalid RP origin");
    let webauthn = webauthn_rs::WebauthnBuilder::new(&config.rp_id, &rp_origin)
        .expect("Failed to create WebauthnBuilder")
        .rp_name(&config.rp_name)
        .build()
        .expect("Failed to build Webauthn");

    let oidc_key = OidcSigningKey::generate().expect("Failed to generate test OIDC key");
    let oidc_rsa_key = OidcRsaSigningKey::generate().expect("Failed to generate test RSA key");

    let crypto: Arc<dyn DocumentCrypto> = Arc::new(PlaintextDocumentCrypto);
    let store = DocumentStore::new(pool.clone(), crypto.clone());
    let audit = AuditStore::new(pool.clone(), crypto);

    register_test_httpsig_client(&store, &config.base_url).await;

    Arc::new(AppState {
        db: pool,
        store,
        audit,
        config: Arc::new(ArcSwap::from_pointee(config)),
        webauthn,
        ssh_ca: None,
        oidc_key,
        oidc_rsa_key: Some(oidc_rsa_key),
        state_signer: StateTokenSigner::local(
            b"test_jwt_secret_must_be_at_least_32_characters_long".to_vec(),
        ),
        github_app: None,
        http_client: reqwest::Client::new(),
        session_cache: SessionCache::new(10_000, 30),
        org_keys_cache: Default::default(),
        policy: Default::default(),
        idps: Vec::new(),
        client_cert_trust: Some(test_client_ca().trust()),
        app_attest_trust: test_app_attest_ca().trust(),
    })
}

/// Throwaway RSA-2048 private key in PKCS#1 PEM (`BEGIN RSA PRIVATE KEY`), the
/// format GitHub provides for App private keys. Used only to stand up a
/// `GitHubApp` in tests; the key never signs anything a real GitHub API sees
/// (outbound installation-token calls are intercepted by an in-process TLS
/// mock that ignores the `Authorization` header).
pub const TEST_GITHUB_APP_PRIVATE_KEY_PEM: &str = r#"-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAq+Yjk+Vhue6aIzehO/jfoxzc9shrMLZ0T2+Xx5ohsMZJYULo
DRHUpgWuLaQeXL9pF3vmwG3yZkHAN1bFs7uWpwNcvzIO6Oz7Yym6dRb3cmBCiC5N
PIPR0nwgH/ZcmPx0KpDmhNeqx2iWl035J0rGQpAK9CfeM4GdzXporoBct9AJxoFH
34tZ4Ja6R2cLPxH6c/IAp82fMl9k6ji01p5DBwoY6DW0vZk+3q/t0muJHutmXCNO
rZrH+u+h8lz4ridD3+tuvsjOOmMUX107AKl5zXfFaP5dAsrTqZ2qne09CNrMP0M9
F/36VkJurwxR0y15umwikM6xnf02xFOCa+6PawIDAQABAoIBAFSmBTIQvFGTmiqq
e8btFK+diIAsDIDV8Cun372mfF2xHzR6fovlEmrZFD8ceOkiRu2OEYEEA2Bwk2eM
3tlVkGfZA4SRcX8pJ9falhuPvjWACnNGHbmljh8RCb7DkjCx7MCDT0jubQY6TiHe
/0jmjP/9L6+wrD5/3wXu9/qqcj3/LxNxXfNI+0JaY0GKo24vZHGYj5mCBUvQHC+4
rElwlFygaZfnnSchPSCWssFdgMDblkbGpkylje2wSvxvoTTAfkrTsNsr7wZYnKuK
6Pza3/78OP0w5gS93YDOWNG1WTrxsxR2bMH6MZHH3h/w/EPCFXdztYumcafyYFBC
SgZjeSUCgYEA8Wy1K8iH+nbVJIy1qTyd/a3t+MvsT1vBYkOxkLXSU2O7zFp68NtX
FGkrxtEw+r4XEee3UBrLNQF2vmqrNxrYNEncRp5hLUHqnDmHQvC/OlyutPL2FSgN
+rR7/QTMF9MSGsZYtuNAaOVW3maX7ioj1vRY2+zUDQxtUS2FyIW0c60CgYEAtkbk
COuAEQaknV1kayEcA/fkF9WVs4jiSPL/cdFQhUgt/g0000ZZ2aD1rMXufrNrXNkw
OAafLn4Cgu5KsE6zEaNcr+M5NeNikljyqxl0c72FrqumDzYwF5c/i/jZWWc+S6yF
R9eEy5MCp90eqmdn3x6bpIi7L03WqwfZIHbpMncCgYEA58bbsCsXEMhhHHPSO6Ws
cE049/Ce8BlA8VvX7vv/7nsDYs9C1FVfpoLJulg/U5qHf3McNFVk3YCIRYsW0RJ+
msSGK24GEXMFD/LS/tsuW5N7TtEqm2kW8qevmVuvrPfAm9/sb7iAr7Pt0Bpipg3i
1o1DefBGLDjQAm1X0Qk8EwkCgYAAjmbTwCQ76RFHialsykUTngYMLJKwYZKPNm6h
IkpknbvGMrQekPBlQaB+TnxT1qhVODR1d0+1DJ1lWOTRdOwG+cCmqMLb7z21xJ+4
9fLtB38I8W0oTroG2GdRPgkrxKzj/jrJ5VZ6aJBxgrM9QeOHQsimz+QCWPJ2wyde
ef5sMQKBgQDgdb3fIhYhwL4pqD16vDxWrEmKW4UTufkTSHeuXaQvELlMaE01Xcvn
4E6YbvnQ536ej8Y75DAxPheNxwSORCpg9ZnFZF3HifT5G5h45OvPkZNrR0KVCB0u
eyYRskrWOAtu0DuWJARLn74r5B4ze8s4DvUdPe781neRB1hMbXte6g==
-----END RSA PRIVATE KEY-----"#;

/// Create a test AppState with a `GitHubApp` loaded from
/// [`TEST_GITHUB_APP_PRIVATE_KEY_PEM`] and the given outbound HTTP client.
///
/// The `http_client` is used both for `AppState.http_client` and for the
/// `GitHubApp`'s own client, matching production wiring. Tests that exercise
/// `get_github_token` pass a client whose `api.github.com` resolution is
/// redirected to an in-process TLS mock so no real egress occurs.
pub async fn test_app_state_with_github_app(http_client: reqwest::Client) -> Arc<AppState> {
    use crate::services::integrations::github::GitHubApp;
    use secrecy::SecretString;

    let pool = test_db().await;
    let mut config = test_config();
    config.github_app_id = Some(1);
    config.github_app_key = Some(SecretString::from(
        TEST_GITHUB_APP_PRIVATE_KEY_PEM.to_string(),
    ));
    config.github_app_name = Some("vouch-test".to_string());
    config.github_app_client_id = Some("Iv1.test-client".to_string());
    config.github_app_client_secret = NonEmptySecret::new(SecretString::from("test-client-secret"));

    let rp_origin = url::Url::parse(&config.base_url).expect("Invalid RP origin");
    let webauthn = webauthn_rs::WebauthnBuilder::new(&config.rp_id, &rp_origin)
        .expect("Failed to create WebauthnBuilder")
        .rp_name(&config.rp_name)
        .build()
        .expect("Failed to build Webauthn");

    let oidc_key = OidcSigningKey::generate().expect("Failed to generate test OIDC key");

    let crypto: Arc<dyn DocumentCrypto> = Arc::new(PlaintextDocumentCrypto);
    let store = DocumentStore::new(pool.clone(), crypto.clone());
    let audit = AuditStore::new(pool.clone(), crypto);

    register_test_httpsig_client(&store, &config.base_url).await;

    let github_app = GitHubApp::load(&config, http_client.clone())
        .expect("load GitHub App")
        .expect("GitHubApp::load returns Some when app_id + key are set");

    Arc::new(AppState {
        db: pool,
        store,
        audit,
        config: Arc::new(ArcSwap::from_pointee(config)),
        webauthn,
        ssh_ca: None,
        oidc_key,
        oidc_rsa_key: None,
        state_signer: StateTokenSigner::local(
            b"test_jwt_secret_must_be_at_least_32_characters_long".to_vec(),
        ),
        github_app: Some(Arc::new(github_app)),
        http_client,
        session_cache: SessionCache::new(10_000, 30),
        org_keys_cache: Default::default(),
        policy: Default::default(),
        idps: Vec::new(),
        client_cert_trust: Some(test_client_ca().trust()),
        app_attest_trust: test_app_attest_ca().trust(),
    })
}

/// Create a test AppState whose document store **encrypts at rest** (HPKE).
///
/// `is_encrypted()` is `true`, so per-org issuer signing keys are created and
/// exercised — unlike the default `PlaintextDocumentCrypto` state, where the
/// feature falls back to the shared key. Includes a shared RSA key so the
/// non-per-org RS256 fallback also works.
pub async fn test_app_state_encrypted() -> Arc<AppState> {
    use crate::crypto::keys::OidcRsaSigningKey;

    let pool = test_db().await;
    let config = test_config();

    let rp_origin = url::Url::parse(&config.base_url).expect("Invalid RP origin");
    let webauthn = webauthn_rs::WebauthnBuilder::new(&config.rp_id, &rp_origin)
        .expect("Failed to create WebauthnBuilder")
        .rp_name(&config.rp_name)
        .build()
        .expect("Failed to build Webauthn");

    let oidc_key = OidcSigningKey::generate().expect("Failed to generate test OIDC key");
    let oidc_rsa_key = OidcRsaSigningKey::generate().expect("Failed to generate test RSA key");

    let crypto: Arc<dyn DocumentCrypto> = Arc::new(HpkeDocumentCrypto::generate_for_test());
    let store = DocumentStore::new(pool.clone(), crypto.clone());
    let audit = AuditStore::new(pool.clone(), crypto);

    register_test_httpsig_client(&store, &config.base_url).await;

    Arc::new(AppState {
        db: pool,
        store,
        audit,
        config: Arc::new(ArcSwap::from_pointee(config)),
        webauthn,
        ssh_ca: None,
        oidc_key,
        oidc_rsa_key: Some(oidc_rsa_key),
        state_signer: StateTokenSigner::local(
            b"test_jwt_secret_must_be_at_least_32_characters_long".to_vec(),
        ),
        github_app: None,
        http_client: reqwest::Client::new(),
        session_cache: SessionCache::new(10_000, 30),
        org_keys_cache: Default::default(),
        policy: Default::default(),
        idps: Vec::new(),
        client_cert_trust: Some(test_client_ca().trust()),
        app_attest_trust: test_app_attest_ca().trust(),
    })
}

/// Create test app (router + state) for handler testing.
pub async fn test_app() -> (Router, Arc<AppState>) {
    let state = test_app_state().await;
    let config = state.config();
    let router = build_app(state.clone(), &config).expect("Failed to build test app router");
    (router, state)
}

/// Create a test app whose document store is configured via `configure_store`
/// before the router is built.
///
/// Lets handler tests install [`DocumentStore::set_modify_test_hook`] to
/// deterministically drive the OCC race window through the full router.
pub async fn test_app_with_modify_hook<F>(configure_store: F) -> (Router, Arc<AppState>)
where
    F: FnOnce(&mut DocumentStore),
{
    let state = build_test_app_state(Vec::new(), configure_store).await;
    let config = state.config();
    let router = build_app(state.clone(), &config).expect("Failed to build test app router");
    (router, state)
}

/// Create test app (router + state) with the given upstream IdPs seeded.
pub async fn test_app_with_idps(idps: Vec<ConfiguredIdp>) -> (Router, Arc<AppState>) {
    let state = test_app_state_with_idps(idps).await;
    let config = state.config();
    let router = build_app(state.clone(), &config).expect("Failed to build test app router");
    (router, state)
}

/// Create a test app (router + state) whose outbound [`AppState::http_client`]
/// is the supplied one.
///
/// For tests that drive server-side HTTPS fetches of client-controlled URLs
/// (e.g. an OIDC Core §6.2 `request_uri`) against an in-process TLS mock: pass
/// a client built with `danger_accept_invalid_certs(true)` (or a custom CA) so
/// the fetch reaches the handler's fetch-and-validate logic rather than
/// failing at the TLS handshake.
pub async fn test_app_with_http_client(http_client: reqwest::Client) -> (Router, Arc<AppState>) {
    let state = build_test_app_state_with_http_client(Vec::new(), |_| {}, http_client).await;
    let config = state.config();
    let router = build_app(state.clone(), &config).expect("Failed to build test app router");
    (router, state)
}

/// Create a test app with no `tls_client_auth` client CA, as a server
/// started without `VOUCH_MTLS_CLIENT_CA_CERTS`.
pub async fn test_app_without_client_ca() -> (Router, Arc<AppState>) {
    let mut state = test_app_state().await;
    Arc::get_mut(&mut state)
        .expect("a fresh test state has one owner")
        .client_cert_trust = None;
    let config = state.config();
    let router = build_app(state.clone(), &config).expect("Failed to build test app router");
    (router, state)
}

/// Create test app with the certification test-mode endpoint enabled.
///
/// The certification token is set to a fixed value for testing.
pub async fn test_app_with_certification() -> (Router, Arc<AppState>) {
    use crate::config::NonEmptySecret;
    use secrecy::SecretString;
    let state = test_app_state().await;
    // Override config with certification token set
    let mut config = (**state.config()).clone();
    config.certification_test_token =
        NonEmptySecret::new(SecretString::from("test-cert-token-32bytes-padding!!"));
    state.config.store(Arc::new(config.clone()));
    let router = build_app(state.clone(), &config).expect("Failed to build test app router");
    (router, state)
}

/// Fixed `kid` for the process-wide test HTTP message-signing key.
const TEST_HTTPSIG_KID: &str = "vouch-test-httpsig-key";

/// Process-wide P-256 key used to sign `/v1/*` test requests, plus the JWKS
/// document registered for the first-party test client.
struct TestHttpSig {
    signer: EcdsaP256Signer,
    jwks: serde_json::Value,
}

static TEST_HTTPSIG: std::sync::LazyLock<TestHttpSig> = std::sync::LazyLock::new(|| {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use vouch_httpsig::algorithm::ecdsa_p256::EcdsaP256Signer;

    let signer = EcdsaP256Signer::generate(TEST_HTTPSIG_KID).expect("generate test httpsig key");
    // Uncompressed SEC1 point: 0x04 || x(32) || y(32).
    let pk = signer.public_key_bytes();
    let x = URL_SAFE_NO_PAD.encode(pk.get(1..33).expect("x coordinate"));
    let y = URL_SAFE_NO_PAD.encode(pk.get(33..65).expect("y coordinate"));
    let jwks = serde_json::json!({
        "keys": [{ "kty": "EC", "crv": "P-256", "x": x, "y": y, "kid": TEST_HTTPSIG_KID }]
    });
    TestHttpSig { signer, jwks }
});

/// Register the first-party OAuth client used by test sessions.
///
/// [`create_test_session_with`] mints tokens whose `client_id` is the server
/// `base_url` unless the spec names one. The `/v1/*` routes require an RFC 9421 signature, and the
/// server resolves the verifying key from the token client's registered JWKS.
/// Registering a client keyed to `base_url` with the shared test signing key
/// lets [`build_test_request`] transparently sign `/v1/*` requests so existing
/// handler tests keep exercising the full router.
async fn register_test_httpsig_client(store: &DocumentStore, base_url: &str) {
    use crate::db::documents::oauth::{
        FapiProfile, OAuthClientDoc, OAuthClientType, TokenEndpointAuthMethod,
    };

    let doc = OAuthClientDoc {
        user_id: None,
        client_id: base_url.to_string(),
        name: "Test First-Party Client".to_string(),
        description: None,
        application_type: OAuthClientType::Native,
        redirect_uris: Vec::new(),
        active: true,
        access_scope: AccessScope::Public,
        org_id: None,
        resource_uris: Vec::new(),
        jwks: Some(TEST_HTTPSIG.jwks.clone()),
        jwks_uri: None,
        token_endpoint_auth_method: TokenEndpointAuthMethod::default(),
        request_object_signing_alg: None,
        require_signed_request_object: None,
        fapi_profile: FapiProfile::default(),
        dpop_bound_access_tokens: false,
        grant_types: None,
        response_types: None,
        software_id: None,
        software_version: None,
        registration_source: Some(RegistrationSource::Manual),
        registration_access_token_hash: None,
        registration_metadata: None,
        id_token_signed_response_alg: JwsAlgorithm::Es256,
        tls_client_auth_subject_dn: None,
        tls_client_auth_san_dns: None,
        tls_client_auth_san_uri: None,
        tls_client_auth_san_ip: None,
        tls_client_auth_san_email: None,
        tls_client_certificate_bound_access_tokens: false,
        authorization_signed_response_alg: None,
        introspection_signed_response_alg: None,
        userinfo_signed_response_alg: None,
        request_uris: None,
        post_logout_redirect_uris: None,
        platform: None,
        attested_jkt: None,
    };
    store
        .insert(&doc)
        .await
        .expect("register first-party test httpsig client");
}

/// Whether a request to `uri` carrying these `headers` should be auto-signed.
///
/// Signs authenticated `/v1/*` requests (those with an `Authorization` header)
/// except the soft `/v1/auth/status` probe, mirroring the production
/// enforcement scope so unsigned/unauthenticated tests still see their 401s.
fn should_auto_sign(uri: &str, headers: &[(&str, &str)]) -> bool {
    let path = uri.split('?').next().unwrap_or(uri);
    if !path.starts_with("/v1/") || path == "/v1/auth/status" {
        return false;
    }
    headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("authorization"))
}

/// Compute RFC 9421 signature headers for a `/v1/*` test request using the
/// shared test signing key.
///
/// `uri` may be a path (`/v1/keys`) or a full URL; the signature covers
/// `@method` and `@path` (plus `content-digest` for bodies). Exposed so the
/// integration harness signs `/v1/*` requests with the same shared key whose
/// JWKS is registered for the first-party test client.
pub fn test_signature_headers(
    method: &str,
    uri: &str,
    body: Option<&[u8]>,
) -> Vec<(String, String)> {
    let has_body = body.is_some_and(|b| !b.is_empty());
    let body_bytes = body.unwrap_or_default();
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .body(body_bytes.to_vec())
        .expect("build signing request");

    if has_body {
        digest::set_content_digest(
            req.headers_mut(),
            body_bytes,
            vouch_httpsig::DigestAlgorithm::Sha256,
        )
        .expect("set content-digest");
    }

    let mut sig_builder = SignatureBuilder::new("sig1").method().path().created_now();
    if has_body {
        sig_builder = sig_builder.field("content-digest");
    }
    sig_builder
        .sign_request(&mut req, &TEST_HTTPSIG.signer)
        .expect("sign test request");

    let mut out = Vec::new();
    for name in ["signature-input", "signature", "content-digest"] {
        if let Some(v) = req.headers().get(name)
            && let Ok(s) = v.to_str()
        {
            out.push((name.to_string(), s.to_string()));
        }
    }
    out
}

/// Build a request with standard test extensions (no mTLS cert).
fn build_test_request(
    method: &str,
    uri: &str,
    body: Option<String>,
    headers: &[(&str, &str)],
) -> Request<Body> {
    let mut req_builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        req_builder = req_builder.header(*name, *value);
    }
    if should_auto_sign(uri, headers) {
        let body_ref = body.as_deref().map(str::as_bytes);
        for (name, value) in test_signature_headers(method, uri, body_ref) {
            req_builder = req_builder.header(name, value);
        }
    }
    let body = match body {
        Some(b) => Body::from(b),
        None => Body::empty(),
    };
    let request = req_builder.body(body).expect("Failed to build request");
    let (mut parts, body) = request.into_parts();
    parts
        .extensions
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 0))));
    Request::from_parts(parts, body)
}

/// Convert an `RdnSequence` to a `Name`. x509-cert gates the direct
/// conversion behind its `hazmat` feature; a DER round trip yields the same
/// value without enabling it in the server build.
pub fn test_name(rdns: &x509_cert::name::RdnSequence) -> x509_cert::name::Name {
    use der::{Decode as _, Encode as _};

    x509_cert::name::Name::from_der(&rdns.to_der().expect("encode RDN sequence"))
        .expect("decode Name")
}

/// A single-RDN `CN=<cn>` name.
pub fn test_cert_name(cn: &str) -> x509_cert::name::Name {
    use der::asn1::Utf8StringRef;

    let atv = x509_cert::attr::AttributeTypeAndValue {
        oid: der::oid::ObjectIdentifier::new_unwrap("2.5.4.3"),
        value: der::asn1::Any::from(Utf8StringRef::new(cn).expect("valid CN")),
    };
    let rdn = x509_cert::name::RelativeDistinguishedName::try_from(vec![atv]).expect("RDN");
    test_name(&x509_cert::name::RdnSequence::from(vec![rdn]))
}

/// Certificate profiles for test PKI. Each variant emits the extension set
/// x509-cert 0.2's `Profile` enum did: SKI on every certificate, AKI on
/// every non-root, `BasicConstraints`, and `KeyUsage` (`keyCertSign` +
/// `cRLSign` for CAs, `digitalSignature` + `nonRepudiation` for leaves).
/// x509-cert 0.3's own profiles enforce CA/Browser Forum naming rules that
/// these CN-only test names do not meet.
pub enum TestCertProfile {
    Root {
        subject: x509_cert::name::Name,
    },
    SubCa {
        issuer: x509_cert::name::Name,
        subject: x509_cert::name::Name,
        path_len_constraint: Option<u8>,
    },
    Leaf {
        issuer: x509_cert::name::Name,
        subject: x509_cert::name::Name,
    },
}

impl x509_cert::builder::profile::BuilderProfile for TestCertProfile {
    fn get_issuer(&self, subject: &x509_cert::name::Name) -> x509_cert::name::Name {
        match self {
            Self::Root { .. } => subject.clone(),
            Self::SubCa { issuer, .. } | Self::Leaf { issuer, .. } => issuer.clone(),
        }
    }

    fn get_subject(&self) -> x509_cert::name::Name {
        match self {
            Self::Root { subject } | Self::SubCa { subject, .. } | Self::Leaf { subject, .. } => {
                subject.clone()
            }
        }
    }

    fn build_extensions(
        &self,
        spk: spki::SubjectPublicKeyInfoRef<'_>,
        issuer_spk: spki::SubjectPublicKeyInfoRef<'_>,
        tbs: &x509_cert::certificate::TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<x509_cert::ext::Extension>> {
        use x509_cert::ext::ToExtension as _;
        use x509_cert::ext::pkix::{
            AuthorityKeyIdentifier, BasicConstraints, KeyUsage, KeyUsages, SubjectKeyIdentifier,
        };

        let subject = tbs.subject();
        let mut extensions = Vec::new();
        extensions.push(SubjectKeyIdentifier::try_from(spk)?.to_extension(subject, &extensions)?);
        if !matches!(self, Self::Root { .. }) {
            extensions.push(
                AuthorityKeyIdentifier::try_from(issuer_spk)?.to_extension(subject, &extensions)?,
            );
        }
        let (ca, path_len_constraint, key_usage) = match self {
            Self::Root { .. } => (true, None, KeyUsages::KeyCertSign | KeyUsages::CRLSign),
            Self::SubCa {
                path_len_constraint,
                ..
            } => (
                true,
                *path_len_constraint,
                KeyUsages::KeyCertSign | KeyUsages::CRLSign,
            ),
            Self::Leaf { .. } => (
                false,
                None,
                KeyUsages::DigitalSignature | KeyUsages::NonRepudiation,
            ),
        };
        extensions.push(
            BasicConstraints {
                ca,
                path_len_constraint,
            }
            .to_extension(subject, &extensions)?,
        );
        extensions.push(KeyUsage(key_usage).to_extension(subject, &extensions)?);
        Ok(extensions)
    }
}

/// Build a certificate for `subject_key` under `profile`, signed by `signer`,
/// valid for one day from now. `extra` extensions are added after the
/// profile's own.
pub fn build_test_cert(
    profile: TestCertProfile,
    subject_key: &p256::ecdsa::SigningKey,
    signer: &p256::ecdsa::SigningKey,
    extra: &[x509_cert::ext::Extension],
) -> Vec<u8> {
    use der::Encode as _;
    use x509_cert::builder::{Builder as _, CertificateBuilder};
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::time::Validity;

    let validity = Validity::from_now(core::time::Duration::from_secs(86400)).expect("validity");
    let serial = SerialNumber::new(&[1u8]).expect("serial");
    let spki = spki::SubjectPublicKeyInfoOwned::from_key(subject_key.verifying_key())
        .expect("subject public key info");

    let mut builder =
        CertificateBuilder::new(profile, serial, validity, spki).expect("cert builder");
    for ext in extra {
        builder.add_extension(ext.clone()).expect("add extension");
    }
    builder
        .build::<_, p256::ecdsa::DerSignature>(signer)
        .expect("build cert")
        .to_der()
        .expect("DER encode")
}

pub fn random_test_key() -> p256::ecdsa::SigningKey {
    use p256::elliptic_curve::Generate as _;

    p256::ecdsa::SigningKey::generate()
}

/// Generate a self-signed P-256 certificate DER for testing.
///
/// It chains to no trust anchor, so it suits `self_signed_tls_client_auth`
/// (RFC 8705 §2.2) and certificate-bound tokens (§3), and is refused by
/// `tls_client_auth` (§2.1). Use [`TestClientCa::issue`] for the latter.
pub fn make_test_cert_der(cn: &str) -> Vec<u8> {
    let key = random_test_key();
    let name = test_cert_name(cn);
    build_test_cert(
        TestCertProfile::Leaf {
            issuer: name.clone(),
            subject: name,
        },
        &key,
        &key,
        &[],
    )
}

/// An in-process TLS server standing in for `api.github.com` and
/// `github.com`. Each connection carries one request; `route` maps its request
/// line (`"GET /user/installations?per_page=100&page=1 HTTP/1.1"`) to a status
/// and JSON body.
pub struct GitHubMock {
    addr: SocketAddr,
    requests: Arc<std::sync::Mutex<Vec<String>>>,
}

impl GitHubMock {
    pub async fn spawn<F, Fut>(route: F) -> Self
    where
        F: Fn(String) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = (u16, serde_json::Value)> + Send + 'static,
    {
        use p256::pkcs8::EncodePrivateKey as _;

        let key = random_test_key();
        let name = test_cert_name("localhost");
        let cert = build_test_cert(
            TestCertProfile::Leaf {
                issuer: name.clone(),
                subject: name,
            },
            &key,
            &key,
            &[],
        );
        let key_der = key.to_pkcs8_der().expect("PKCS#8 key");
        let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("configure TLS versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(cert)],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key_der.as_bytes().to_vec().into()),
        )
        .expect("mock server config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock listener");
        let addr = listener.local_addr().expect("mock addr");
        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let route = Arc::new(route);
        let seen = requests.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let route = route.clone();
                let seen = seen.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let Some(line) = read_mock_request_line(&mut tls).await else {
                        return;
                    };
                    seen.lock().expect("mock request log").push(line.clone());
                    let (status, body) = route(line).await;
                    let body = body.to_string();
                    let head = format!(
                        "HTTP/1.1 {status} Mock\r\nContent-Type: application/json\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    use tokio::io::AsyncWriteExt as _;
                    drop(tls.write_all(head.as_bytes()).await);
                    drop(tls.write_all(body.as_bytes()).await);
                    drop(tls.shutdown().await);
                });
            }
        });
        Self { addr, requests }
    }

    /// An outbound client that sends both GitHub hosts to this mock.
    pub fn client(&self) -> reqwest::Client {
        reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .no_proxy()
            .resolve("api.github.com", self.addr)
            .resolve("github.com", self.addr)
            .build()
            .expect("build mock http client")
    }

    /// Request lines received so far, in arrival order.
    pub fn requests(&self) -> Vec<String> {
        self.requests.lock().expect("mock request log").clone()
    }
}

/// Read one HTTP/1.1 request (headers plus `Content-Length` body) and return
/// its request line.
///
/// A mock server must read the request before it answers: a response that
/// reaches hyper while it is still writing the request cancels the exchange
/// with `UnexpectedMessage`.
pub async fn read_mock_request_line<S>(stream: &mut S) -> Option<String>
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt as _;

    let mut buf: Vec<u8> = Vec::with_capacity(8192);
    let mut tmp = [0u8; 4096];
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(tmp.get(..n)?);
        let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = std::str::from_utf8(buf.get(..end)?).ok()?;
        let content_length = head
            .split("\r\n")
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        if buf.len() >= end.saturating_add(4).saturating_add(content_length) {
            return head.lines().next().map(str::to_string);
        }
    }
}

/// Test CA that issues `tls_client_auth` client certificates. Every test
/// `AppState` trusts it, as a deployment trusts the CAs in
/// `VOUCH_MTLS_CLIENT_CA_CERTS`.
pub struct TestClientCa {
    key: p256::ecdsa::SigningKey,
    name: x509_cert::name::Name,
    der: Vec<u8>,
}

/// The process-wide test client CA.
pub fn test_client_ca() -> &'static TestClientCa {
    static CA: std::sync::OnceLock<TestClientCa> = std::sync::OnceLock::new();
    CA.get_or_init(|| {
        let key = random_test_key();
        let name = test_cert_name("Vouch Test Client CA");
        let der = build_test_cert(
            TestCertProfile::Root {
                subject: name.clone(),
            },
            &key,
            &key,
            &[],
        );
        TestClientCa { key, name, der }
    })
}

impl TestClientCa {
    /// Issue a client certificate for `CN=<cn>`, signed by this CA.
    pub fn issue(&self, cn: &str) -> Vec<u8> {
        self.issue_with_eku(cn, &[])
    }

    /// Issue a client certificate for `CN=<cn>` carrying `eku` as its
    /// extended key usage.
    pub fn issue_with_eku(&self, cn: &str, eku: &[der::oid::ObjectIdentifier]) -> Vec<u8> {
        let subject = test_cert_name(cn);
        let extra: Vec<_> = if eku.is_empty() {
            Vec::new()
        } else {
            use x509_cert::ext::ToExtension as _;

            vec![
                x509_cert::ext::pkix::ExtendedKeyUsage(eku.to_vec())
                    .to_extension(&subject, &[])
                    .expect("EKU extension"),
            ]
        };
        build_test_cert(
            TestCertProfile::Leaf {
                issuer: self.name.clone(),
                subject,
            },
            &random_test_key(),
            &self.key,
            &extra,
        )
    }

    /// Issue an intermediate CA and a client certificate for `CN=<cn>` under
    /// it. Returns `(leaf_der, intermediate_der)`.
    pub fn issue_via_intermediate(&self, cn: &str) -> (Vec<u8>, Vec<u8>) {
        let intermediate_key = random_test_key();
        let intermediate_name = test_cert_name("Vouch Test Intermediate CA");
        let intermediate = build_test_cert(
            TestCertProfile::SubCa {
                issuer: self.name.clone(),
                subject: intermediate_name.clone(),
                path_len_constraint: Some(0),
            },
            &intermediate_key,
            &self.key,
            &[],
        );
        let leaf = build_test_cert(
            TestCertProfile::Leaf {
                issuer: intermediate_name,
                subject: test_cert_name(cn),
            },
            &random_test_key(),
            &intermediate_key,
            &[],
        );
        (leaf, intermediate)
    }

    /// The CA certificate as a PEM bundle, the form
    /// `VOUCH_MTLS_CLIENT_CA_CERTS` holds.
    pub fn pem(&self) -> String {
        der::pem::encode_string("CERTIFICATE", der::pem::LineEnding::LF, &self.der)
            .expect("PEM encode")
    }

    /// Trust anchors holding only this CA.
    pub(crate) fn trust(&self) -> ClientCertTrust {
        ClientCertTrust::from_pem(self.pem().as_bytes()).expect("test CA is a valid trust anchor")
    }
}

/// Stands in for Apple's App Attest service. Every test `AppState` trusts it.
pub struct TestAppAttestCa {
    key: p256::ecdsa::SigningKey,
    name: x509_cert::name::Name,
    der: Vec<u8>,
}

/// The process-wide test App Attest CA.
pub fn test_app_attest_ca() -> &'static TestAppAttestCa {
    static CA: std::sync::OnceLock<TestAppAttestCa> = std::sync::OnceLock::new();
    CA.get_or_init(|| {
        let key = random_test_key();
        let name = test_cert_name("Vouch Test App Attest CA");
        let der = build_test_cert(
            TestCertProfile::Root {
                subject: name.clone(),
            },
            &key,
            &key,
            &[],
        );
        TestAppAttestCa { key, name, der }
    })
}

/// What an attestation from [`TestAppAttestCa::attest`] says. The default is
/// what a signed `vouch` release on a fully secured Mac produces.
pub struct TestAppAttestSpec {
    /// App ID the authenticator data is made for.
    pub app_id: String,
    /// Signature counter.
    pub counter: u32,
    /// App Attest environment.
    pub aaguid: [u8; 16],
    /// Validation category, or `None` to leave the extension out.
    pub category: Option<[u8; 4]>,
    /// Key policy, or `None` to leave the certificate extension out.
    pub key_policy: Option<Vec<u8>>,
    /// Credential ID, or `None` for the hash of the attested key.
    pub credential_id: Option<[u8; 32]>,
}

impl Default for TestAppAttestSpec {
    fn default() -> Self {
        Self {
            app_id: app_attest::APP_ID.to_string(),
            counter: 0,
            aaguid: *app_attest::AAGUID,
            category: Some(app_attest::DEVELOPER_ID),
            key_policy: Some(app_attest::MACOS_KEY_POLICY.to_vec()),
            credential_id: None,
        }
    }
}

impl TestAppAttestCa {
    /// Make an attestation object over `client_data_hash`.
    pub fn attest(&self, client_data_hash: &[u8; 32], spec: TestAppAttestSpec) -> Vec<u8> {
        use aws_lc_rs::digest::{SHA256, digest};
        use ciborium::Value;

        let key = random_test_key();
        let public_key = key.verifying_key().to_sec1_point(false);
        let credential_id = spec.credential_id.map_or_else(
            || digest(&SHA256, public_key.as_bytes()).as_ref().to_vec(),
            Vec::from,
        );

        let mut auth_data = digest(&SHA256, spec.app_id.as_bytes()).as_ref().to_vec();
        auth_data.push(0xc1);
        auth_data.extend(spec.counter.to_be_bytes());
        auth_data.extend(spec.aaguid);
        auth_data.extend(
            u16::try_from(credential_id.len())
                .expect("credential ID length")
                .to_be_bytes(),
        );
        auth_data.extend(credential_id);
        ciborium::into_writer(&Value::Map(vec![]), &mut auth_data).expect("encode public key");
        if let Some(category) = spec.category {
            let extensions = Value::Map(vec![(
                Value::from(app_attest::VALIDATION_CATEGORY),
                Value::from(category.to_vec()),
            )]);
            ciborium::into_writer(&extensions, &mut auth_data).expect("encode extensions");
        }

        let mut signed = auth_data.clone();
        signed.extend(client_data_hash);
        let nonce = digest(&SHA256, &signed);
        let mut extensions = vec![apple_extension(
            crypto::oid::extension::APPLE_ATTEST_NONCE,
            1,
            nonce.as_ref(),
        )];
        if let Some(policy) = spec.key_policy {
            extensions.push(apple_extension(
                crypto::oid::extension::APPLE_ATTEST_KEY_POLICY,
                3,
                &policy,
            ));
        }
        let leaf = build_test_cert(
            TestCertProfile::Leaf {
                issuer: self.name.clone(),
                subject: test_cert_name("Vouch Test App Attest Key"),
            },
            &key,
            &self.key,
            &extensions,
        );

        let object = Value::Map(vec![
            (Value::from("fmt"), Value::from("apple-appattest")),
            (
                Value::from("attStmt"),
                Value::Map(vec![(
                    Value::from("x5c"),
                    Value::Array(vec![Value::from(leaf)]),
                )]),
            ),
            (Value::from("authData"), Value::from(auth_data)),
        ]);
        let mut encoded = Vec::new();
        ciborium::into_writer(&object, &mut encoded).expect("encode attestation object");
        encoded
    }

    /// Trust anchors holding only this CA.
    pub(crate) fn trust(&self) -> AppAttestTrust {
        use der::Decode as _;

        AppAttestTrust::for_test(
            x509_cert::Certificate::from_der(&self.der).expect("test CA certificate"),
        )
    }
}

/// An extension in the shape Apple uses: `SEQUENCE { [tag] OCTET STRING }`.
fn apple_extension(
    id: der::oid::ObjectIdentifier,
    tag: u8,
    contents: &[u8],
) -> x509_cert::ext::Extension {
    let tlv = |tag: u8, contents: &[u8]| {
        let mut out = vec![
            tag,
            u8::try_from(contents.len()).expect("short form length"),
        ];
        out.extend_from_slice(contents);
        out
    };
    let value = tlv(0x30, &tlv(0xa0 | tag, &tlv(0x04, contents)));
    x509_cert::ext::Extension {
        extn_id: id,
        critical: false,
        extn_value: der::asn1::OctetString::new(value).expect("extension value"),
    }
}

/// Build a request that simulates the real mTLS port.
///
/// Injects only `ConnectInfo<PeerClientCert>` (carrying the peer `SocketAddr`)
/// — the single connection extension axum's
/// `into_make_service_with_connect_info::<PeerClientCert>()` inserts on the
/// mTLS port — so `OptionalClientCert` extracts the cert and the rate limiter
/// / `ClientInfo` extractors resolve the peer IP through `PeerClientCert`
/// (`connection_peer`'s fallback path). Pass `None` for `cert_der` to
/// simulate a connection where no client certificate was presented.
fn build_test_request_with_cert(
    method: &str,
    uri: &str,
    body: Option<String>,
    headers: &[(&str, &str)],
    cert_der: Option<Vec<u8>>,
) -> Request<Body> {
    use crate::infra::mtls_listener::PeerClientCert;

    let mut req_builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        req_builder = req_builder.header(*name, *value);
    }
    let body = match body {
        Some(b) => Body::from(b),
        None => Body::empty(),
    };
    let request = req_builder.body(body).expect("Failed to build request");
    let (mut parts, body) = request.into_parts();
    // Simulate the real mTLS port. axum's
    // `into_make_service_with_connect_info::<PeerClientCert>()` injects exactly
    // one `ConnectInfo<T>` per connection — `ConnectInfo<PeerClientCert>` — so
    // the mTLS port has no separate `ConnectInfo<SocketAddr>`. The peer address
    // rides on `PeerClientCert.peer_addr`, and the rate limiter / `ClientInfo`
    // extractors resolve it via `connection_peer`. Injecting
    // `ConnectInfo<SocketAddr>` here would mask the production mTLS condition
    // (the prior harness did, hiding the `client_ip: null` / 500 regression).
    parts.extensions.insert(ConnectInfo(PeerClientCert {
        peer_chain_der: cert_der.into_iter().collect(),
        peer_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
    }));
    Request::from_parts(parts, body)
}

/// Helper for making test HTTP requests.
pub async fn http_request(
    app: &Router,
    method: &str,
    uri: &str,
    body: Option<String>,
    headers: &[(&str, &str)],
) -> (StatusCode, String) {
    let request = build_test_request(method, uri, body, headers);

    let response: axum::response::Response = app
        .clone()
        .oneshot(request)
        .await
        .expect("Failed to execute request");

    let status = response.status();
    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("Failed to read response body");
    let body_str = String::from_utf8_lossy(&body_bytes).to_string();

    (status, body_str)
}

/// Full response from an HTTP request, including headers.
pub struct HttpResponse {
    /// HTTP status code.
    pub status: StatusCode,
    /// Response body as a string.
    pub body: String,
    /// Response headers.
    pub headers: axum::http::HeaderMap,
}

impl HttpResponse {
    /// The body parsed as JSON.
    ///
    /// # Errors
    ///
    /// Returns an error if the body is not JSON of type `T`.
    pub fn json<T: serde::de::DeserializeOwned>(&self) -> serde_json::Result<T> {
        serde_json::from_str(&self.body)
    }
}

/// Helper for making test HTTP requests that returns full response including headers.
pub async fn http_request_full(
    app: &Router,
    method: &str,
    uri: &str,
    body: Option<String>,
    headers: &[(&str, &str)],
) -> HttpResponse {
    let mut req_builder = Request::builder().method(method).uri(uri);

    for (name, value) in headers {
        req_builder = req_builder.header(*name, *value);
    }

    if should_auto_sign(uri, headers) {
        let body_ref = body.as_deref().map(str::as_bytes);
        for (name, value) in test_signature_headers(method, uri, body_ref) {
            req_builder = req_builder.header(name, value);
        }
    }

    let body = match body {
        Some(b) => Body::from(b),
        None => Body::empty(),
    };

    let request = req_builder.body(body).expect("Failed to build request");
    let (mut parts, body) = request.into_parts();
    parts
        .extensions
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 0))));
    let request = Request::from_parts(parts, body);

    let response: axum::response::Response = app
        .clone()
        .oneshot(request)
        .await
        .expect("Failed to execute request");

    let status = response.status();
    let response_headers = response.headers().clone();
    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("Failed to read response body");
    let body_str = String::from_utf8_lossy(&body_bytes).to_string();

    HttpResponse {
        status,
        body: body_str,
        headers: response_headers,
    }
}

/// Helper for making GET requests.
pub async fn http_get(app: &Router, uri: &str, headers: &[(&str, &str)]) -> (StatusCode, String) {
    http_request(app, "GET", uri, None, headers).await
}

/// Helper for making GET requests that returns full response including headers.
pub async fn http_get_full(app: &Router, uri: &str, headers: &[(&str, &str)]) -> HttpResponse {
    http_request_full(app, "GET", uri, None, headers).await
}

/// Helper for making POST requests with form body.
pub async fn http_post_form(
    app: &Router,
    uri: &str,
    body: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, String) {
    let mut all_headers = vec![("Content-Type", "application/x-www-form-urlencoded")];
    all_headers.extend_from_slice(headers);
    http_request(app, "POST", uri, Some(body.to_string()), &all_headers).await
}

/// Helper for making POST requests with form body that returns full response including headers.
pub async fn http_post_form_full(
    app: &Router,
    uri: &str,
    body: &str,
    headers: &[(&str, &str)],
) -> HttpResponse {
    let mut all_headers = vec![("Content-Type", "application/x-www-form-urlencoded")];
    all_headers.extend_from_slice(headers);
    http_request_full(app, "POST", uri, Some(body.to_string()), &all_headers).await
}

/// Helper for making POST requests with JSON body.
pub async fn http_post_json(
    app: &Router,
    uri: &str,
    body: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, String) {
    let mut all_headers = vec![("Content-Type", "application/json")];
    all_headers.extend_from_slice(headers);
    http_request(app, "POST", uri, Some(body.to_string()), &all_headers).await
}

/// Helper for making PUT requests with JSON body.
pub async fn http_put_json(
    app: &Router,
    uri: &str,
    body: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, String) {
    let mut all_headers = vec![("Content-Type", "application/json")];
    all_headers.extend_from_slice(headers);
    http_request(app, "PUT", uri, Some(body.to_string()), &all_headers).await
}

/// Helper for making DELETE requests.
pub async fn http_delete(
    app: &Router,
    uri: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, String) {
    http_request(app, "DELETE", uri, None, headers).await
}

/// Helper for making DELETE requests that returns full response including headers.
pub async fn http_delete_full(app: &Router, uri: &str, headers: &[(&str, &str)]) -> HttpResponse {
    http_request_full(app, "DELETE", uri, None, headers).await
}

/// Helper for making POST form requests with an injected mTLS client certificate.
///
/// Mirrors [`http_post_form`] but injects the certificate via
/// `ConnectInfo<PeerClientCert>` so [`OptionalClientCert`] extracts it in the
/// handler. Pass `None` for `cert_der` to simulate a connection where no client
/// certificate was presented.
pub async fn http_post_form_with_cert(
    app: &Router,
    uri: &str,
    body: &str,
    headers: &[(&str, &str)],
    cert_der: Option<Vec<u8>>,
) -> (StatusCode, String) {
    let mut all_headers = vec![("Content-Type", "application/x-www-form-urlencoded")];
    all_headers.extend_from_slice(headers);
    let request =
        build_test_request_with_cert("POST", uri, Some(body.to_string()), &all_headers, cert_der);
    let response: axum::response::Response = app
        .clone()
        .oneshot(request)
        .await
        .expect("Failed to execute request");
    let status = response.status();
    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("Failed to read response body");
    (status, String::from_utf8_lossy(&body_bytes).to_string())
}

/// Helper for making POST JSON requests with an injected mTLS client certificate.
///
/// Mirrors [`http_post_json`] but injects the certificate via
/// `ConnectInfo<PeerClientCert>` so [`OptionalClientCert`] extracts it in the
/// handler. Pass `None` for `cert_der` to simulate a connection where no client
/// certificate was presented.
pub async fn http_post_json_with_cert(
    app: &Router,
    uri: &str,
    body: &str,
    headers: &[(&str, &str)],
    cert_der: Option<Vec<u8>>,
) -> (StatusCode, String) {
    let mut all_headers = vec![("Content-Type", "application/json")];
    all_headers.extend_from_slice(headers);
    let request =
        build_test_request_with_cert("POST", uri, Some(body.to_string()), &all_headers, cert_der);
    let response: axum::response::Response = app
        .clone()
        .oneshot(request)
        .await
        .expect("Failed to execute request");
    let status = response.status();
    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("Failed to read response body");
    (status, String::from_utf8_lossy(&body_bytes).to_string())
}

/// Helper for making GET requests with an injected mTLS client certificate.
///
/// The `cert_der` is injected via `ConnectInfo<PeerClientCert>` so that
/// `OptionalClientCert` extracts it in the handler. Pass `None` to simulate
/// a connection where no client certificate was presented.
pub async fn http_get_with_cert(
    app: &Router,
    uri: &str,
    headers: &[(&str, &str)],
    cert_der: Option<Vec<u8>>,
) -> (StatusCode, String) {
    let request = build_test_request_with_cert("GET", uri, None, headers, cert_der);
    let response: axum::response::Response = app
        .clone()
        .oneshot(request)
        .await
        .expect("Failed to execute request");
    let status = response.status();
    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("Failed to read response body");
    (status, String::from_utf8_lossy(&body_bytes).to_string())
}

/// Create a test user in the database.
pub async fn create_test_user(store: &DocumentStore, email: &str) -> User {
    let (user_id, _created) = db::upsert_user(store, email, Some("Test User"))
        .await
        .expect("Failed to create test user");
    db::get_user_by_id(store, &user_id)
        .await
        .expect("Failed to fetch test user")
        .expect("Test user not found after creation")
}

/// Parse a domain literal for a fixture.
///
/// Panics on a literal that is not a valid domain: a test that needs a
/// malformed one belongs at the layer that parses the domain (the OIDC
/// `hd` claim, the SAML `domain_attribute`, or the admin add-domain form),
/// because nothing downstream of those can hold one.
#[must_use]
pub fn test_domain(domain: &str) -> Domain {
    Domain::parse(domain).expect("test fixture domain must be valid")
}

/// Create a test organization in the database.
pub async fn create_test_org(store: &DocumentStore, domain: &str) -> Organization {
    db::create_organization(store, domain, Some("Test Org"), None)
        .await
        .expect("Failed to create test org")
}

/// Create a test user with organization membership.
pub async fn create_test_user_in_org(
    store: &DocumentStore,
    email: &str,
    org_id: &str,
    is_admin: bool,
) -> User {
    let (user_id, _created) =
        db::upsert_user_with_org(store, email, Some("Test User"), Some(org_id), is_admin)
            .await
            .expect("Failed to create test user in org");
    db::get_user_by_id(store, &user_id)
        .await
        .expect("Failed to fetch test user")
        .expect("Test user not found after creation")
}

/// Delete a test authenticator, cascading to its sessions.
///
/// `db::delete_authenticator` takes a transaction so its cascade cannot land
/// half-applied; tests that just need a key gone go through here rather than
/// repeating begin/commit at each call site.
pub async fn remove_test_authenticator(
    store: &DocumentStore,
    session_cache: &db::SessionCache,
    authenticator_id: &str,
) {
    let mut tx = store.begin().await.expect("Failed to start transaction");
    let deleted = db::delete_authenticator(&mut tx, authenticator_id)
        .await
        .expect("Failed to delete authenticator");
    tx.commit().await.expect("Failed to commit deletion");
    session_cache.evict(deleted);
}

/// Create a test authenticator for a user.
pub async fn create_test_authenticator(store: &DocumentStore, user_id: &str) -> String {
    db::create_authenticator(
        store,
        &CreateAuthenticatorParams {
            user_id,
            name: "Test Key",
            credential_id: format!("test-cred-{}", uuid::Uuid::now_v7()).as_bytes(),
            public_key: &[0u8; 32],
            aaguid: None,
            user_handle: Some(user_id.as_bytes()),
            attestation_verified: false,
            counter: 0,
        },
    )
    .await
    .expect("Failed to create authenticator")
}

/// A registered Ed25519 authenticator whose assertions verify.
pub struct TestSigningAuthenticator {
    key: aws_lc_rs::signature::Ed25519KeyPair,
    /// The authenticator row's ID.
    pub authenticator_id: String,
    /// The credential ID the row was registered under.
    pub credential_id: Vec<u8>,
}

/// The parts of a signed `webauthn.get` assertion.
pub struct TestAssertion {
    /// `authenticatorData`: RP ID hash, UP and UV flags, `sign_count`.
    pub authenticator_data: Vec<u8>,
    /// `clientDataJSON` naming the challenge and origin.
    pub client_data_json: Vec<u8>,
    /// Signature over `authenticator_data || SHA-256(client_data_json)`.
    pub signature: Vec<u8>,
}

/// Register an Ed25519 authenticator for `user_id` with stored counter
/// `counter`, under `credential_id`, with `user_id` as its user handle.
pub async fn create_test_signing_authenticator(
    store: &DocumentStore,
    user_id: &str,
    credential_id: &[u8],
    counter: u32,
) -> TestSigningAuthenticator {
    use aws_lc_rs::signature::KeyPair;

    let key = aws_lc_rs::signature::Ed25519KeyPair::generate().expect("generate Ed25519 key");
    let cose = ciborium::Value::Map(vec![
        (1.into(), 1.into()),    // kty: OKP
        (3.into(), (-8).into()), // alg: EdDSA
        ((-1).into(), 6.into()), // crv: Ed25519
        (
            (-2).into(),
            ciborium::Value::Bytes(key.public_key().as_ref().to_vec()),
        ),
    ]);
    let mut public_key = Vec::new();
    ciborium::into_writer(&cose, &mut public_key).expect("encode COSE key");
    let authenticator_id = db::create_authenticator(
        store,
        &CreateAuthenticatorParams {
            user_id,
            name: "Signing Key",
            credential_id,
            public_key: &public_key,
            aaguid: None,
            user_handle: Some(user_id.as_bytes()),
            attestation_verified: false,
            counter,
        },
    )
    .await
    .expect("create signing authenticator");
    TestSigningAuthenticator {
        key,
        authenticator_id,
        credential_id: credential_id.to_vec(),
    }
}

impl TestSigningAuthenticator {
    /// Sign a user-verified assertion for `rp_id` and `origin` over
    /// `challenge`, reporting `sign_count`.
    #[must_use]
    pub fn sign_assertion(
        &self,
        rp_id: &str,
        origin: &str,
        challenge: &[u8],
        sign_count: u32,
    ) -> TestAssertion {
        use aws_lc_rs::digest::{SHA256, digest};
        use base64::Engine;

        let mut authenticator_data = digest(&SHA256, rp_id.as_bytes()).as_ref().to_vec();
        authenticator_data.push(0x05); // UP + UV
        authenticator_data.extend_from_slice(&sign_count.to_be_bytes());
        let client_data_json = serde_json::to_vec(&serde_json::json!({
            "type": "webauthn.get",
            "challenge": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(challenge),
            "origin": origin,
        }))
        .expect("encode client data");
        let mut signed = authenticator_data.clone();
        signed.extend_from_slice(digest(&SHA256, &client_data_json).as_ref());
        TestAssertion {
            signature: self.key.sign(&signed).as_ref().to_vec(),
            authenticator_data,
            client_data_json,
        }
    }
}

/// A modify hook that bumps the version of the authenticator named in
/// `target` on every optimistic-concurrency attempt without touching its
/// counter. A counter commit's decision keeps passing while its
/// compare-and-update keeps losing, until the retries run out and the commit
/// fails at the storage layer.
#[cfg(test)]
pub(crate) fn authenticator_version_bump_hook(
    writer: DocumentStore,
    target: Arc<std::sync::Mutex<Option<String>>>,
) -> ModifyTestHook {
    use crate::db::documents::authenticator::AuthenticatorDoc;

    Arc::new(move |doc_id: &str, _attempt: u32| {
        let writer = writer.clone();
        let doc_id = doc_id.to_string();
        let target = Arc::clone(&target);
        Box::pin(async move {
            let wanted = target.lock().expect("target lock").clone();
            if wanted.as_deref() != Some(doc_id.as_str()) {
                return;
            }
            let doc = writer
                .get::<AuthenticatorDoc>(&doc_id)
                .await
                .expect("read authenticator")
                .expect("authenticator exists");
            let mut data = doc.data;
            data.name = format!("bump-at-v{}", doc.version);
            writer
                .update(&doc_id, &data)
                .await
                .expect("bump authenticator version");
        })
    })
}

/// Overwrite a document's stored body with text that does not decode, so the
/// next read of that document fails at the storage layer.
pub async fn corrupt_document(store: &DocumentStore, id: &str) {
    let pool = match store.pool() {
        Pool::Sqlite(p) => Some(p),
        Pool::Postgres(_) => None,
    }
    .expect("the test database is SQLite");
    let rows = sqlx::query("UPDATE documents SET data = 'not-json' WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await
        .expect("corrupt document")
        .rows_affected();
    assert_eq!(rows, 1, "no document with id {id}");
}

/// Resolve the session-time `hardware_aaguid` / `org_domain` snapshot the way
/// production call sites do — by fetching the authenticator and the user's
/// organization domain. Used by every test session helper so tests exercise
/// the same denormalization path the server uses.
async fn resolve_session_snapshot(
    state: &AppState,
    user_id: &str,
    auth_id: Option<&str>,
) -> (Option<String>, Option<String>) {
    let hardware_aaguid = match auth_id {
        Some(id) => db::get_authenticator_by_id(&state.store, id)
            .await
            .ok()
            .flatten()
            .and_then(|a| a.aaguid),
        None => None,
    };
    // Read-only, no `get_user_org_domain`: its lazy-backfill write would
    // fire first for any test that installs a `modify` hook to intercept a
    // specific document.
    let org_domain = match db::get_user_by_id(&state.store, user_id).await {
        Ok(Some(u)) => match (u.org_domain, u.org_id) {
            (Some(domain), _) => Some(domain),
            (None, Some(org_id)) => db::get_organization_domain(&state.store, &org_id)
                .await
                .unwrap_or(None),
            (None, None) => None,
        },
        _ => None,
    };
    (hardware_aaguid, org_domain)
}

/// How a test session's access token is bound to the party that may present
/// it, named the way a fixture site knows it: by thumbprint.
///
/// The production `TokenBinding` takes a
/// `ValidatedDpopProof` witness rather than a bare `jkt`, so a sender-constrained
/// token cannot be minted from a string that never passed proof validation.
/// [`create_test_session_with`] stands that witness up.
pub enum TestBinding<'a> {
    /// A bearer token: whoever holds it may present it.
    Bearer,
    /// RFC 9449 §6: `cnf.jkt` set to this JWK thumbprint.
    Dpop(&'a str),
    /// RFC 8705 §3.1: `cnf.x5t#S256` set to this certificate thumbprint.
    Mtls(&'a CertThumbprint),
}

/// The authentication assurance a test session's token claims.
///
/// The first two variants map onto `HardwareVerification` and travel the
/// ordinary issuance path. The third does not — see its docs.
pub enum TestVerification {
    /// A FIDO2 assertion happened: `hardware_verified: true`, `amr: [hwk, pin,
    /// user]`, `acr: aal3`. `auth_time` is when it happened; `None` models
    /// verification inherited from another token (RFC 8693 token exchange runs
    /// no ceremony of its own).
    Verified {
        /// When the assertion happened, at full precision. The token's
        /// `auth_time` claim is its whole second; the session row records
        /// the full instant.
        auth_time: Option<jiff::Timestamp>,
    },
    /// No FIDO2 assertion: `hardware_verified: false`, no `auth_time`, no
    /// `amr`/`acr`. The enrollment-bootstrap shape in `handlers/enroll.rs` —
    /// a real user and a persisted session minted right after upstream IdP
    /// sign-in.
    NotVerified,
    /// A token this deployment's issuer cannot produce: `hardware_verified`
    /// false alongside an `auth_time` a freshness gate would read as recent
    /// FIDO2. `HardwareVerification::NotVerified` has nowhere to put a
    /// timestamp, so the combination is unrepresentable by design (issue
    /// #1114) and this variant reaches it by mutating a minted token's claims
    /// and re-signing.
    ///
    /// That is the point: it produces what an older server's token, or a
    /// future regression, would put in front of the key handlers. Every claim
    /// other than `auth_time` and `jti` is whatever the production issuer
    /// produced, so a claim added later travels here automatically instead of
    /// silently diverging.
    ///
    /// Leaves two session rows for the user: the base token's and the mutated
    /// one's. [`create_test_session_with`] returns the mutated token.
    NotVerifiedForgedAuthTime {
        /// The `auth_time` to stamp on a session that ran no ceremony.
        auth_time: i64,
    },
}

/// Knobs that test-session fixture sites actually vary.
///
/// The canonical way to build a session; [`create_test_session_with`] is the
/// only place a `CreateOAuthTokenParams` literal is spelled out for tests.
/// `Default` supplies the ordinary hardware-verified bearer session, so a test
/// names only the axis it is about:
///
/// ```rust,ignore
/// let token = create_test_session_with(&state, TestSessionSpec {
///     user_id: &user.id,
///     email: &user.email,
///     auth_id: Some(&auth_id),
///     binding: TestBinding::Dpop(&jkt),
///     ..Default::default()
/// })
/// .await;
/// ```
pub struct TestSessionSpec<'a> {
    /// Subject of the token. Required — the default is empty and rejected.
    pub user_id: &'a str,
    /// Email claim and session-row email. Required — the default is empty and
    /// rejected.
    pub email: &'a str,
    /// Authenticator establishing the session, recorded server-side on the
    /// session row and used to resolve the `hardware_aaguid` snapshot.
    /// Default: `None`, the shape of a session minted before any key exists.
    pub auth_id: Option<&'a str>,
    /// OAuth client the token is issued to. Default: `None`, meaning this
    /// deployment's own `base_url` (first-party CLI/UI sessions).
    pub client_id: Option<&'a str>,
    /// RFC 8707 resource / RFC 8693 audience narrowing. Default: `None`,
    /// meaning `aud == client_id`.
    pub audience: Option<&'a str>,
    /// Sender-constraining. Default: [`TestBinding::Bearer`].
    pub binding: TestBinding<'a>,
    /// Authentication assurance. Default: [`TestVerification::Verified`] with
    /// `auth_time` now.
    pub verification: TestVerification,
    /// Granted scope. Default: `None`, meaning every scope. A scope without
    /// `email` mints a token with no `email` claim.
    pub scope: Option<ScopeSet>,
    /// Purpose recorded on the session row. Default:
    /// [`SessionPurpose::CredentialIssuance`], the session of a
    /// command-line login, which may obtain credentials.
    pub purpose: SessionPurpose,
}

impl Default for TestSessionSpec<'_> {
    #[expect(
        clippy::disallowed_methods,
        reason = "test fixtures construct their own instants"
    )]
    fn default() -> Self {
        Self {
            user_id: "",
            email: "",
            auth_id: Option::None,
            client_id: Option::None,
            audience: Option::None,
            binding: TestBinding::Bearer,
            verification: TestVerification::Verified {
                auth_time: Some(jiff::Timestamp::now()),
            },
            scope: Option::None,
            purpose: SessionPurpose::CredentialIssuance,
        }
    }
}

/// Create a test session with an OAuth access token stored in the database.
///
/// Returns the raw access token string. Uses the real `create_oauth_access_token`
/// service function with ES256 signing so the token validates through the full
/// token validation pipeline, and resolves the `hardware_aaguid` / `org_domain`
/// snapshot the way production call sites do.
pub async fn create_test_session_with(state: &AppState, spec: TestSessionSpec<'_>) -> String {
    use crate::assurance::HardwareVerification;
    use crate::services::auth::{
        ClientAuthProof, CreateOAuthTokenParams, GrantProof, SenderConstraintProof, TokenBinding,
        TokenIssuanceProof, create_oauth_access_token,
    };
    use crate::services::oidc::{ScopeSet, ValidatedDpopProof};
    use secrecy::ExposeSecret;

    assert!(
        !spec.user_id.is_empty() && !spec.email.is_empty(),
        "TestSessionSpec requires user_id and email; struct-update syntax defaults them to empty"
    );

    let (hardware_aaguid, org_domain) =
        resolve_session_snapshot(state, spec.user_id, spec.auth_id).await;

    let config = state.config();
    let client_id = spec.client_id.unwrap_or(&config.base_url);

    // Fixtures name a DPoP binding by thumbprint, so stand up the witness the
    // issuance path requires. Only reachable under `cfg(test)` /
    // `feature = "test-utils"`.
    let dpop_witness = match spec.binding {
        TestBinding::Dpop(jkt) => Some(ValidatedDpopProof::for_testing(
            jkt.to_string(),
            format!("test-jti-{jkt}"),
            Option::None,
        )),
        TestBinding::Bearer | TestBinding::Mtls(_) => Option::None,
    };
    let mtls_thumbprint = match spec.binding {
        TestBinding::Mtls(thumbprint) => Some(thumbprint),
        TestBinding::Bearer | TestBinding::Dpop(_) => Option::None,
    };

    let hardware_verification = match spec.verification {
        TestVerification::Verified { auth_time } => HardwareVerification::Verified { auth_time },
        // The forged variant mints an unverified token and mutates it below;
        // the issuer has no way to stamp the `auth_time` it wants.
        TestVerification::NotVerified | TestVerification::NotVerifiedForgedAuthTime { .. } => {
            HardwareVerification::NotVerified
        }
    };

    let result = create_oauth_access_token(
        state,
        CreateOAuthTokenParams {
            user_id: spec.user_id,
            email: spec.email,
            authenticator_id: spec.auth_id,
            client_id,
            scope: Some(spec.scope.clone().unwrap_or_else(ScopeSet::all)),
            binding: TokenBinding::new(dpop_witness.as_ref(), mtls_thumbprint),
            act: Option::None,
            audience: spec.audience,
            max_lifetime_secs: Option::None,
            hardware_verification,
            authorization_details: Option::None,
            hardware_aaguid: hardware_aaguid.as_deref(),
            org_domain: org_domain.as_deref(),
            source_code_hash: Option::None,
        },
        TokenIssuanceProof {
            grant: GrantProof::TestingOnly(spec.purpose),
            client_auth: ClientAuthProof::NoAuth(NoClientAuth::internal_endpoint()),
            sender_constraint: SenderConstraintProof::no_registered_client(),
        },
        test_arrival(),
    )
    .await
    .expect("Failed to create test session");

    let token = result.token.expose_secret().to_string();

    let TestVerification::NotVerifiedForgedAuthTime { auth_time } = spec.verification else {
        return token;
    };
    forge_auth_time(state, &spec, &token, auth_time).await
}

/// Re-sign `base` with `auth_time` stamped onto claims the issuer produced
/// without one, and persist a session row for the result.
///
/// Split out because it is the whole of
/// [`TestVerification::NotVerifiedForgedAuthTime`]: derive from a real token,
/// change the single field under test, leave everything else alone.
async fn forge_auth_time(
    state: &AppState,
    spec: &TestSessionSpec<'_>,
    base: &str,
    auth_time: i64,
) -> String {
    use crate::services::auth::{DecodedToken, decode_token};

    let DecodedToken::AccessToken(mut claims) = decode_token(
        base,
        &state.oidc_key,
        &state.config().base_url,
        test_arrival(),
    )
    .expect("the token this deployment just minted must decode");

    assert!(
        !claims.hardware_verified,
        "the base token must be unverified for this fixture to mean anything"
    );
    claims.auth_time = Some(at_second(auth_time));
    claims.jti = uuid::Uuid::now_v7().to_string();

    let token = state
        .oidc_key
        .sign_access_token_jwt(&claims)
        .await
        .expect("Failed to sign the forged-auth_time access token");

    let (hardware_aaguid, org_domain) =
        resolve_session_snapshot(state, spec.user_id, spec.auth_id).await;
    let expires_at = claims.exp;
    db::create_session(
        &state.store,
        &CreateSessionParams {
            user_id: spec.user_id,
            user_email: spec.email,
            token_hash: &crypto::hash_token(&token),
            authenticator_id: Option::None,
            expires_at,
            session_type: SessionPurpose::OAuthAccessToken,
            authorization_details: Option::None,
            hardware_aaguid: hardware_aaguid.as_deref(),
            org_domain: org_domain.as_deref(),
            client_id: Some(&claims.client_id),
            source_code_hash: Option::None,
            authenticated_at: None,
        },
    )
    .await
    .expect("Failed to persist the forged-auth_time session");

    token
}

/// Re-sign `base` with a custom `exp` claim stamped onto its claims and
/// persist a session row for the new token.
///
/// The base token is minted by [`create_test_session_with`] (with its full
/// `session_hours` lifetime), so this is the way a test produces a
/// still-decodable (non-expired), session-backed access token with a
/// shorter-than-default remaining TTL — the exact shape an RFC 8693
/// `subject_token` must have to exercise the subject-TTL cap. The returned
/// token is signed with this server's key, decodes via
/// [`crate::services::auth::decode_token`], and its `sessions` row is found
/// by the exchange path's `get_session_by_token_hash` lookup, so a token
/// exchange request submitted with it as `subject_token` walks the whole
/// production validation path.
///
/// `exp_seconds_from_now` must be positive; the resulting token must still
/// be valid at the time `decode_token` runs in `exchange_token` (no leeway,
/// see `crypto::jwt`).
///
/// Takes `user_id`/`email`/`auth_id` directly rather than a
/// [`TestSessionSpec`] so a test that has already moved a `spec` into
/// [`create_test_session_with`] to mint `base` can still call this helper
/// without rebuilding or cloning the struct.
#[expect(
    clippy::disallowed_methods,
    reason = "test fixtures construct their own instants"
)]
pub async fn forge_short_lived_access_token(
    state: &AppState,
    user_id: &str,
    email: &str,
    auth_id: Option<&str>,
    base: &str,
    exp_seconds_from_now: i64,
) -> String {
    use crate::services::auth::{DecodedToken, decode_token};

    assert!(
        exp_seconds_from_now > 0,
        "exp_seconds_from_now must be positive so the forged subject token is still valid"
    );

    let DecodedToken::AccessToken(mut claims) = decode_token(
        base,
        &state.oidc_key,
        &state.config().base_url,
        test_arrival(),
    )
    .expect("the token this deployment just minted must decode");

    let now = numeric_date::whole_second(jiff::Timestamp::now());
    claims.exp = now
        .checked_add(jiff::SignedDuration::from_secs(exp_seconds_from_now))
        .expect("exp_seconds_from_now in range");
    // Keep `nbf`/`iat` honest so nothing else about the token contradicts
    // the shortened lifetime; `jti` must change so the new token's hash is
    // distinct from the base token's.
    claims.iat = now;
    claims.nbf = Some(now);
    claims.jti = uuid::Uuid::now_v7().to_string();

    let token = state
        .oidc_key
        .sign_access_token_jwt(&claims)
        .await
        .expect("Failed to sign the short-lived access token");

    let (hardware_aaguid, org_domain) = resolve_session_snapshot(state, user_id, auth_id).await;
    let expires_at = claims.exp;
    db::create_session(
        &state.store,
        &CreateSessionParams {
            user_id,
            user_email: email,
            token_hash: &crypto::hash_token(&token),
            authenticator_id: Option::None,
            expires_at,
            session_type: SessionPurpose::OAuthAccessToken,
            authorization_details: Option::None,
            hardware_aaguid: hardware_aaguid.as_deref(),
            org_domain: org_domain.as_deref(),
            source_code_hash: Option::None,
            authenticated_at: None,
            client_id: Some(&claims.client_id),
        },
    )
    .await
    .expect("Failed to persist the short-lived session");

    token
}

/// Seed an already-expired session row for `user_id`/`email` keyed to an
/// opaque cookie value, and return `(cookie, token_hash)`.
///
/// The logout handlers hash the cookie and match rows by `token_hash`; they
/// never decode a JWT, so an opaque cookie is the faithful fixture. The row's
/// `expires_at` is one second in the past, which is the expired-but-not-yet-
/// reaped window: the expiry-filtering `get_session_by_token_hash` answers
/// `None` while the row still exists. `client_id` is the OAuth client the row
/// records it was issued to, and `purpose` is the row's session purpose.
///
/// For a `client_credentials` (M2M) row pass `SessionPurpose::M2MAccessToken`
/// with `user_id` set to the client's `client_id` and an empty `email`: that is
/// the shape `client_credentials.rs` persists, since there is no user. The
/// equality is Vouch's own storage choice. RFC 9068 §2.2 constrains only the
/// token's `sub` claim, which "SHOULD correspond to an identifier the
/// authorization server uses to indicate the client application"; it says
/// nothing about how the authorization server stores the session.
#[expect(
    clippy::disallowed_methods,
    reason = "test fixtures construct their own instants"
)]
pub async fn create_test_expired_session_row(
    state: &AppState,
    user_id: &str,
    email: &str,
    client_id: Option<&str>,
    purpose: SessionPurpose,
) -> (String, String) {
    let token = format!("expired-cookie-{}", uuid::Uuid::now_v7());
    let token_hash = crypto::hash_token(&token);
    let expires_at = jiff::Timestamp::now()
        .checked_sub(jiff::Span::new().seconds(1))
        .expect("backdate session row by 1s");
    db::create_session(
        &state.store,
        &CreateSessionParams {
            user_id,
            user_email: email,
            token_hash: &token_hash,
            authenticator_id: Option::None,
            expires_at,
            session_type: purpose,
            authorization_details: Option::None,
            hardware_aaguid: Option::None,
            org_domain: Option::None,
            client_id,
            source_code_hash: Option::None,
            authenticated_at: None,
        },
    )
    .await
    .expect("create expired session row");
    (token, token_hash)
}

/// Assert that every audit row of `event_type` records the test harness's
/// peer IP and the given `User-Agent`, and that at least one such row exists.
///
/// The `http_*` helpers inject `ConnectInfo(127.0.0.1)` and `test_config()`
/// sets no `trusted_proxies`, so the `ClientInfo` extractor resolves
/// `127.0.0.1`. A row with a null `client_ip` or `user_agent` means the writer
/// dropped the request's transport metadata.
pub async fn assert_audit_rows_record_transport(
    state: &AppState,
    event_type: &str,
    user_agent: &str,
) {
    let events = state
        .audit
        .query_events(&AuditEventFilter {
            event_types: Some(vec![event_type.to_string()]),
            ..Default::default()
        })
        .await
        .expect("query audit events");
    assert!(!events.is_empty(), "expected at least one {event_type} row");
    for event in &events {
        let data: serde_json::Value =
            serde_json::from_str(&event.data).expect("audit row data is valid JSON");
        assert_eq!(
            data.get("client_ip").and_then(|v| v.as_str()),
            Some("127.0.0.1"),
            "{event_type} row must record the requester's IP: {data}"
        );
        assert_eq!(
            data.get("user_agent").and_then(|v| v.as_str()),
            Some(user_agent),
            "{event_type} row must record the requester's User-Agent: {data}"
        );
    }
}

/// Create an org with an admin user, a FIDO2-verified session, and return
/// the admin plus the session's raw access token.
pub async fn create_test_org_admin(state: &AppState) -> (User, String) {
    let org = create_test_org(&state.store, "example.com").await;
    let admin = create_test_user_in_org(&state.store, "admin@example.com", &org.id, true).await;
    let auth_id = create_test_authenticator(&state.store, &admin.id).await;
    let token = create_test_session_with(
        state,
        TestSessionSpec {
            user_id: &admin.id,
            email: &admin.email,
            auth_id: Some(&auth_id),
            ..Default::default()
        },
    )
    .await;
    (admin, token)
}

/// Create an organization API token for testing, bound to the given org,
/// with an explicit scope set. Shared primitive behind
/// [`create_test_scim_token`] (default SCIM scopes) and
/// [`create_test_audit_token`] (`audit:read` only, no SCIM scopes).
///
/// `authenticate_scim` rejects tokens without an `org_id`, so every
/// test that authenticates via SCIM (or the audit events API's org-token
/// path) must supply one.
pub async fn create_test_org_token_with_scope(
    store: &DocumentStore,
    description: &str,
    org_id: &str,
    scope: ScimScopeSet,
) -> String {
    create_test_org_token_with_scope_expiring(store, description, org_id, scope, None).await
}

/// [`create_test_org_token_with_scope`] with an explicit expiry, for tests
/// about the active-token cap: `Some(past)` seeds an expired-but-present row,
/// `Some(future)` a live one.
pub async fn create_test_org_token_with_scope_expiring(
    store: &DocumentStore,
    description: &str,
    org_id: &str,
    scope: ScimScopeSet,
    expires_at: Option<jiff::Timestamp>,
) -> String {
    use aws_lc_rs::digest::{self, SHA256};
    use aws_lc_rs::rand as aws_rand;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    // Generate random token
    let mut bytes = [0u8; 32];
    aws_rand::fill(&mut bytes).expect("RNG failure");
    let token = URL_SAFE_NO_PAD.encode(bytes);

    // Hash for storage
    let token_hash = hex::encode(digest::digest(&SHA256, token.as_bytes()));

    // Token creation enforces the per-org cap against the organization row, so
    // the org must exist. Tests pass opaque ids like "test-org" rather than
    // building an org first, so seed one on demand.
    if store
        .get::<OrganizationDoc>(org_id)
        .await
        .expect("look up test org")
        .is_none()
    {
        store
            .insert_with_id(
                org_id,
                &OrganizationDoc {
                    // ".example" alone is a reserved TLD (RESERVED_TLDS) and
                    // is rejected by `Domain::parse`, which SCIM user
                    // creation now runs the candidate email's domain
                    // through — use the RFC 2606 second-level reservation
                    // instead so per-org_id domains stay both valid and
                    // collision-free.
                    domain: format!("{org_id}.example.com"),
                    name: Some(org_id.to_string()),
                    created_by_user_id: None,
                    additional_domains: Vec::new(),
                    subdomain: None,
                },
            )
            .await
            .expect("seed test org");
    }

    // Store in database with org_id so authenticate_scim accepts it
    db::create_scim_token(
        store,
        &CreateScimTokenParams {
            org_id,
            token_hash: &token_hash,
            description: Some(description),
            expires_at,
            scope,
        },
    )
    .await
    .expect("Failed to create SCIM token");

    token
}

/// Create a SCIM bearer token for testing, bound to the given org, with
/// the four default SCIM provisioning scopes (no `audit:read`).
pub async fn create_test_scim_token(
    store: &DocumentStore,
    description: &str,
    org_id: &str,
) -> String {
    create_test_org_token_with_scope(store, description, org_id, ScimScopeSet::default()).await
}

/// [`create_test_scim_token`] with an explicit expiry.
pub async fn create_test_scim_token_expiring(
    store: &DocumentStore,
    description: &str,
    org_id: &str,
    expires_at: Option<jiff::Timestamp>,
) -> String {
    create_test_org_token_with_scope_expiring(
        store,
        description,
        org_id,
        ScimScopeSet::default(),
        expires_at,
    )
    .await
}

/// Create an organization API token for testing with the `audit:read`
/// scope (and no SCIM scopes) — the token flavor
/// `GET /api/v1/org/audit-events` accepts from unattended pollers.
pub async fn create_test_audit_token(
    store: &DocumentStore,
    description: &str,
    org_id: &str,
) -> String {
    create_test_org_token_with_scope(
        store,
        description,
        org_id,
        ScimScopeSet::from_scopes(vec![ScimScope::AuditRead]),
    )
    .await
}

/// What JWKS, if any, a test OAuth client is created with.
#[derive(Default)]
pub enum TestJwks {
    /// No JWKS registered (DB column stays NULL). Default — preserves the
    /// current `create_test_oauth_client` behavior and keeps the ~4 tests
    /// that assert `jwks IS NONE` and the ~8 private_key_jwt tests that
    /// register their own key.
    #[default]
    None,
    /// The process-wide shared test signing key (`TEST_HTTPSIG.jwks`). Opts
    /// a custom client into transparently-signed `/v1/*` request verification
    /// using the key registered for the first-party test client.
    Shared,
    /// A caller-supplied JWKS document (e.g. a per-test `ClientKey` public JWK
    /// for negative/key-mismatch tests).
    Custom(serde_json::Value),
}

/// Knobs that test-client fixture sites actually vary.
///
/// All fields have `Default` values that reproduce the behavior of the old
/// `create_test_oauth_client` exactly (see the mapping table in the
/// `impl Default` below).  Use struct-update syntax to override only what the
/// test needs:
///
/// ```rust,ignore
/// create_test_client(&store, &user.id, TestClientSpec {
///     jwks: TestJwks::Shared,
///     ..Default::default()
/// }).await
/// ```
pub struct TestClientSpec {
    /// OAuth client display name. Default: `"Test App"`.
    pub name: String,
    /// Client application type. Default: `OAuthClientType::Web`.
    pub application_type: OAuthClientType,
    /// Registered redirect URIs. Default: `["https://example.com/callback"]`.
    pub redirect_uris: Vec<String>,
    /// Access scope (Personal vs Public). Default: `AccessScope::Public`.
    pub access_scope: AccessScope,
    /// Organisation the client belongs to. Default: `None`.
    pub org_id: Option<String>,
    /// Permitted resource URIs (RAR). Default: empty.
    pub resource_uris: Vec<String>,
    /// Token endpoint auth method override. Default: `None` (→ ClientSecretBasic).
    pub token_endpoint_auth_method: Option<TokenEndpointAuthMethod>,
    /// JWKS to register with the client. Default: `TestJwks::None`.
    pub jwks: TestJwks,
    /// Remote JWKS URI to register. Default: `None`. Required for clients whose
    /// keys are resolved through the JWKS cache, which is only ever populated
    /// by fetching this URI.
    pub jwks_uri: Option<String>,
    /// Require DPoP-bound access tokens. Default: `false`.
    pub dpop_bound_access_tokens: bool,
    /// Allowed grant types override. Default: `None`.
    pub grant_types: Option<Vec<String>>,
    /// Registered `response_types`. Default: `None` (the authorization
    /// endpoint treats an absent list as "defaults apply").
    pub response_types: Option<Vec<String>>,
    /// FAPI security profile. Default: `None` (→ FapiProfile::None).
    pub fapi_profile: Option<FapiProfile>,
    /// ID-token signing algorithm. Default: `JwsAlgorithm::Rs256`.
    pub id_token_signed_response_alg: JwsAlgorithm,
    /// mTLS subject DN for `tls_client_auth`. Default: `None`.
    pub tls_client_auth_subject_dn: Option<String>,
    /// Bind issued tokens to the mTLS certificate. Default: `false`.
    pub tls_client_certificate_bound_access_tokens: bool,
    /// UserInfo JWT signing algorithm override. Default: `None`.
    pub userinfo_signed_response_alg: Option<JwsAlgorithm>,
    /// Introspection JWT signing algorithm override. Default: `None`.
    pub introspection_signed_response_alg: Option<JwsAlgorithm>,
    /// JARM response signing algorithm override. Default: `None` (ES256).
    pub authorization_signed_response_alg: Option<JwsAlgorithm>,
    /// Whether to mint a client secret. `false` for public/SPA clients. Default: `true`.
    pub with_secret: bool,
    /// Restrict request-object signing algorithm. Default: `None`.
    pub request_object_signing_alg: Option<JwsAlgorithm>,
    /// Require a signed request object (JAR). Default: `None`.
    pub require_signed_request_object: Option<bool>,
    /// Registered post-logout redirect URIs (RP-Initiated Logout). Default: empty.
    pub post_logout_redirect_uris: Vec<String>,
    /// RFC 7592 registration access token hash. Default: `None` (no RFC 7592
    /// management access — `lookup_and_verify_registration_token` treats a
    /// client with no stored hash as `invalid_token`). Set this to exercise
    /// the RFC 7592 GET/PUT/DELETE endpoints against a client built through
    /// this factory rather than through `/oauth/register`.
    pub registration_access_token_hash: Option<String>,
    /// Stored RFC 7591 registration metadata (`logo_uri`, `policy_uri`, ...).
    /// Default: `None`.
    pub registration_metadata: Option<serde_json::Value>,
    /// Operating system the CLI said it runs on. Default: Linux, which needs
    /// no attestation; a client with the fido2-assertion grant and no platform
    /// is refused every grant.
    pub platform: Option<OperatingSystem>,
    /// Thumbprint of the attested client key. Default: `None`.
    pub attested_jkt: Option<String>,
}

/// Every `grant_type` the token endpoint dispatches (`OAuthGrantType`), as the
/// wire strings registration stores in `grant_types`. Test clients default to
/// being authorized for *all* supported grants so a test that exercises, say,
/// the token-exchange or fido2-assertion grant does not first have to opt into
/// it — the grant_types authorization check (`is_authorized_for_grant`,
/// RFC 6749 §5.2 `unauthorized_client`) would otherwise reject a client whose
/// `grant_types` was left `None`. Tests that *verify* the authorization check
/// restrict the client explicitly (e.g. `enable_grant_types(&["authorization_code"])`).
#[must_use]
pub fn all_supported_grant_types() -> Vec<String> {
    OAuthGrantType::supported_wire_values()
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

impl Default for TestClientSpec {
    fn default() -> Self {
        Self {
            name: "Test App".to_string(),
            application_type: OAuthClientType::Web,
            redirect_uris: vec!["https://example.com/callback".to_string()],
            // Intentionally Public, not AccessScope::default() which is Personal.
            access_scope: AccessScope::Public,
            org_id: Option::None,
            resource_uris: vec![],
            token_endpoint_auth_method: Option::None,
            jwks: TestJwks::None,
            jwks_uri: Option::None,
            dpop_bound_access_tokens: false,
            // Authorized for every grant by default (see `all_supported_grant_types`)
            // so grant-exercising tests do not silently hit the §5.2
            // `unauthorized_client` check. Restrict explicitly to test denial.
            grant_types: Some(all_supported_grant_types()),
            response_types: Option::None,
            fapi_profile: Option::None,
            id_token_signed_response_alg: JwsAlgorithm::Rs256,
            tls_client_auth_subject_dn: Option::None,
            tls_client_certificate_bound_access_tokens: false,
            userinfo_signed_response_alg: Option::None,
            introspection_signed_response_alg: Option::None,
            authorization_signed_response_alg: Option::None,
            with_secret: true,
            request_object_signing_alg: Option::None,
            require_signed_request_object: Option::None,
            post_logout_redirect_uris: vec![],
            registration_access_token_hash: Option::None,
            registration_metadata: Option::None,
            platform: Some(OperatingSystem::Linux),
            attested_jkt: Option::None,
        }
    }
}

/// Result of creating a test OAuth client with credentials.
pub struct TestOAuthClient {
    /// The internal application ID (database primary key).
    pub app_id: String,
    /// The client_id.
    pub client_id: String,
    /// The plaintext client secret.
    pub client_secret: String,
}

impl TestOAuthClient {
    /// Build a `Basic` authorization header value for this client.
    pub fn basic_auth_header(&self) -> String {
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD;
        let creds = format!("{}:{}", self.client_id, self.client_secret);
        format!("Basic {}", STANDARD.encode(creds))
    }
}

/// Create a test OAuth client from a [`TestClientSpec`].
///
/// This is the canonical factory. All other `create_test_*_oauth_client`
/// helpers delegate here.
pub async fn create_test_client(
    store: &DocumentStore,
    user_id: &str,
    spec: TestClientSpec,
) -> TestOAuthClient {
    use aws_lc_rs::rand as aws_rand;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    // Resolve the JWKS value from the spec variant.
    let jwks_value: Option<serde_json::Value> = match spec.jwks {
        TestJwks::None => Option::None,
        TestJwks::Shared => Some(TEST_HTTPSIG.jwks.clone()),
        TestJwks::Custom(v) => Some(v),
    };

    // `TestClientSpec` still offers the two knobs separately; pairing them here
    // is what a caller setting both would trip on, which mirrors the endpoints.
    let client_keys = ClientKeys::from_stored(jwks_value, spec.jwks_uri.clone())
        .expect("test spec sets jwks or jwks_uri, never both");

    let (client, client_id) = db::create_oauth_client(
        store,
        &CreateOAuthClientParams {
            user_id: Some(user_id),
            name: &spec.name,
            description: Option::None,
            application_type: spec.application_type,
            redirect_uris: &spec.redirect_uris,
            access_scope: spec.access_scope,
            org_id: spec.org_id.as_deref(),
            resource_uris: &spec.resource_uris,
            token_endpoint_auth_method: spec.token_endpoint_auth_method.unwrap_or_default(),
            keys: client_keys.as_ref(),
            fapi_profile: spec.fapi_profile,
            dpop_bound_access_tokens: if spec.dpop_bound_access_tokens {
                Some(true)
            } else {
                Option::None
            },
            grant_types: spec.grant_types.as_deref(),
            response_types: spec.response_types.as_deref(),
            software_id: Option::None,
            software_version: Option::None,
            registration_source: RegistrationSource::Manual,
            registration_access_token_hash: spec.registration_access_token_hash.as_deref(),
            registration_metadata: spec.registration_metadata.as_ref(),
            id_token_signed_response_alg: spec.id_token_signed_response_alg,
            tls_client_auth_subject_dn: spec.tls_client_auth_subject_dn.as_deref(),
            tls_client_auth_san_dns: Option::None,
            tls_client_auth_san_uri: Option::None,
            tls_client_auth_san_ip: Option::None,
            tls_client_auth_san_email: Option::None,
            tls_client_certificate_bound_access_tokens: if spec
                .tls_client_certificate_bound_access_tokens
            {
                Some(true)
            } else {
                Option::None
            },
            authorization_signed_response_alg: spec.authorization_signed_response_alg,
            introspection_signed_response_alg: spec.introspection_signed_response_alg,
            request_object_signing_alg: spec.request_object_signing_alg,
            require_signed_request_object: spec.require_signed_request_object,
            userinfo_signed_response_alg: spec.userinfo_signed_response_alg,
            request_uris: Option::None,
            post_logout_redirect_uris: if spec.post_logout_redirect_uris.is_empty() {
                Option::None
            } else {
                Some(spec.post_logout_redirect_uris.clone())
            },
            platform: spec.platform,
            attested_jkt: spec.attested_jkt.as_deref(),
        },
    )
    .await
    .expect("Failed to create test OAuth client");

    // Mint a client secret when requested (secret clients only).
    let secret = if spec.with_secret {
        let mut secret_bytes = [0u8; 32];
        aws_rand::fill(&mut secret_bytes).expect("RNG failure");
        let raw = URL_SAFE_NO_PAD.encode(secret_bytes);
        let secret_hash = handlers::hash_token(&raw);
        db::create_oauth_client_secret(store, &client.id, &secret_hash, Some("test"), None)
            .await
            .expect("Failed to create test OAuth client secret");
        raw
    } else {
        String::new()
    };

    TestOAuthClient {
        app_id: client.id,
        client_id,
        client_secret: secret,
    }
}

/// Create a test OAuth client with a secret for use in tests.
pub async fn create_test_oauth_client(store: &DocumentStore, user_id: &str) -> TestOAuthClient {
    create_test_client(store, user_id, TestClientSpec::default()).await
}

/// Spec for a pending OAuth authorization — the record the deferred authorize
/// flow parks between the first `/oauth/authorize` leg and `/login`. The
/// default is the ordinary case: `openid` scope, query response mode, no
/// forced re-auth.
#[derive(Default)]
pub struct TestPendingAuthSpec<'a> {
    /// Client the authorization belongs to. Required — the default is empty.
    pub client_id: &'a str,
    /// Space-delimited OIDC prompt set stored on the request. Default: `None`.
    pub prompt: Option<&'a str>,
    /// RFC 9470 maximum authentication age. Default: `None`.
    pub max_age: Option<i64>,
    /// Response mode stored on the request. Default: `query`.
    pub response_mode: ResponseMode,
    /// `state` stored on the request. Default: `None`.
    pub state: Option<&'a str>,
}

/// Store a pending OAuth authorization and return its id.
pub async fn create_test_pending_auth(
    store: &DocumentStore,
    spec: TestPendingAuthSpec<'_>,
) -> String {
    db::create_pending_oauth_authorization(
        store,
        CreatePendingOAuthParams {
            client_id: spec.client_id,
            redirect_uri: "https://example.com/callback",
            response_type: "code",
            state: spec.state,
            scope: Some("openid"),
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
            resource: None,
            acr_values: None,
            max_age: spec.max_age,
            prompt: spec.prompt,
            dpop_jkt: None,
            authorization_details: None,
            response_mode: spec.response_mode,
            par_request_uri: None,
        },
    )
    .await
    .expect("create pending oauth authorization")
}

/// Create a public OAuth client (no client secret, `token_endpoint_auth_method=none`).
pub async fn create_test_public_oauth_client(
    store: &DocumentStore,
    user_id: &str,
) -> TestOAuthClient {
    create_test_client(
        store,
        user_id,
        TestClientSpec {
            name: "Public Test App".to_string(),
            application_type: OAuthClientType::Spa,
            token_endpoint_auth_method: Some(TokenEndpointAuthMethod::None),
            with_secret: false,
            ..Default::default()
        },
    )
    .await
}

// ============================================================================
// JWT Test Helpers (shared between crypto::jwt and services::auth tests)
// ============================================================================

/// JWT secret for unit tests. NOT a real secret.
pub const TEST_JWT_SECRET: &[u8] = b"test-jwt-secret-for-unit-tests-only";

/// Issuer URL for unit tests.
pub const TEST_ISSUER: &str = "https://example.com";

/// P-256 public key coordinates from RFC 7517 Appendix A.1, a point on the
/// curve, for JWK fixtures that must pass `JwkEntry::decoding_key_for`.
pub const TEST_JWK_EC_X: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
/// See [`TEST_JWK_EC_X`].
pub const TEST_JWK_EC_Y: &str = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";
/// RSA modulus from RFC 7517 Appendix A.1.
pub const TEST_JWK_RSA_N: &str = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";
/// Ed25519 public key from RFC 8037 Appendix A.2.
pub const TEST_JWK_ED25519_X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

/// Generate a fresh OIDC signing key for tests.
/// Fuzzing entry: run arbitrary policy text through the production
/// validation path (compose + lower + validate against the embedded Vouch
/// schema). Must never panic — admin-supplied policy text reaches this
/// path, and the release profile is `panic = "abort"`.
pub fn fuzz_validate_policy_text(text: &str) {
    let _result = policy::validate_policy_text(text);
}

/// Fuzzing entry for the KMS `CiphertextForRecipient` CMS envelope parser.
pub fn fuzz_parse_cms_envelope(data: &[u8]) {
    drop(crypto::tpm_decrypt::parse_cms_enveloped_data(data));
}

/// Fuzzing entry: run arbitrary history-event shapes through the runtime
/// evaluation path (`Authorizer::is_authorized` over a replayed trace) with
/// every temporal policy active. This is the path that executes on each
/// login and token exchange, and it must never panic — the release profile
/// is `panic = "abort"`, so a panic here takes down every org on the
/// replica, not just the triggering request.
///
/// `rows` are `(event_type, user_id, data_json, secs_offset)` tuples, mapped
/// through the same ingestion the production path uses.
pub fn fuzz_evaluate_history(rows: &[(String, String, String, i64)]) {
    policy::fuzz_evaluate_history(rows);
}

pub fn make_test_oidc_key() -> OidcSigningKey {
    OidcSigningKey::generate().expect("generate key")
}

/// Create a test ES256 access token signed by the given OIDC key.
pub async fn make_test_access_token(key: &OidcSigningKey) -> String {
    use crate::services::auth::AccessTokenClaims;
    use crate::services::oidc::ScopeSet;

    let claims = AccessTokenClaims {
        iss: TEST_ISSUER.to_string(),
        sub: "user-123".to_string(),
        aud: "client-abc".to_string(),
        exp: at_second(9_999_999_999),
        iat: at_second(1_000_000_000),
        nbf: None,
        jti: "jti-1".to_string(),
        client_id: "client-abc".to_string(),
        scope: Some(ScopeSet::parse("openid email")),
        email: Some("test@example.com".to_string()),
        email_verified: Some(true),
        hardware_verified: true,
        cnf: None,
        auth_time: None,
        act: None,
        amr: None,
        acr: None,
    };
    key.sign_access_token_jwt(&claims).await.expect("sign")
}

/// Build a JWT assertion for `private_key_jwt` client auth (RFC 7523
/// Section 2.2), signed ES256 with `kid: "test-key-1"`.
///
/// `jti: None` generates a fresh UUID so repeated calls do not trip replay
/// protection; pass `Some(..)` to exercise replay handling deliberately.
#[expect(
    clippy::disallowed_methods,
    reason = "test fixtures construct their own instants"
)]
#[must_use]
pub fn build_client_assertion(
    client_id: &str,
    audience: &str,
    pkcs8_bytes: &[u8],
    jti: Option<&str>,
) -> String {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8_bytes)
        .expect("parse ES256 key");

    let now = jiff::Timestamp::now().as_second();
    let header = serde_json::json!({ "alg": "ES256", "typ": "JWT", "kid": "test-key-1" });
    let claims = serde_json::json!({
        "iss": client_id,
        "sub": client_id,
        "aud": audience,
        "iat": now,
        "exp": now.saturating_add(60),
        "jti": jti.map_or_else(|| uuid::Uuid::now_v7().to_string(), str::to_string)
    });

    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("encode header"));
    let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("encode claims"));
    let signing_input = format!("{header_b64}.{claims_b64}");

    let rng = aws_lc_rs::rand::SystemRandom::new();
    let sig = key_pair
        .sign(&rng, signing_input.as_bytes())
        .expect("sign assertion");
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());

    format!("{header_b64}.{claims_b64}.{sig_b64}")
}

/// Throwaway self-signed P-256 server certificate, generated for tests only.
pub const TEST_TLS_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBiDCCAS2gAwIBAgIUAzsi4KkqvGaw6UTFs4DrQEe2KWwwCgYIKoZIzj0EAwIw\n\
GTEXMBUGA1UEAwwOdm91Y2gtdGxzLXRlc3QwHhcNMjYwNjEwMTYxMjM3WhcNMzYw\n\
NjA3MTYxMjM3WjAZMRcwFQYDVQQDDA52b3VjaC10bHMtdGVzdDBZMBMGByqGSM49\n\
AgEGCCqGSM49AwEHA0IABAOqxc9YgMgXu2BGQ3KOgFNtVxG7pdencd5TOnjrr6zJ\n\
nPi66MVoVlQ9bi3ydlRJ1ce7HHOEui/G0U0aoDJtgVmjUzBRMB0GA1UdDgQWBBQW\n\
yEA6dBvaxTzloNCzXuJLG5z9/DAfBgNVHSMEGDAWgBQWyEA6dBvaxTzloNCzXuJL\n\
G5z9/DAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0kAMEYCIQC9cwWPeNND\n\
WFbJkO8dqEVE69Xzdj+NMgenQFOJsOW2yAIhAISz7zP/KDBC6jVhH7qJTR9E7Rnr\n\
3wT8S2AL3BFHW6+2\n\
-----END CERTIFICATE-----\n";

/// PKCS#8 private key for [`TEST_TLS_CERT_PEM`].
pub const TEST_TLS_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQghUolejGt3e2SfwZJ\n\
BRRya1VbXh8fYhiJfLvrVBbs/lqhRANCAAQDqsXPWIDIF7tgRkNyjoBTbVcRu6XX\n\
p3HeUzp466+syZz4uujFaFZUPW4t8nZUSdXHuxxzhLovxtFNGqAybYFZ\n\
-----END PRIVATE KEY-----\n";

/// A TLS acceptor serving [`TEST_TLS_CERT_PEM`], for in-process HTTPS test
/// servers. The provider is explicit, so a test does not rely on a
/// process-default provider being installed. The certificate names no IP, so a
/// client connecting to `127.0.0.1` must skip verification.
#[must_use]
pub fn test_tls_acceptor() -> tokio_rustls::TlsAcceptor {
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let certs = CertificateDer::pem_slice_iter(TEST_TLS_CERT_PEM.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .expect("parse test certificate");
    let key = PrivateKeyDer::from_pem_slice(TEST_TLS_KEY_PEM.as_bytes()).expect("parse test key");
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .expect("configure TLS versions")
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .expect("build server config");
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

/// Generate an EC P-256 DPoP key pair and return the signer + public JWK.
pub fn generate_dpop_key_pair() -> (aws_lc_rs::signature::EcdsaKeyPair, serde_json::Value) {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let rng = aws_lc_rs::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .expect("generate DPoP key");
    let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
        .expect("parse DPoP key");
    let pub_bytes = key_pair.public_key().as_ref();
    let x = URL_SAFE_NO_PAD.encode(pub_bytes.get(1..33).expect("x coordinate"));
    let y = URL_SAFE_NO_PAD.encode(pub_bytes.get(33..65).expect("y coordinate"));
    let jwk = serde_json::json!({ "kty": "EC", "crv": "P-256", "x": x, "y": y });
    (key_pair, jwk)
}

/// RFC 7638 JWK thumbprint for a DPoP public JWK (canonical JSON of
/// crv, kty, x, y → base64url SHA-256).
pub fn dpop_jkt(jwk: &serde_json::Value) -> String {
    vouch_common::jwk::JwkThumbprintKey::from_json(jwk)
        .expect("test JWK carries the required members")
        .thumbprint()
}

/// Build and sign a DPoP proof JWT (RFC 9449 §4.2) for the given method,
/// URI, optional nonce, and optional access token (for `ath`).
#[expect(
    clippy::disallowed_methods,
    reason = "test fixtures construct their own instants"
)]
pub fn create_dpop_proof(
    key: &aws_lc_rs::signature::EcdsaKeyPair,
    jwk: &serde_json::Value,
    method: &str,
    uri: &str,
    nonce: Option<&str>,
    access_token: Option<&str>,
) -> String {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let header = serde_json::json!({ "typ": "dpop+jwt", "alg": "ES256", "jwk": jwk });
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("serialize header"));

    let mut claims = serde_json::json!({
        "jti": uuid::Uuid::now_v7().to_string(),
        "htm": method,
        "htu": uri,
        "iat": jiff::Timestamp::now().as_second(),
    });
    if let Some(obj) = claims.as_object_mut() {
        if let Some(n) = nonce {
            obj.insert("nonce".to_string(), serde_json::json!(n));
        }
        if let Some(tok) = access_token {
            let ath = URL_SAFE_NO_PAD.encode(aws_lc_rs::digest::digest(
                &aws_lc_rs::digest::SHA256,
                tok.as_bytes(),
            ));
            obj.insert("ath".to_string(), serde_json::json!(ath));
        }
    }
    let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("serialize claims"));

    let signing_input = format!("{header_b64}.{claims_b64}");
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let sig = key
        .sign(&rng, signing_input.as_bytes())
        .expect("sign DPoP proof");
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig);
    format!("{signing_input}.{sig_b64}")
}
