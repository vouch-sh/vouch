// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Vouch identity server library.
//!
//! This crate provides the Vouch identity server with OIDC provider,
//! WebAuthn authentication, and credential issuance.

// Request-path time comparisons take `arrival::ArrivalTime`, not their own
// clock reading. `disallowed_methods` is configured in `.clippy.toml` and left
// at `allow` workspace-wide; this is where it is switched on.
#![warn(clippy::disallowed_methods)]
// Test code stamps clocks freely: a test that needs an instant constructs one,
// and the convention is about code serving a request. The non-test build of
// this library still lints every production site.
#![cfg_attr(
    test,
    expect(
        clippy::disallowed_methods,
        reason = "tests construct their own instants; the lint targets request-serving code"
    )
)]

// Prevent test-utils from being enabled in any release build of this
// library. The feature exposes `test_utils` (helpers that bypass FIDO2
// and construct `GrantProof::TestingOnly` / `TestCoseVerifier`) — none
// of which should ever reach production code. Release builds disable
// `debug_assertions`, so this guard fires for `cargo build --release
// --features test-utils` on either the binary or any consumer.
#[cfg(all(feature = "test-utils", not(debug_assertions)))]
compile_error!("test-utils feature must not be enabled in release builds");

pub mod arrival;
pub mod assurance;
pub(crate) mod attestation;
pub mod client_info;
pub mod config;
pub mod crypto;
pub mod db;
pub(crate) mod email;
pub(crate) mod error;
pub mod filters;
pub(crate) mod geo;
pub(crate) mod handlers;
pub(crate) mod http;
pub mod infra;
pub(crate) mod scim_filter;
pub mod services;

#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils;

/// `error` stays `pub(crate)`; this is the only type from it that needs to
/// be nameable outside the crate, since `services::oidc::jarm::build_jarm_error_jwt`
/// is unconditionally `pub` and takes it by value.
pub use error::OAuthErrorCode;

use arc_swap::ArcSwap;
use axum::{
    Router,
    extract::State,
    http::{Request, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use db::Pool;
use std::sync::Arc;
use tower_http::timeout::TimeoutLayer;

/// Redact an email address for safe logging.
///
/// Preserves the first character of the local part and the full domain
/// (since domain is not PII), but hides the rest of the username.
///
/// # Examples
/// - `"john.doe@example.com"` → `"j***@example.com"`
/// - `"a@example.com"` → `"a***@example.com"`
/// - `"not-an-email"` → `"n***"`
#[must_use]
pub(crate) fn redact_email(email: &str) -> String {
    // Last `@` (matching `Email::domain`): a quoted local part may contain
    // `@`, and splitting on the first would print part of the local in the
    // unredacted "domain" segment.
    match email.rsplit_once('@') {
        Some((local, domain)) => {
            let first_char = local.chars().next().unwrap_or('*');
            format!("{first_char}***@{domain}")
        }
        None => {
            // Not a valid email, redact anyway
            let first_char = email.chars().next().unwrap_or('*');
            format!("{first_char}***")
        }
    }
}

/// Shared application state.
pub struct AppState {
    /// Database connection pool (kept for migrations).
    pub db: Pool,
    /// Encrypted document store for domain data.
    pub store: db::store::DocumentStore,
    /// Audit event store.
    pub audit: db::audit::AuditStore,
    /// Server configuration (wrapped in ArcSwap for lock-free dynamic updates).
    pub config: Arc<ArcSwap<config::ServerConfig>>,
    /// WebAuthn instance.
    pub webauthn: webauthn_rs::Webauthn,
    /// SSH Certificate Authority (optional, None if disabled).
    pub(crate) ssh_ca: Option<crypto::ssh_ca::SshCa>,
    /// ES256 OIDC signing key (always present, used for access tokens).
    pub(crate) oidc_key: crypto::keys::OidcSigningKey,
    /// OIDC RSA signing key for RS256 ID token signing (optional).
    pub(crate) oidc_rsa_key: Option<crypto::keys::OidcRsaSigningKey>,
    /// State token signer (Local HS256 or KMS HMAC-SHA256).
    pub(crate) state_signer: crypto::jwt::StateTokenSigner,
    /// GitHub App for credential issuance (optional, None if not configured).
    pub github_app: Option<std::sync::Arc<services::integrations::github::GitHubApp>>,
    /// Shared HTTP client for outbound server-side API calls (no redirects).
    pub http_client: reqwest::Client,
    /// Session lookup cache (30s TTL).
    pub session_cache: db::SessionCache,
    /// Per-org issuer signing key cache (60s TTL).
    pub org_keys_cache: services::oidc::OrgKeysCache,
    /// Per-org stateful Dogwood policy engines (temporal event history).
    pub(crate) policy: services::policy::engine::PolicyEngine,
    /// Configured upstream identity providers (OIDC and/or SAML), in the order
    /// operators listed them in `VOUCH_IDPS` (or the S3 `idps` array). Order
    /// controls login page button order; `id` is the lookup key at callback time.
    pub idps: Vec<services::idp::ConfiguredIdp>,
    /// Trust anchors for `tls_client_auth` client certificates, from
    /// `VOUCH_MTLS_CLIENT_CA_CERTS`. `None` disables `tls_client_auth`.
    pub(crate) client_cert_trust: Option<services::oidc::mtls::ClientCertTrust>,
    /// Trust anchor for client attestations made with Apple App Attest.
    pub(crate) app_attest_trust: crypto::app_attest::AppAttestTrust,
}

impl AppState {
    /// Get current config snapshot (lock-free).
    ///
    /// Returns an `Arc<ServerConfig>` that provides a consistent view of
    /// the configuration at the time of the call. The returned config
    /// remains valid even if the underlying config is updated.
    #[must_use]
    pub fn config(&self) -> arc_swap::Guard<Arc<config::ServerConfig>> {
        self.config.load()
    }

    /// Look up an IdP by slug. Returns `None` if not configured.
    #[must_use]
    pub fn idp(&self, id: &str) -> Option<&services::idp::ConfiguredIdp> {
        self.idps.iter().find(|i| i.id() == id)
    }
}

/// Build the HTTP->HTTPS redirect router.
///
/// Security features:
/// - Validates Host header against `rp_id` to prevent injection attacks
/// - Uses 308 Permanent Redirect to preserve HTTP method
/// - Allows `/health` endpoint for load balancer health checks
/// - Allows `/health/ready` for readiness probes, which cannot send the PROXY
///   header port 443 may require
/// - Bounds every request by the same `REQUEST_TIMEOUT` (408) as `build_app`:
///   `/health/ready` queries the database, which can stall after the pool
///   hands out a connection
pub fn build_redirect_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/health/ready", get(infra::router::readiness_handler))
        .fallback(redirect_to_https)
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            infra::router::REQUEST_TIMEOUT,
        ))
        .with_state(state)
}

async fn redirect_to_https(
    State(state): State<Arc<AppState>>,
    request: Request<axum::body::Body>,
) -> Response {
    let config = state.config.load();
    let uri = request.uri().clone();

    // Extract Host header
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");

    // Extract hostname without port
    let hostname = host.rsplit_once(':').map_or(host, |(h, _)| h);

    // Validate Host header against configured rp_id
    // This prevents Host header injection attacks
    if !is_valid_host(hostname, &config.rp_id) {
        tracing::debug!(
            target: "security",
            host = %hostname,
            expected = %config.rp_id,
            "Rejected HTTP redirect with invalid Host header"
        );
        return (StatusCode::MISDIRECTED_REQUEST, "Invalid Host header").into_response();
    }

    // Build HTTPS redirect URL using validated rp_id (not untrusted Host)
    let path = uri.path_and_query().map_or("/", |pq| pq.as_str());
    let https_uri = format!("https://{}{}", config.rp_id, path);

    tracing::debug!(from_host = %hostname, to = %https_uri, "HTTP to HTTPS redirect");

    // Return 308 Permanent Redirect (preserves HTTP method, unlike 301)
    (
        StatusCode::PERMANENT_REDIRECT,
        [(header::LOCATION, https_uri)],
    )
        .into_response()
}

/// Check if the provided hostname is valid for this server.
fn is_valid_host(hostname: &str, rp_id: &str) -> bool {
    hostname.eq_ignore_ascii_case(rp_id) || vouch_common::is_loopback_host(hostname)
}

#[cfg(test)]
mod redirect_tests {
    // Tests are allowed to use unwrap/expect for convenience
    #![expect(
        clippy::unwrap_used,
        reason = "test code: panic on assertion failure is acceptable"
    )]

    use super::*;
    use crate::config::BaseUrl;
    use crate::crypto::document_crypto::{DocumentCrypto, PlaintextDocumentCrypto};
    use crate::crypto::keys::OidcSigningKey;
    use crate::db::pool::PoolConfig;
    use crate::infra::conn_caps::ConnCapConfig;
    use crate::test_utils::test_app_state;
    use axum::body::Body;
    use axum::http::Request;
    use secrecy::SecretString;
    use tower::ServiceExt;
    use vouch_common::AaguidPolicy;

    fn test_app_state_with_rp_id(rp_id: &str) -> AppState {
        let config = config::ServerConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            database_url: "sqlite::memory:".to_string(),
            rp_id: rp_id.to_string(),
            rp_name: "Test RP".to_string(),
            jwt_secret: SecretString::from("test_jwt_secret_must_be_at_least_32_characters_long"),
            session_hours: 8,
            idps: Vec::new(),
            base_url: BaseUrl::new(format!("https://{rp_id}")),
            device_code_expires_seconds: 600,
            device_poll_interval_seconds: 5,
            allowed_domains: None,
            org_name: None,
            resource_name: None,
            resource_documentation: None,
            resource_policy_uri: None,
            resource_tos_uri: None,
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
            cleanup_interval_minutes: 0,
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
            log_format: config::LogFormat::Text,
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
        };
        let webauthn = webauthn_rs::WebauthnBuilder::new(
            rp_id,
            &url::Url::parse(&format!("https://{rp_id}")).unwrap(),
        )
        .unwrap()
        .build()
        .unwrap();

        let pool = Pool::new_test();
        let crypto: std::sync::Arc<dyn DocumentCrypto> =
            std::sync::Arc::new(PlaintextDocumentCrypto);
        let store = db::store::DocumentStore::new(pool.clone(), crypto.clone());
        let audit = db::audit::AuditStore::new(pool.clone(), crypto);

        AppState {
            db: pool,
            store,
            audit,
            config: Arc::new(ArcSwap::from_pointee(config)),
            webauthn,
            ssh_ca: None,
            oidc_key: OidcSigningKey::generate().unwrap(),
            oidc_rsa_key: None,
            state_signer: crypto::jwt::StateTokenSigner::local(
                b"test_jwt_secret_must_be_at_least_32_characters_long".to_vec(),
            ),
            github_app: None,
            http_client: reqwest::Client::new(),
            session_cache: db::SessionCache::new(10_000, 30),
            org_keys_cache: Default::default(),
            policy: Default::default(),
            idps: Vec::new(),
            client_cert_trust: None,
            app_attest_trust: Default::default(),
        }
    }

    // RFC 9110 Section 15.4: "The server SHOULD generate a Location header field in the
    // response containing a preferred URI reference for the new permanent URI."
    // RFC 6749 Section 10.9: "In order to prevent man-in-the-middle attacks, the authorization
    // server MUST require the use of TLS with server authentication as defined by [RFC2818] for
    // any request sent to the authorization and token endpoints."
    // RFC 6749 Section 10.11: "To reduce the risk of phishing attacks, the authorization
    // servers MUST require the use of TLS on every endpoint used for end-user interaction."
    // OIDC Registration Section 9: "Since requests to the Client Registration Endpoint result
    // in the transmission of clear-text credentials (in the HTTP request and response), all
    // communication with the Registration Endpoint MUST utilize TLS."
    #[tokio::test]
    async fn test_redirect_valid_host() {
        let state = Arc::new(test_app_state_with_rp_id("vouch.sh"));
        let app = build_redirect_router(state);

        let req = Request::builder()
            .uri("/path?query=1")
            .header("host", "vouch.sh")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(
            resp.headers().get("location").unwrap(),
            "https://vouch.sh/path?query=1"
        );
    }

    #[tokio::test]
    async fn test_redirect_rejects_invalid_host() {
        let state = Arc::new(test_app_state_with_rp_id("vouch.sh"));
        let app = build_redirect_router(state);

        let req = Request::builder()
            .uri("/login")
            .header("host", "attacker.com")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::MISDIRECTED_REQUEST);
    }

    #[tokio::test]
    async fn test_health_allowed_on_http() {
        let state = Arc::new(test_app_state_with_rp_id("vouch.sh"));
        let app = build_redirect_router(state);

        let req = Request::builder()
            .uri("/health")
            .header("host", "vouch.sh")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// Port 80 never takes the PROXY protocol, so it must answer the
    /// readiness probe itself rather than redirect it to 443, which may
    /// require a PROXY header the kubelet cannot send.
    #[tokio::test]
    async fn test_readiness_served_on_http() {
        let app = build_redirect_router(test_app_state().await);

        let req = Request::builder()
            .uri("/health/ready")
            .header("host", "10.0.0.5")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_redirect_localhost_allowed() {
        let state = Arc::new(test_app_state_with_rp_id("vouch.sh"));
        let app = build_redirect_router(state);

        let req = Request::builder()
            .uri("/login")
            .header("host", "localhost")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT);
        // Note: redirect still uses rp_id, not localhost
        assert_eq!(
            resp.headers().get("location").unwrap(),
            "https://vouch.sh/login"
        );
    }

    /// RFC 7592 §5: "Since requests to the client configuration endpoint result
    /// in the transmission of clear-text credentials (in the HTTP request and
    /// response), the authorization server MUST require the use of a
    /// transport-layer security mechanism when sending requests to the
    /// endpoint."
    ///
    /// When TLS is configured, port 80 runs this router and nothing else, so a
    /// cleartext client configuration request is redirected rather than served —
    /// the registration access token never reaches a handler over plain HTTP.
    #[tokio::test]
    async fn test_client_configuration_endpoint_is_never_served_over_cleartext() {
        let state = Arc::new(test_app_state_with_rp_id("vouch.sh"));
        let app = build_redirect_router(state);

        for method in ["GET", "PUT", "DELETE"] {
            let req = Request::builder()
                .method(method)
                .uri("/oauth/register/some-client-id")
                .header("host", "vouch.sh")
                .header("authorization", "Bearer vouch_reg_secret")
                .body(Body::empty())
                .unwrap();

            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::PERMANENT_REDIRECT,
                "{method} on the client configuration endpoint must be redirected to HTTPS, \
                 never answered over cleartext"
            );
            assert_eq!(
                resp.headers().get("location").unwrap(),
                "https://vouch.sh/oauth/register/some-client-id"
            );
        }
    }

    #[tokio::test]
    async fn test_redirect_127_0_0_1_allowed() {
        let state = Arc::new(test_app_state_with_rp_id("vouch.sh"));
        let app = build_redirect_router(state);

        let req = Request::builder()
            .uri("/login")
            .header("host", "127.0.0.1:8080")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT);
    }

    /// `/health/ready` on port 80 answers 408 at `REQUEST_TIMEOUT`, as on the
    /// application listener, when the database stalls. The pool's only
    /// connection is held and its acquire timeout is an hour, so the probe
    /// waits until a request timeout answers it. The clock is paused once the
    /// connection is held, so the 10 s timeout is reached without waiting.
    #[tokio::test]
    async fn test_redirect_health_ready_times_out_when_database_stalls() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_secs(3600))
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let _held = pool.acquire().await.unwrap();
        tokio::time::pause();
        let mut state = test_app_state_with_rp_id("vouch.sh");
        state.db = Pool::Sqlite(pool.clone());
        let app = build_redirect_router(Arc::new(state));

        let req = Request::builder()
            .uri("/health/ready")
            .header("host", "vouch.sh")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT);
    }
}

#[cfg(test)]
mod redact_tests {
    use super::*;

    #[test]
    fn test_redact_standard_email() {
        assert_eq!(redact_email("john.doe@example.com"), "j***@example.com");
    }

    #[test]
    fn test_redact_single_char_local() {
        assert_eq!(redact_email("a@example.com"), "a***@example.com");
    }

    #[test]
    fn test_redact_preserves_domain() {
        assert_eq!(redact_email("user@acme.corp.co"), "u***@acme.corp.co");
    }

    #[test]
    fn test_redact_no_at_sign() {
        assert_eq!(redact_email("notanemail"), "n***");
    }

    #[test]
    fn test_redact_empty_string() {
        assert_eq!(redact_email(""), "****");
    }
}
