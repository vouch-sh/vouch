// SPDX-License-Identifier: Apache-2.0 OR MIT
//! OAuth Application Registration — the self-service browser portal for
//! developers to register OAuth applications that can integrate with Vouch,
//! plus the request/response types, validation rules, and secret generation
//! shared with the JSON API surface in [`crate::handlers::api::applications`].

pub(crate) mod types;
pub(crate) mod validate;
mod web;

use crate::db;
use secrecy::SecretString;
use vouch_common::random::random_token;

// Re-export handler functions used by the router.
pub(crate) use web::{
    add_secret_form, create_application_form, create_application_page, delete_application_form,
    delete_secret_form, detail_application_page, list_applications_page, update_application_form,
};

// ============================================================================
// Constants
// ============================================================================

/// Length of generated client secrets in bytes.
const SECRET_LENGTH: usize = 32;

// ============================================================================
// Helper Functions
// ============================================================================

/// Generate a secure random client secret.
///
/// # Panics
/// Panics if the system RNG fails.
#[expect(
    clippy::expect_used,
    reason = "an RNG failure is unrecoverable; every caller would only report a 500"
)]
pub(crate) fn generate_client_secret() -> SecretString {
    random_token("vouch_", SECRET_LENGTH).expect("RNG failure")
}

/// Parse redirect URIs from form input (newline or comma separated).
fn parse_redirect_uris(input: &str) -> Vec<String> {
    input
        .lines()
        .flat_map(|line| line.split(','))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Parse resource URIs from form input (newline or comma separated).
/// Returns an empty vec if the input is `None` or empty.
fn parse_resource_uris(input: Option<&str>) -> Vec<String> {
    match input {
        Some(s) if !s.trim().is_empty() => s
            .lines()
            .flat_map(|line| line.split(','))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

/// Validate that all post-logout redirect URIs are valid URLs with proper schemes.
///
/// Mirrors [`validate_redirect_uris`] rules (https or loopback http) and additionally
/// rejects URIs that carry a fragment component, which would conflict with the
/// redirect appended `state` parameter on the final redirect. Enforces a maximum
/// of [`db::MAX_POST_LOGOUT_REDIRECT_URIS`] entries, matching the RFC 7591 cap.
///
/// Returns `Ok(())` if all URIs are valid, or `Err` with a list of invalid URIs.
pub(crate) fn validate_post_logout_redirect_uris(uris: &[String]) -> Result<(), Vec<String>> {
    if uris.len() > db::MAX_POST_LOGOUT_REDIRECT_URIS {
        return Err(vec![format!(
            "Too many post_logout_redirect_uris: maximum is {}",
            db::MAX_POST_LOGOUT_REDIRECT_URIS
        )]);
    }

    let invalid: Vec<String> = uris
        .iter()
        .filter(|uri| !db::is_valid_post_logout_redirect_uri_str(uri))
        .cloned()
        .collect();

    if invalid.is_empty() {
        Ok(())
    } else {
        Err(invalid)
    }
}

/// Validate every redirect URI for a client of this type.
///
/// Delegates to [`db::validate_redirect_uri`], the single rule shared with
/// dynamic client registration, so the two paths cannot accept different sets.
///
/// Returns `Ok(())` if all URIs are valid, or `Err` listing the invalid ones.
/// The rejection reason is deliberately not folded into these strings: the
/// page states the whole rule (`apps-invalid-redirect-uris`), so a per-URI
/// reason would need a catalog entry per `RedirectUriError` variant to say
/// what the one sentence already says. Dynamic client registration, which
/// answers in JSON, does report the reason.
fn validate_redirect_uris(
    uris: &[String],
    application_type: db::OAuthClientType,
) -> Result<(), Vec<String>> {
    let invalid: Vec<String> = uris
        .iter()
        .filter_map(|uri| {
            db::validate_redirect_uri(uri, application_type)
                .err()
                .map(|_| uri.clone())
        })
        .collect();

    if invalid.is_empty() {
        Ok(())
    } else {
        Err(invalid)
    }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "test code: panic on assertion failure is acceptable"
)]
mod tests {
    use crate::db;
    use crate::test_utils::{self, *};

    // RFC 6265 Section 4.2.2: "Although cookies are serialized linearly in the
    // Cookie header, servers SHOULD NOT rely upon the serialization order."
    #[tokio::test]
    async fn session_cookie_is_found_wherever_it_sits_in_the_cookie_header() {
        let (app, state) = test_app().await;
        let user = create_test_user(&state.store, "cookie-order@example.com").await;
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
        let session = format!("__Host-vouch_session={token}");

        for header in [
            format!("{session}; theme=dark; locale=en"),
            format!("theme=dark; {session}; locale=en"),
            format!("theme=dark; locale=en; {session}"),
        ] {
            let resp = http_get_full(&app, "/applications", &[("Cookie", &header)]).await;
            assert_eq!(
                resp.status,
                axum::http::StatusCode::OK,
                "the session cookie must authenticate at any position: {header}"
            );
        }
    }

    /// A deactivated user whose session has not yet been swept must be turned
    /// away by the web UI, matching `get_resource_auth_context` on the API path.
    #[tokio::test]
    async fn deactivated_user_cookie_is_unauthenticated() {
        let (app, state) = test_app().await;
        let user = create_test_user(&state.store, "deactivated-web@example.com").await;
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
        let cookie = format!("__Host-vouch_session={token}");

        let resp = http_get_full(&app, "/applications", &[("Cookie", &cookie)]).await;
        assert_eq!(
            resp.status,
            axum::http::StatusCode::OK,
            "active user with a valid cookie must reach the portal"
        );

        db::update_user_active_status(&state.store, &user.id, false)
            .await
            .expect("deactivate user");

        let resp = http_get_full(&app, "/applications", &[("Cookie", &cookie)]).await;
        assert!(
            resp.status.is_redirection(),
            "deactivated user must be refused even while the session still exists, got {}",
            resp.status
        );
        assert_eq!(
            resp.headers
                .get("location")
                .expect("redirect location")
                .to_str()
                .expect("ascii location"),
            "/enroll/start",
            "a session that cannot be used is sent to sign in again"
        );
    }

    /// The upstream IdP is the trust root for the browser: a session minted
    /// by IdP sign-in alone (no FIDO2 ceremony) uses the applications portal
    /// like any other signed-in session.
    #[tokio::test]
    async fn bootstrap_session_uses_the_applications_portal() {
        let (app, state) = test_app().await;
        let user = create_test_user(&state.store, "bootstrap-apps@example.com").await;
        let auth_id = create_test_authenticator(&state.store, &user.id).await;
        let token = create_test_session_with(
            &state,
            TestSessionSpec {
                user_id: &user.id,
                email: &user.email,
                auth_id: Some(&auth_id),
                verification: TestVerification::NotVerified,
                ..Default::default()
            },
        )
        .await;
        let cookie = format!("__Host-vouch_session={token}");

        let resp = http_get_full(&app, "/applications", &[("Cookie", &cookie)]).await;
        assert_eq!(
            resp.status,
            axum::http::StatusCode::OK,
            "a signed-in session reads the portal without a key ceremony"
        );

        let resp = test_utils::http_post_form_full(
            &app,
            "/applications/new",
            "name=portal-app&application_type=web&access_scope=personal&redirect_uris=https://app.example.com/cb",
            &[("Cookie", &cookie), ("Origin", "https://test.example.com")],
        )
        .await;
        assert_eq!(
            resp.status,
            axum::http::StatusCode::OK,
            "a signed-in session registers an application without a key ceremony"
        );
    }

    // RFC 6749 §10.10: "The authorization server MUST prevent attackers from
    // guessing access tokens, authorization codes, refresh tokens, resource
    // owner passwords, and client credentials." and "The probability of an
    // attacker guessing generated tokens (and other credentials not intended
    // for handling by end-users) MUST be less than or equal to 2^(-128) and
    // SHOULD be less than or equal to 2^(-160)." Pinned here for the client
    // secret, against the 160-bit figure.
    #[test]
    fn test_rfc6749_client_secret_has_at_least_160_bits_of_random_data() {
        use base64::Engine as _;
        use secrecy::ExposeSecret as _;

        let mut seen = std::collections::HashSet::new();
        for _ in 0..8 {
            let secret = super::generate_client_secret();
            let random_part = secret
                .expose_secret()
                .strip_prefix("vouch_")
                .expect("client secrets carry the vouch_ prefix")
                .to_owned();
            let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(&random_part)
                .expect("the random part is base64url");
            assert!(
                decoded.len() >= 20,
                "client secret holds {} random bits",
                decoded.len().saturating_mul(8)
            );
            assert!(seen.insert(random_part), "two client secrets were equal");
        }
    }
}
