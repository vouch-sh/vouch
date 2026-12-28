// SPDX-License-Identifier: Apache-2.0 OR MIT
//! RFC 7591/7592 — Dynamic Client Registration endpoint handlers.
//!
//! - `POST /oauth/register` — Creates a new OAuth client (RFC 7591).
//! - `GET /oauth/register/:client_id` — Reads client configuration (RFC 7592).
//!
//! POST supports two modes:
//! - **Authenticated registration**: With a valid Bearer token, the client is
//!   associated with the authenticated user.
//! - **Open registration** (RFC 7591 "open registration"): Without a Bearer token,
//!   the client is created without a user association. This is safe because a
//!   `client_id` alone grants zero access — the client must still authenticate
//!   with a valid FIDO2 key (hardware-bound) to obtain any token.
//!
//! Both body-consuming handlers take the request through [`ValidJson`],
//! whose [`JsonBody`] impl below converts axum's `JsonRejection` into the
//! RFC 7591 §3.2.2 `invalid_client_metadata` envelope instead of axum's
//! `text/plain` default,
//! and as a `Result<_, ServiceError>` so the Bearer-token check runs before a
//! body failure is reported (see ARCHITECTURE.md "Error paths").

use crate::arrival::ArrivalTime;
use crate::db::ClientInfo;
use crate::error::{ErrorDescription, OAuthErrorCode, ServiceError};
use crate::handlers::extractors::{JsonBody, ValidJson};
use crate::handlers::session::{AuthenticatedToken, OptionalAuthenticatedToken};
use crate::services::oidc::registration::{
    RegistrationOutcome, RegistrationRequest, delete_client_configuration,
    lookup_and_verify_registration_token, read_client_configuration, register_client,
    update_client_configuration,
};
use crate::{AppState, http};
use axum::extract::rejection::JsonRejection;
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use std::sync::Arc;

/// RFC 7591 §3.2.2: "invalid_client_metadata: The value of one of the client
/// metadata fields is invalid and the server has rejected this request." A body
/// that fails to deserialize is a metadata failure in the same envelope.
impl JsonBody for RegistrationRequest {
    fn reject(rejection: JsonRejection) -> ServiceError {
        ServiceError::oauth(OAuthErrorCode::InvalidClientMetadata, rejection.body_text())
    }
}
use vouch_common::protocol;

/// POST /oauth/register — RFC 7591 Dynamic Client Registration.
///
/// Accepts an optional Bearer token. When present, the authenticated user
/// becomes the owner of the newly registered client, and must be active. When
/// absent (open registration), the client is created without user association.
///
/// Returns 201 Created with the client information response, or 400 with a
/// challenge when the client must attest first (see
/// [`vouch_common::client_attestation`]).
pub(crate) async fn register(
    arrival: ArrivalTime,
    State(state): State<Arc<AppState>>,
    client_info: ClientInfo,
    token: Result<OptionalAuthenticatedToken, ServiceError>,
    body: Result<ValidJson<RegistrationRequest>, ServiceError>,
) -> Response {
    // Authentication is optional here, but a token that fails validation is an
    // error rather than an anonymous request. RFC 7592 §2 / RFC 6750 §3.1: the
    // rejection carries code `invalid_token` (not `invalid_client`), a 401, and
    // a `WWW-Authenticate` challenge — propagate it rather than falling back to
    // open registration.
    //
    // Authenticated BEFORE the body is examined: a malformed request body must
    // not mask the 401 challenge an invalid token is owed, so the `token`
    // result is matched first and the `body` result only afterward.
    let user_id = match token {
        // A deactivated account's still-live token is refused by the extractor
        // as `invalid_token` (RFC 6750 §3.1), so it cannot own a client.
        Ok(OptionalAuthenticatedToken(Some(AuthenticatedToken { user, .. }))) => Some(user.id),
        Ok(OptionalAuthenticatedToken(None)) => None,
        Err(e) => return into_registration_response(e),
    };

    // RFC 7591 §3.2.2: a body that fails JSON parsing or serde deserialization
    // (a `redirect_uris` value of the wrong type, malformed JSON, …) is
    // `invalid_client_metadata`, not axum's `text/plain` `JsonRejection`. The
    // extractor captured it as a `ServiceError`; this branch runs only after
    // the token check above, so an invalid token's 401 always wins.
    let request = match body {
        Ok(ValidJson(request)) => request,
        Err(e) => return into_registration_response(e),
    };

    // Delegate to service layer
    let outcome = register_client(&state, request, user_id.as_deref(), &client_info, arrival).await;

    // Cache-Control: no-store, Pragma: no-cache (per RFC 7591 Section 3.2.1)
    let no_store = [
        ("cache-control", "no-cache, no-store, must-revalidate"),
        ("pragma", "no-cache"),
        ("expires", "0"),
    ];
    match outcome {
        // RFC 7591 Section 3.2.1: Respond with 201 Created
        Ok(RegistrationOutcome::Registered(response)) => {
            (StatusCode::CREATED, no_store, Json(response)).into_response()
        }
        // RFC 7591 Section 3.2.2: a registration error is a 400 that "MAY"
        // carry other members, here the challenge.
        Ok(RegistrationOutcome::AttestationRequired(required)) => {
            (StatusCode::BAD_REQUEST, no_store, Json(required)).into_response()
        }
        Err(e) => e.into_oauth_response().into_response(),
    }
}

/// GET /oauth/register/:client_id — RFC 7592 Client Configuration Endpoint.
///
/// Authenticates via Bearer token (the `registration_access_token` issued
/// during dynamic registration). Returns 200 with current client metadata
/// on success, 401 if the token is invalid or the client does not exist
/// (RFC 7592 §2.1/§5 keep these cases indistinguishable).
pub(crate) async fn read_client(
    State(state): State<Arc<AppState>>,
    Path(client_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let token = match http::bearer_token(&headers) {
        Some(t) => t,
        None => return missing_token_response(),
    };

    match read_client_configuration(&state, &client_id, token).await {
        Ok(response) => (
            StatusCode::OK,
            [
                ("cache-control", "no-cache, no-store, must-revalidate"),
                ("pragma", "no-cache"),
                ("expires", "0"),
            ],
            Json(response),
        )
            .into_response(),
        Err(e) => into_registration_response(e),
    }
}

/// PUT /oauth/register/:client_id — RFC 7592 Client Configuration Update.
///
/// Authenticates via Bearer token (the `registration_access_token` issued
/// during dynamic registration or the previous PUT). Replaces the client's
/// mutable registration metadata.  Returns 200 with updated metadata
/// (including a new `registration_access_token`) on success.
pub(crate) async fn update_client(
    State(state): State<Arc<AppState>>,
    client_info: ClientInfo,
    Path(client_id): Path<String>,
    headers: HeaderMap,
    body: Result<ValidJson<RegistrationRequest>, ServiceError>,
) -> Response {
    let token = match http::bearer_token(&headers) {
        Some(t) => t,
        None => return missing_token_response(),
    };

    let request = match body {
        Ok(ValidJson(request)) => request,
        Err(body_err) => {
            // RFC 6750 §3.1: authenticate the Bearer token BEFORE reporting a
            // body failure. Extractors run before the handler, so the body was
            // already parsed into this `Result`; the token, though, is only
            // validated inside `update_client_configuration`. Without this
            // pre-check, a request carrying an invalid (or non-existent-client)
            // token *and* a malformed body would get a 400
            // `invalid_client_metadata` instead of the 401 `invalid_token`
            // challenge it is owed — the same masking defect plain `Json`
            // produced, just at a different status.
            if let Err(auth_err) =
                lookup_and_verify_registration_token(&state, &client_id, token).await
            {
                return into_registration_response(auth_err);
            }
            return into_registration_response(body_err);
        }
    };

    match update_client_configuration(&state, &client_id, token, request, &client_info).await {
        Ok(response) => (
            StatusCode::OK,
            [
                ("cache-control", "no-cache, no-store, must-revalidate"),
                ("pragma", "no-cache"),
                ("expires", "0"),
            ],
            Json(response),
        )
            .into_response(),
        Err(e) => into_registration_response(e),
    }
}

/// DELETE /oauth/register/:client_id — RFC 7592 Client Configuration Delete.
///
/// Authenticates via Bearer token (the `registration_access_token` issued
/// during dynamic registration). Returns 204 No Content on success,
/// 401 if the token is invalid or the client does not exist (RFC 7592
/// §2.3/§5 keep these cases indistinguishable).
pub(crate) async fn delete_client(
    State(state): State<Arc<AppState>>,
    client_info: ClientInfo,
    Path(client_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let token = match http::bearer_token(&headers) {
        Some(t) => t,
        None => return missing_token_response(),
    };

    match delete_client_configuration(&state, &client_id, token, &client_info).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => into_registration_response(e),
    }
}

/// Build a 401 response for a missing bearer token on an RFC 7592 endpoint.
///
/// Per RFC 6750 Section 3.1: when the request lacks any authentication
/// information, the `WWW-Authenticate` challenge SHOULD NOT include an
/// error code or other error information. The `invalid_token` error is
/// reserved for requests that *do* carry a token that is expired,
/// revoked, or malformed; that path is handled by
/// [`into_registration_response`], which still emits
/// `error="invalid_token"`.
fn missing_token_response() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(
            axum::http::header::WWW_AUTHENTICATE,
            http::bearer_challenge(&[]),
        )],
    )
        .into_response()
}

/// Convert a `ServiceError` into an RFC 6750-compliant response for an RFC 7592
/// registration endpoint.
///
/// This wraps [`ServiceError::into_oauth_response`] and, for a 401 that does
/// not already carry a challenge, appends `WWW-Authenticate: Bearer
/// error="invalid_token", ...` as RFC 6750 Section 3.1 describes.
///
/// `ServiceError::ApiWithHeaders` (a `DpopChallenge` from
/// `extract_resource_token`) carries its `WWW-Authenticate: DPoP` challenge and
/// any `DPoP-Nonce`, which `into_oauth_response`'s tuple return type cannot
/// convey; they are reattached to the built response.
fn into_registration_response(err: ServiceError) -> Response {
    let extra_headers = match &err {
        ServiceError::ApiWithHeaders { headers, .. } => Some(headers.clone()),
        _ => None,
    };
    // A DPoP refusal already carries its DPoP challenge; adding a Bearer one
    // would offer two schemes for one failure.
    let carries_challenge = extra_headers.as_ref().is_some_and(|headers| {
        headers
            .iter()
            .any(|(name, _)| name == axum::http::header::WWW_AUTHENTICATE)
    });

    let (status, json) = err.into_oauth_response();
    let mut response = if status == StatusCode::UNAUTHORIZED && !carries_challenge {
        let description = json
            .error_description
            .as_ref()
            .map_or("Invalid or expired token", ErrorDescription::as_str);
        // The `error` and `error_description` parameters mirror the JSON body
        // so OAuth client libraries can rely on either source (RFC 6750 §3.1).
        let www_auth = http::bearer_challenge(&[
            ("error", json.error.as_str()),
            ("error_description", description),
        ]);
        (
            status,
            [(
                axum::http::header::WWW_AUTHENTICATE,
                axum::http::HeaderValue::from_str(&www_auth).unwrap_or_else(|_| {
                    axum::http::HeaderValue::from_static(protocol::AUTH_SCHEME_BEARER)
                }),
            )],
            json,
        )
            .into_response()
    } else {
        (status, json).into_response()
    };

    if let Some(headers) = extra_headers {
        for (name, value) in headers {
            response.headers_mut().append(name, value);
        }
    }
    response
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test code: panic on assertion failure is acceptable"
)]
mod tests {
    use super::*;
    use crate::error::{OAuthErrorCode, ServiceError};

    /// RFC 6750 §3.1: when the request lacks any authentication
    /// information, the `WWW-Authenticate` challenge SHOULD NOT include
    /// an error code or other error information. A missing bearer token
    /// on a registration endpoint therefore produces a bare `Bearer`
    /// challenge with no `error` / `error_description` parameters and no
    /// JSON error body.
    #[tokio::test]
    async fn missing_token_response_is_rfc6750_compliant() {
        use axum::body::to_bytes;

        let response = missing_token_response();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let www_auth = response
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            www_auth == "Bearer",
            "WWW-Authenticate must be a bare 'Bearer' (no error parameters): {www_auth}"
        );
        assert!(
            !www_auth.contains("error="),
            "Missing-auth challenge must not include an error parameter: {www_auth}"
        );

        // RFC 6750 §3.1: no error information, so no JSON error body.
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        assert!(
            body.is_empty(),
            "Missing-auth response must not carry a JSON error body: {body:?}"
        );
    }

    /// RFC 6750 §3.1: `into_registration_response` must add a
    /// `WWW-Authenticate` header (with `error="invalid_token"`) to any 401
    /// `ServiceError`, while preserving non-401 errors unchanged.
    #[tokio::test]
    async fn into_registration_response_adds_www_authenticate_on_401() {
        use axum::body::to_bytes;

        // 401 path: registration-token validation emits a 401 invalid_token
        // API error, which the Api arm of into_oauth_response preserves.
        let err = ServiceError::api(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "Invalid registration access token",
        );
        let response = into_registration_response(err);
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let www_auth = response
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            www_auth.contains("error=\"invalid_token\""),
            "401 must carry WWW-Authenticate with error=\"invalid_token\": {www_auth}"
        );
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "invalid_token");
    }

    /// Non-401 errors (e.g. RFC 7591 metadata validation → 400) must pass
    /// through `into_registration_response` without a `WWW-Authenticate` header.
    #[tokio::test]
    async fn into_registration_response_passes_through_non_401() {
        use axum::body::to_bytes;

        let err = ServiceError::oauth(
            OAuthErrorCode::InvalidClientMetadata,
            "jwks and jwks_uri are mutually exclusive",
        );
        let response = into_registration_response(err);
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(
            response.headers().get("www-authenticate").is_none(),
            "Non-401 errors must not carry a WWW-Authenticate header"
        );
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "invalid_client_metadata");
    }

    /// RFC 9449 §7.2: `ServiceError::ApiWithHeaders` carrying a 401
    /// `use_dpop_nonce` (emitted by `extract_resource_token` when a DPoP-bound
    /// token replays a consumed nonce) MUST be preserved by
    /// `into_registration_response` — the response must carry the original 401
    /// status, the `use_dpop_nonce` error code in the body, a `WWW-Authenticate`
    /// header (RFC 6750 §3.1), AND the `DPoP-Nonce` header so the client can
    /// retry with a fresh nonce. Before the fix, `ApiWithHeaders` fell through
    /// `into_oauth_response`'s catch-all and became a 500 `server_error`.
    #[tokio::test]
    async fn into_registration_response_preserves_api_with_headers_on_401() {
        use axum::body::to_bytes;

        let err = ServiceError::ApiWithHeaders {
            status: StatusCode::UNAUTHORIZED,
            code: "use_dpop_nonce".to_string(),
            message: "Authorization server requires nonce in DPoP proof".to_string(),
            headers: vec![(
                axum::http::HeaderName::from_static(protocol::HEADER_DPOP_NONCE),
                axum::http::HeaderValue::from_str("fresh-nonce-value").unwrap(),
            )],
        };
        let response = into_registration_response(err);

        // Status preserved — not collapsed to 500.
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "use_dpop_nonce must remain 401, not 500"
        );

        // DPoP-Nonce header preserved for client retry (RFC 9449 §7.2).
        let nonce = response
            .headers()
            .get("dpop-nonce")
            .and_then(|v| v.to_str().ok())
            .unwrap();
        assert_eq!(nonce, "fresh-nonce-value");

        // WWW-Authenticate header present (RFC 6750 §3.1).
        let www_auth = response
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .unwrap();
        assert!(
            www_auth.contains("error=\"use_dpop_nonce\""),
            "WWW-Authenticate must carry error=\"use_dpop_nonce\": {www_auth}"
        );

        // Body carries the OAuth error code, not server_error.
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            json["error"], "use_dpop_nonce",
            "error code must be use_dpop_nonce, not server_error"
        );
    }
}
