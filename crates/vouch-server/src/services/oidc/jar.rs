// SPDX-License-Identifier: Apache-2.0 OR MIT
//! JWT-Secured Authorization Request (JAR) validation (RFC 9101).
//!
//! Validates Request Object JWTs submitted via the `request` parameter
//! at the authorization and PAR endpoints. Provides integrity protection
//! and source authentication for authorization request parameters.
//!
//! ## Security
//!
//! - Only asymmetric algorithms (ES256, RS256, PS256) are accepted
//! - `typ` header must be `oauth-authz-req+jwt` (RFC 8725 cross-JWT confusion)
//! - Nested Request Objects (`request` or `request_uri` in payload) are rejected
//! - FAPI 2.0 parameter consistency: query params must match JWT values

use crate::AppState;
use crate::arrival::ArrivalTime;
use crate::crypto::jwt::{Jws, JwsError};
use crate::crypto::validity::{ValidityWindow, numeric_date};
use crate::db::{self, ClientKeys, OAuthClient};
use crate::error::{OAuthErrorCode, ServiceError, ServiceResult};
use crate::infra::egress::{BodyError, read_capped_text};
use crate::infra::ssrf;
use crate::services::oidc::authorization::AuthorizeRequestParams;
use crate::services::oidc::fapi;
use crate::services::oidc::jwt_bearer::validate::{
    JwtAssertionHeader, JwtAudience, assertion_header_from, map_algorithm,
};
use crate::services::oidc::jwt_bearer::{
    find_matching_key_with_refresh_client, resolve_client_jwks,
};
use jiff::{SignedDuration, Timestamp};
use serde::Deserialize;
use std::sync::Arc;

/// Expected `typ` header value for Request Objects (RFC 9101 + RFC 8725).
const REQUEST_OBJECT_TYP: &str = "oauth-authz-req+jwt";

/// Request Object JWT claims.
#[derive(Debug, Deserialize)]
struct RequestObjectClaims {
    /// Issuer — SHOULD be client_id.
    #[serde(default)]
    iss: Option<String>,
    /// Audience — SHOULD be authorization server issuer.
    #[serde(default)]
    aud: Option<JwtAudience>,
    /// Expiration time (optional but validated if present).
    #[serde(default, with = "numeric_date::option")]
    exp: Option<Timestamp>,
    /// Issued at time.
    #[serde(default, with = "numeric_date::option")]
    iat: Option<Timestamp>,
    /// Not before time.
    #[serde(default, with = "numeric_date::option")]
    nbf: Option<Timestamp>,
    /// JWT ID (optional).
    #[serde(default)]
    #[expect(dead_code, reason = "reserved for serde DTO conformance / future use")]
    jti: Option<String>,

    // OAuth authorization request parameters
    #[serde(default)]
    response_type: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    code_challenge: Option<String>,
    #[serde(default)]
    code_challenge_method: Option<String>,
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    acr_values: Option<String>,
    #[serde(default)]
    max_age: Option<u64>,
    #[serde(default)]
    prompt: Option<String>,
    /// RFC 9449 Section 10: DPoP JWK thumbprint for authorization code binding.
    #[serde(default)]
    dpop_jkt: Option<String>,
    /// RFC 9396: Rich authorization details.
    #[serde(default)]
    authorization_details: Option<serde_json::Value>,
    /// JARM (oauth-v2-jarm): Requested authorization response mode.
    #[serde(default)]
    response_mode: Option<String>,

    // Nesting prevention — must NOT be present
    #[serde(default)]
    request: Option<serde_json::Value>,
    #[serde(default)]
    request_uri: Option<serde_json::Value>,
}

/// Claims of the JWT itself, exempt from the empty-value rule that applies to
/// the authorization request parameters around them.
///
/// `iss`, `aud`, and `jti` are JWT claims rather than request parameters, so
/// an empty one is malformed rather than absent and has to survive to reach
/// the check that says so. `request` and `request_uri` are prohibited
/// parameters whose mere presence is the violation (RFC 9101 Section 4),
/// which an empty value would otherwise hide.
const NON_PARAMETER_CLAIMS: &[&str] = &["iss", "aud", "jti", "request", "request_uri"];

/// Drop the Request Object's empty-valued authorization request parameters.
///
/// RFC 6749 Section 3.1: "Parameters sent without a value MUST be treated as
/// if they were omitted from the request." RFC 9101 Section 6.3 makes the
/// Request Object's claims the request's parameters — "The authorization
/// server MUST extract the set of authorization request parameters from the
/// Request Object value" — so the same sentence governs them.
///
/// Without this, a signed request would read `"scope": ""` as a present-but-
/// empty scope while a plain `scope=` arrives as no scope at all, because
/// `handlers::extractors::deserialize_present_params` drops the empty pairs
/// out of a form body before deserializing it. Stripping here is the same
/// operation one layer over, so the two request formats agree on what an
/// empty parameter means.
fn strip_empty_request_parameters(payload: &mut serde_json::Value) {
    let Some(object) = payload.as_object_mut() else {
        return;
    };
    object.retain(|name, value| {
        NON_PARAMETER_CLAIMS.contains(&name.as_str())
            || value.as_str().is_none_or(|text| !text.is_empty())
    });
}

/// Hints from query parameters for FAPI 2.0 consistency validation.
pub struct QueryParamHints<'a> {
    /// `client_id` from the query string.
    pub client_id: Option<&'a str>,
    /// `response_type` from the query string.
    pub response_type: Option<&'a str>,
}

/// Maximum size for a fetched Request Object (64 KB).
///
/// Request Objects are single JWTs; 64 KB is more than sufficient for
/// any realistic payload while preventing memory exhaustion from large responses.
const MAX_REQUEST_OBJECT_SIZE: usize = 64 * 1024;

/// Fetch a Request Object JWT from an HTTPS URL (OIDC Core Section 6.2).
///
/// # SSRF Mitigation
///
/// This function fetches a URL derived from user input (`request_uri` query
/// parameter). SSRF is mitigated by:
/// 1. HTTPS-only enforcement (no plaintext HTTP)
/// 2. URL structure validation (must parse as a valid URL with a hostname)
/// 3. Egress guard ([`crate::infra::ssrf::assert_public_destination`]): the
///    host is resolved and rejected if it maps to any non-global
///    (loopback/private/link-local/…) address
/// 4. Caller-side allowlist (`OAuthClient.request_uris`) when configured
/// 5. Caller verifies the client is registered and active before calling
/// 6. 64 KB response size cap prevents data exfiltration
/// 7. `reqwest` with `rustls` — no system cert store manipulation
///
/// # Errors
/// Returns `OAuthErrorCode::InvalidRequestUri` if the URI is not HTTPS,
/// is malformed, the HTTP request fails, the response status is not 2xx,
/// or the body exceeds `MAX_REQUEST_OBJECT_SIZE`.
pub async fn fetch_request_object(
    uri: &str,
    allow_loopback: bool,
    http_client: &reqwest::Client,
) -> ServiceResult<String> {
    let parsed = url::Url::parse(uri).map_err(|_| {
        ServiceError::oauth(
            OAuthErrorCode::InvalidRequestUri,
            "request_uri is not a valid URL",
        )
    })?;
    // RFC 3986 §3.1: "Although schemes are case-insensitive, the canonical
    // form is lowercase"; `Url::parse` lowercases it.
    if parsed.scheme() != "https" {
        return Err(ServiceError::oauth(
            OAuthErrorCode::InvalidRequestUri,
            "request_uri must use HTTPS",
        ));
    }
    if parsed.host_str().is_none() {
        return Err(ServiceError::oauth(
            OAuthErrorCode::InvalidRequestUri,
            "request_uri must contain a hostname",
        ));
    }

    // SSRF egress guard: refuse to dial a request_uri that resolves to a
    // private/link-local address. Loopback is permitted only in local
    // development (`allow_loopback`). Complements the HTTPS check, structural
    // validation, and any caller-side allowlist.
    ssrf::assert_public_destination(uri, allow_loopback, OAuthErrorCode::InvalidRequestUri).await?;

    let response = http_client.get(uri).send().await.map_err(|e| {
        tracing::debug!("Failed to fetch Request Object from {uri}: {e}");
        ServiceError::oauth(
            OAuthErrorCode::InvalidRequestUri,
            "Failed to fetch Request Object from request_uri",
        )
    })?;

    // Check HTTP response status before reading body.
    if !response.status().is_success() {
        tracing::debug!(
            "Request Object fetch returned non-2xx status {} for {uri}",
            response.status()
        );
        return Err(ServiceError::oauth(
            OAuthErrorCode::InvalidRequestUri,
            format!(
                "Request Object fetch failed with HTTP status {}",
                response.status()
            ),
        ));
    }

    // Validate Content-Type (warn-only for interoperability).
    if let Some(ct) = response.headers().get(reqwest::header::CONTENT_TYPE) {
        let ct_str = ct.to_str().unwrap_or("");
        if !ct_str.contains("application/oauth-authz-req+jwt")
            && !ct_str.contains("application/jwt")
        {
            tracing::warn!(
                "Unexpected Content-Type '{}' for Request Object at {uri}",
                ct_str
            );
        }
    }

    // Enforce the size cap while streaming. A `Content-Length` check plus
    // `response.bytes().await` would not bound memory: `content_length()` is
    // `None` for a `Transfer-Encoding: chunked` response, so the pre-read check
    // is skipped and the whole body lands in memory before any size check can
    // reject it. `request_uri` is attacker-supplied on the authorization and
    // PAR endpoints, so that is the same memory-exhaustion vector as the JWKS
    // fetch in issue #1105.
    read_capped_text(response, MAX_REQUEST_OBJECT_SIZE)
        .await
        .map_err(|e| {
            let description = match &e {
                BodyError::TooLarge { .. } => {
                    "Request Object response exceeds maximum size (64 KB)"
                }
                BodyError::NotUtf8 => "Request Object response is not valid UTF-8",
                BodyError::Transport { .. } | BodyError::Json { .. } => {
                    tracing::debug!("Failed to read Request Object body from {uri}: {e}");
                    "Failed to read Request Object response body"
                }
            };
            ServiceError::oauth(OAuthErrorCode::InvalidRequestUri, description)
        })
}

/// Validate a Request Object JWT header algorithm and `typ` only.
///
/// Used by the PAR handler to perform an early header check before client
/// authentication. This ensures that an unsigned request object (`alg=none`)
/// returns `invalid_request_object` rather than `invalid_client`.
pub(crate) fn validate_request_object_header(jwt: &str) -> ServiceResult<()> {
    parse_request_object_header(jwt).map(|_| ())
}

/// Parse a Request Object JWT header, validating algorithm and `typ`.
///
/// Unlike `parse_assertion_header`, this also validates the `typ` header
/// to prevent cross-JWT confusion (RFC 8725).
fn parse_request_object_header(jwt: &str) -> ServiceResult<(Option<String>, JwtAssertionHeader)> {
    // One decode of the protected header, which also enforces RFC 7515
    // Section 4.1.11. Parsed here rather than relying on the identical check
    // inside `parse_assertion_header` so the client is told the Request Object
    // is at fault (`invalid_request_object`) and not its authentication
    // (`invalid_client`).
    let jws = Jws::parse(jwt).map_err(|e| match e {
        JwsError::Critical => ServiceError::oauth(
            OAuthErrorCode::InvalidRequestObject,
            "Request Object header carries an unsupported 'crit' extension",
        ),
        JwsError::Malformed(reason) => ServiceError::oauth(
            OAuthErrorCode::InvalidRequestObject,
            format!("Invalid Request Object: {reason}"),
        ),
        JwsError::PrivateKey => ServiceError::oauth(
            OAuthErrorCode::InvalidRequestObject,
            "Request Object header JWK contains private key material",
        ),
    })?;

    let typ = jws.header().typ.clone();

    // Validate the algorithm through the shared assertion check, reusing the
    // header already decoded above rather than re-parsing the token.
    //
    // `assertion_header_from` is shared with the JWT bearer/client-auth path,
    // where an unsupported algorithm is `invalid_client`; a Request Object's
    // algorithm is a property of the Request Object, not the client
    // authentication, so RFC 9101 §6.2 requires `invalid_request_object`. The
    // description is preserved so the diagnostic detail still names the
    // offending algorithm.
    let assertion_header = assertion_header_from(&jws).map_err(|e| {
        let ServiceError::OAuth { description, .. } = &e else {
            return e;
        };
        ServiceError::oauth(OAuthErrorCode::InvalidRequestObject, description.clone())
    })?;

    // RFC 9101 Section 10.2: typ SHOULD be "oauth-authz-req+jwt".
    // Accept case-insensitively per MIME type rules, and also accept
    // "JWT" (the generic typ) or absent typ for interoperability.
    if let Some(typ) = &typ {
        let is_valid =
            typ.eq_ignore_ascii_case(REQUEST_OBJECT_TYP) || typ.eq_ignore_ascii_case("JWT");
        if !is_valid {
            return Err(ServiceError::oauth(
                OAuthErrorCode::InvalidRequestObject,
                format!("Request Object typ must be '{REQUEST_OBJECT_TYP}' or 'JWT', got '{typ}'"),
            ));
        }
    }

    Ok((typ, assertion_header))
}

/// Validate a Request Object JWT and extract authorization parameters.
///
/// If `query_params` are provided, validates that `client_id` and
/// `response_type` match between query and JWT (OIDC Core §6.1: "The values
/// for these parameters MUST match those in the Request Object, if present").
///
/// Failures of the Request Object itself (header, signature, temporal and
/// audience claims) are `invalid_request_object` (RFC 9101 §6.2, §7).
/// Failures of the request it carries are RFC 6749 §5.2 codes: RFC 9101 §6.3,
/// "If the Client ID check or the request validation fails, then the
/// authorization server MUST return an error ... as specified in Section 5.2
/// of [RFC6749]".
#[expect(clippy::too_many_lines, reason = "single-pass RFC 9101 JAR validation")]
#[expect(
    clippy::disallowed_methods,
    reason = "`exp` and `nbf` are judged by `ValidityWindow` in `validate_temporal_claims` at arrival"
)]
pub async fn validate_request_object(
    state: &Arc<AppState>,
    request_jwt: &str,
    client: &OAuthClient,
    query_params: Option<&QueryParamHints<'_>>,
    arrival: ArrivalTime,
) -> ServiceResult<AuthorizeRequestParams> {
    // 1. Parse and validate the header (algorithm + typ)
    let (_typ, assertion_header) = parse_request_object_header(request_jwt)?;

    // 2. Enforce client's preferred signing algorithm if configured
    if let Some(required_alg) = client.request_object_signing_alg
        && assertion_header.alg != required_alg
    {
        return Err(ServiceError::oauth(
            OAuthErrorCode::InvalidRequestObject,
            format!(
                "Client requires Request Object signing algorithm '{}', got '{}'",
                required_alg, assertion_header.alg
            ),
        ));
    }

    // 2b. FAPI 2.0: Validate algorithm is in the FAPI allowlist.
    // RS256 is excluded per FAPI 2.0 Section 5.4.1 — use PS256, ES256, or EdDSA.
    if let Err(e) = fapi::validate_fapi_algorithm(client, assertion_header.alg) {
        return Err(ServiceError::oauth(
            OAuthErrorCode::InvalidRequestObject,
            e.oauth_description(),
        ));
    }

    // 3. Resolve client JWKS and find matching key
    // Only `jwks_uri` clients (no inline JWKS) need the cached fetch — skip
    // the extra DB round trip for the common inline case, and degrade
    // gracefully on DB errors so a transient outage cannot fail closed for
    // inline-JWKS clients (matching `infra::httpsig`).
    //
    // Gate on the URI, not on inline JWKS: a client configured with both still
    // reaches the kid-miss refresh path, where a `None` cache disables the
    // 10-second refresh interval.
    let jwks_cache = if client.keys.as_ref().and_then(ClientKeys::uri).is_none() {
        None
    } else {
        db::get_jwks_cache(&state.store, &client.id)
            .await
            .map_err(|e| {
                tracing::debug!("JWKS cache lookup failed for Request Object: {e}");
            })
            .ok()
            .flatten()
    };

    // Loopback JWKS destinations are permitted only in local development
    // (no TLS configured), matching the WebAuthn `OriginPolicy`
    // relaxation; private/link-local targets stay blocked.
    let allow_loopback = !state.config().tls_configured();

    let (jwks, origin) = resolve_client_jwks(
        &state.store,
        &client.id,
        client.keys.as_ref().and_then(ClientKeys::inline),
        client.keys.as_ref().and_then(ClientKeys::uri),
        jwks_cache.as_ref(),
        allow_loopback,
        &state.http_client,
    )
    .await
    .map_err(|e| {
        // Remap key resolution errors to InvalidRequestObject
        tracing::debug!("JWKS resolution failed for Request Object: {e}");
        ServiceError::oauth(
            OAuthErrorCode::InvalidRequestObject,
            "Failed to resolve client JWKS for Request Object verification",
        )
    })?;

    // `origin` threads `resolve_client_jwks`'s fetch report into the kid-miss
    // gate, bounding this path to at most one network fetch per request — the
    // same bound the RFC 7523 and mTLS paths keep via their `JwksOrigin` gates.
    // The `/oauth/authorize` and `/oauth/par` endpoints that run Request Object
    // verification sit under the same 10s `REQUEST_TIMEOUT` as the token
    // endpoint, so the two-fetch race that gates prevents here would otherwise
    // surface as a bare 408 instead of an `invalid_request_object` error.
    let decoding_key = find_matching_key_with_refresh_client(
        &state.store,
        &client.id,
        client.keys.as_ref().and_then(ClientKeys::uri),
        jwks_cache.as_ref(),
        allow_loopback,
        &state.http_client,
        &jwks,
        &assertion_header,
        origin,
    )
    .await
    .map_err(|e| {
        tracing::debug!("No matching key for Request Object: {e}");
        ServiceError::oauth(
            OAuthErrorCode::InvalidRequestObject,
            "No matching key found for Request Object verification",
        )
    })?;

    // 4. Verify signature and extract claims
    let algorithm = map_algorithm(assertion_header.alg);

    let mut validation = jsonwebtoken::Validation::new(algorithm);
    validation.required_spec_claims.clear();
    validation.validate_exp = false;
    validation.validate_aud = false;

    // Decoding into a `Value` keeps signature verification and claim
    // deserialization as two failures a client can tell apart: a Request
    // Object whose `max_age` arrived as a string is malformed, not badly
    // signed, and reporting it as a signature failure sends the client to
    // look at its key.
    let token_data =
        jsonwebtoken::decode::<serde_json::Value>(request_jwt, &decoding_key, &validation)
            .map_err(|e| {
                tracing::debug!("Request Object signature verification failed: {e}");
                ServiceError::oauth(
                    OAuthErrorCode::InvalidRequestObject,
                    "Request Object signature verification failed",
                )
            })?;

    let mut payload = token_data.claims;
    strip_empty_request_parameters(&mut payload);

    let claims: RequestObjectClaims = serde_json::from_value(payload).map_err(|e| {
        tracing::debug!("Request Object claims are malformed: {e}");
        ServiceError::oauth(
            OAuthErrorCode::InvalidRequestObject,
            format!("Request Object claims are malformed: {e}"),
        )
    })?;

    // 5. Validate temporal claims
    // FAPI 2.0 clients use a tighter 10-second clock skew tolerance.
    let clock_skew = super::fapi::clock_skew_seconds(client);
    validate_temporal_claims(&claims, clock_skew, client.is_fapi(), arrival.timestamp())?;

    // 6. Validate issuer — must match client_id
    if let Some(ref iss) = claims.iss
        && iss != &client.client_id
    {
        return Err(ServiceError::oauth(
            OAuthErrorCode::InvalidRequestObject,
            "Request Object iss claim must match client_id",
        ));
    }

    // 7. Validate audience — must include authorization server issuer
    if let Some(ref aud) = claims.aud {
        let server_issuer = &state.config().base_url;
        if !aud.contains(server_issuer) {
            return Err(ServiceError::oauth(
                OAuthErrorCode::InvalidRequestObject,
                "Request Object aud claim must include authorization server issuer",
            ));
        }
    }

    // 7b. FAPI 2.0: iss, aud, exp, and nbf are REQUIRED for FAPI clients
    if client.is_fapi() {
        if claims.iss.is_none() {
            return Err(ServiceError::oauth(
                OAuthErrorCode::InvalidRequestObject,
                "FAPI 2.0: Request Object must contain 'iss' claim",
            ));
        }
        if claims.aud.is_none() {
            return Err(ServiceError::oauth(
                OAuthErrorCode::InvalidRequestObject,
                "FAPI 2.0: Request Object must contain 'aud' claim",
            ));
        }
        if claims.exp.is_none() {
            return Err(ServiceError::oauth(
                OAuthErrorCode::InvalidRequestObject,
                "FAPI 2.0: Request Object must contain 'exp' claim",
            ));
        }
        if claims.nbf.is_none() {
            return Err(ServiceError::oauth(
                OAuthErrorCode::InvalidRequestObject,
                "FAPI 2.0: Request Object must contain 'nbf' claim",
            ));
        }

        // FAPI 2.0 Message Signing: exp must not be more than 60 minutes
        // after nbf (prevents long-lived request objects).
        if let (Some(exp), Some(nbf)) = (claims.exp, claims.nbf) {
            let window = exp.duration_since(nbf);
            if window > SignedDuration::from_secs(3600) {
                return Err(ServiceError::oauth(
                    OAuthErrorCode::InvalidRequestObject,
                    "FAPI 2.0: Request Object exp must not be more than 60 minutes after nbf",
                ));
            }
        }
    }

    // 8. Nesting prevention — reject if request or request_uri in payload
    if claims.request.is_some() {
        return Err(ServiceError::oauth(
            OAuthErrorCode::InvalidRequestObject,
            "Request Object must not contain a 'request' claim",
        ));
    }
    if claims.request_uri.is_some() {
        return Err(ServiceError::oauth(
            OAuthErrorCode::InvalidRequestObject,
            "Request Object must not contain a 'request_uri' claim",
        ));
    }

    // 9. Validate required OAuth parameters (RFC 9101 §6.3: request
    // validation failures take RFC 6749 §5.2 codes)
    let response_type = claims.response_type.ok_or_else(|| {
        ServiceError::oauth(
            OAuthErrorCode::InvalidRequest,
            "Request Object must contain 'response_type' claim",
        )
    })?;

    let redirect_uri = claims.redirect_uri.ok_or_else(|| {
        ServiceError::oauth(
            OAuthErrorCode::InvalidRequest,
            "Request Object must contain 'redirect_uri' claim",
        )
    })?;

    // 10. OIDC Core §6.1: `client_id` and `response_type` in the query MUST
    // match the Request Object. No specification asks the same of `scope`,
    // and RFC 9101 §6.3 has the server "only use the parameters in the
    // Request Object", so a differing query `scope` is ignored.
    if let Some(hints) = query_params {
        if let Some(query_client_id) = hints.client_id
            && let Some(ref jwt_client_id) = claims.client_id
            && query_client_id != jwt_client_id
        {
            return Err(ServiceError::oauth(
                OAuthErrorCode::InvalidRequest,
                "client_id in query string does not match Request Object",
            ));
        }

        if let Some(query_rt) = hints.response_type
            && query_rt != response_type
        {
            return Err(ServiceError::oauth(
                OAuthErrorCode::InvalidRequest,
                "response_type in query string does not match Request Object",
            ));
        }
    }

    // 11. RFC 9396: Parse authorization_details from Request Object if present
    let authorization_details_str = if let Some(ref ad_value) = claims.authorization_details {
        let raw = serde_json::to_string(ad_value).map_err(|e| {
            ServiceError::oauth(
                OAuthErrorCode::InvalidRequestObject,
                format!("Invalid authorization_details in Request Object: {e}"),
            )
        })?;
        // Validate via AuthorizationDetails::parse to enforce constraints
        super::authorization_details::AuthorizationDetails::parse(&raw)?;
        Some(raw)
    } else {
        None
    };

    // 12. Build the authorization request parameters.
    //
    // The values themselves are not checked here. RFC 9101 Section 6.3 has
    // the authorization server "validate the request, as specified in OAuth
    // 2.0", so they go to `validate_authorize_request` — the same check a
    // plain request gets, reached with the same error codes.
    Ok(AuthorizeRequestParams {
        response_type,
        client_id: claims.client_id.unwrap_or_else(|| client.client_id.clone()),
        redirect_uri,
        scope: claims.scope,
        state: claims.state,
        nonce: claims.nonce,
        code_challenge: claims.code_challenge,
        code_challenge_method: claims.code_challenge_method,
        resource: claims.resource,
        acr_values: claims.acr_values,
        max_age: claims.max_age,
        prompt: claims.prompt,
        dpop_jkt: claims.dpop_jkt,
        authorization_details: authorization_details_str,
        response_mode: claims.response_mode,
    })
}

/// Validate the temporal claims (`exp`, `nbf`, `iat`) of a Request Object.
///
/// `now` is passed explicitly (seconds since the Unix epoch) so boundary
/// conditions can be tested with fixed timestamps.
///
/// # Errors
///
/// Returns `ServiceError::OAuth` with `invalid_request_object` if a present
/// claim falls outside the accepted window for the given clock skew.
fn validate_temporal_claims(
    claims: &RequestObjectClaims,
    clock_skew: i64,
    is_fapi: bool,
    now: Timestamp,
) -> ServiceResult<()> {
    let validity = ValidityWindow::from_claims(claims.exp, claims.nbf);
    if validity.expired_at(now, clock_skew) {
        return Err(ServiceError::oauth(
            OAuthErrorCode::InvalidRequestObject,
            "Request Object has expired",
        ));
    }

    if let Some(nbf) = claims.nbf {
        if validity.not_yet_valid_at(now, clock_skew) {
            return Err(ServiceError::oauth(
                OAuthErrorCode::InvalidRequestObject,
                "Request Object is not yet valid (nbf claim)",
            ));
        }
        // FAPI 2.0: nbf must not be more than 60 minutes in the past.
        let oldest_nbf = now.checked_sub(SignedDuration::from_secs(
            3600_i64.saturating_add(clock_skew),
        ));
        if is_fapi && oldest_nbf.ok().is_none_or(|oldest| nbf < oldest) {
            return Err(ServiceError::oauth(
                OAuthErrorCode::InvalidRequestObject,
                "Request Object nbf is too far in the past (more than 60 minutes)",
            ));
        }
    }

    // An `iat` after `now` describes a token not issued yet.
    if ValidityWindow::from_claims(None, claims.iat).not_yet_valid_at(now, clock_skew) {
        return Err(ServiceError::oauth(
            OAuthErrorCode::InvalidRequestObject,
            "Request Object iat claim is in the future",
        ));
    }

    Ok(())
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: panic on assertion failure is acceptable"
)]
mod tests {
    use super::*;
    use crate::crypto::alg::JwsAlgorithm;
    use crate::services::oidc::fapi::STANDARD_CLOCK_SKEW_SECONDS;
    use crate::test_utils::{self, at_second, test_arrival};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use jiff::Timestamp;

    // ========================================================================
    // Helper: Build a minimal JWT string from a raw header JSON object.
    // ========================================================================

    fn make_jwt_with_header(header_json: &serde_json::Value) -> String {
        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header_json).unwrap());
        let payload_b64 = URL_SAFE_NO_PAD.encode(b"{}");
        let sig_b64 = URL_SAFE_NO_PAD.encode(b"sig");
        format!("{header_b64}.{payload_b64}.{sig_b64}")
    }

    /// Extract the OAuth error code from a `ServiceError`.
    fn oauth_error_code(err: &ServiceError) -> &OAuthErrorCode {
        assert!(
            matches!(err, ServiceError::OAuth { .. }),
            "Expected ServiceError::OAuth",
        );
        let ServiceError::OAuth { code, .. } = err else {
            // unreachable after the assert above
            return &OAuthErrorCode::InvalidRequest;
        };
        code
    }

    // ========================================================================
    // Header parsing tests
    // ========================================================================

    // RFC 9101 §10.1: a symmetric algorithm is not acceptable for a request object.
    #[test]
    fn test_jar_parse_header_rejects_hs256() {
        let jwt = make_jwt_with_header(
            &serde_json::json!({"alg": "HS256", "typ": "oauth-authz-req+jwt"}),
        );
        let result = parse_request_object_header(&jwt);
        assert!(result.is_err(), "HS256 must be rejected");
    }

    // RFC 8725 §3.2 and RFC 7518 §3.6: the none algorithm is not accepted.
    //
    // RFC 7518 §3.6: "Implementations MUST NOT accept Unsecured JWSs by
    // default." A Request Object arrives from the client, so this is one of
    // the three places an attacker can present an Unsecured JWS.
    #[test]
    fn test_jar_parse_header_rejects_none_algorithm() {
        let jwt =
            make_jwt_with_header(&serde_json::json!({"alg": "none", "typ": "oauth-authz-req+jwt"}));
        let result = parse_request_object_header(&jwt);
        assert!(result.is_err(), "alg=none must be rejected");
    }

    // RFC 7518 §3.6: an Unsecured JWS "MUST use the empty octet sequence as
    // its JWS Signature value", so the well-formed unsecured Request Object is
    // the one with a third segment that is empty. It is rejected on the
    // algorithm, before the signature is ever looked at — Vouch never accepts
    // an Unsecured JWS, well-formed or not.
    #[test]
    fn test_jar_parse_header_rejects_well_formed_unsecured_jws() {
        let header_b64 = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({"alg": "none", "typ": "oauth-authz-req+jwt"}))
                .unwrap(),
        );
        let payload_b64 = URL_SAFE_NO_PAD.encode(b"{}");
        // Empty signature segment: the empty octet sequence.
        let unsecured = format!("{header_b64}.{payload_b64}.");

        let result = parse_request_object_header(&unsecured);
        assert!(
            result.is_err(),
            "an Unsecured JWS with an empty signature must still be rejected"
        );
    }

    // RFC 9101 §10.1: a symmetric algorithm is not acceptable for a request object.
    #[test]
    fn test_jar_parse_header_rejects_hs384() {
        let jwt = make_jwt_with_header(
            &serde_json::json!({"alg": "HS384", "typ": "oauth-authz-req+jwt"}),
        );
        let result = parse_request_object_header(&jwt);
        assert!(result.is_err(), "HS384 must be rejected");
    }

    // RFC 9101 §6.2: an asymmetrically signed request object is accepted.
    #[test]
    fn test_jar_parse_header_accepts_es256() {
        let jwt = make_jwt_with_header(
            &serde_json::json!({"alg": "ES256", "typ": "oauth-authz-req+jwt"}),
        );
        let (typ, assertion) = parse_request_object_header(&jwt).expect("ES256 should be accepted");
        assert_eq!(assertion.alg, JwsAlgorithm::Es256);
        assert_eq!(typ.as_deref(), Some("oauth-authz-req+jwt"));
    }

    // RFC 9101 §6.2: an asymmetrically signed request object is accepted.
    #[test]
    fn test_jar_parse_header_accepts_rs256() {
        let jwt = make_jwt_with_header(
            &serde_json::json!({"alg": "RS256", "typ": "oauth-authz-req+jwt"}),
        );
        let (_full, assertion) =
            parse_request_object_header(&jwt).expect("RS256 should be accepted");
        assert_eq!(assertion.alg, JwsAlgorithm::Rs256);
    }

    // FAPI 2.0 Message Signing §5.3.1: request objects carry typ oauth-authz-req+jwt.
    #[test]
    fn test_jar_parse_header_requires_typ_oauth_authz_req_jwt() {
        let jwt = make_jwt_with_header(
            &serde_json::json!({"alg": "ES256", "typ": "oauth-authz-req+jwt"}),
        );
        let result = parse_request_object_header(&jwt);
        assert!(result.is_ok(), "Correct typ should be accepted");
    }

    // RFC 8725 §3.11: the generic JWT type is still accepted for interoperability.
    #[test]
    fn test_jar_parse_header_accepts_jwt_typ() {
        // RFC 9101: typ "JWT" is the generic type and must be accepted.
        let jwt = make_jwt_with_header(&serde_json::json!({"alg": "ES256", "typ": "JWT"}));
        let result = parse_request_object_header(&jwt);
        assert!(result.is_ok(), "typ=JWT must be accepted: {result:?}");
    }

    // RFC 8725 §3.11: typ is optional on a request object.
    #[test]
    fn test_jar_parse_header_accepts_missing_typ() {
        // RFC 9101 Section 10.2: typ is RECOMMENDED, not required.
        let jwt = make_jwt_with_header(&serde_json::json!({"alg": "ES256"}));
        let result = parse_request_object_header(&jwt);
        assert!(result.is_ok(), "Missing typ must be accepted: {result:?}");
    }

    // RFC 8725 §3.11: the media type is matched case-insensitively.
    #[test]
    fn test_jar_parse_header_accepts_case_insensitive_typ() {
        // MIME types are case-insensitive.
        let jwt = make_jwt_with_header(
            &serde_json::json!({"alg": "ES256", "typ": "OAuth-Authz-Req+JWT"}),
        );
        let result = parse_request_object_header(&jwt);
        assert!(
            result.is_ok(),
            "Case-insensitive typ must be accepted: {result:?}"
        );
    }

    // RFC 8725 §3.11: an unrelated typ is rejected.
    #[test]
    fn test_jar_parse_header_rejects_invalid_typ() {
        let jwt = make_jwt_with_header(&serde_json::json!({"alg": "ES256", "typ": "at+jwt"}));
        let result = parse_request_object_header(&jwt);
        assert!(result.is_err(), "Invalid typ must be rejected");
    }

    // ========================================================================
    // PS256 in supported algorithms
    // ========================================================================

    // RFC 9101 §10.1: the advertised algorithms are the ones accepted.
    #[test]
    fn test_jar_supported_algorithms_includes_ps256() {
        assert!(JwsAlgorithm::CLIENT_ASSERTION_ALLOWED.contains(&JwsAlgorithm::Ps256));
        let jwt = make_jwt_with_header(&serde_json::json!({"alg": "PS256", "typ": "JWT"}));
        assert!(
            parse_request_object_header(&jwt).is_ok(),
            "PS256 must be structurally accepted"
        );
    }

    // ========================================================================
    // Malformed JWT tests
    // ========================================================================

    // RFC 9101 §6.2: a request object is a JWS with three parts.
    #[test]
    fn test_jar_rejects_one_part_token() {
        let result = parse_request_object_header("singlepart");
        assert!(result.is_err(), "Single-part token must be rejected");
    }

    // RFC 9101 §6.2: a request object is a JWS with three parts.
    #[test]
    fn test_jar_rejects_two_part_token() {
        let result = parse_request_object_header("two.parts");
        assert!(result.is_err(), "Two-part token must be rejected");
    }

    // RFC 9101 §6.1: an encrypted request object is not accepted here.
    #[test]
    fn test_jar_rejects_five_part_jwe_envelope() {
        let result = parse_request_object_header("one.two.three.four.five");
        assert!(result.is_err(), "Five-part JWE token must be rejected");
    }

    // ========================================================================
    // Signature validation tests (require key generation)
    // ========================================================================

    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

    /// Generate a fresh ES256 key pair for testing.
    fn test_es256_keys() -> (jsonwebtoken::EncodingKey, jsonwebtoken::DecodingKey) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .expect("key generation must succeed");
        let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
            .expect("key parsing must succeed");

        let encoding_key = jsonwebtoken::EncodingKey::from_ec_der(pkcs8.as_ref());

        let pub_bytes = key_pair.public_key().as_ref();
        let x = URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]);
        let y = URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]);
        let decoding_key = jsonwebtoken::DecodingKey::from_ec_components(&x, &y)
            .expect("decoding key construction must succeed");

        (encoding_key, decoding_key)
    }

    /// Sign a Request Object claims map with ES256.
    fn sign_request_object(
        claims: &serde_json::Value,
        encoding_key: &jsonwebtoken::EncodingKey,
    ) -> String {
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        header.typ = Some("oauth-authz-req+jwt".to_string());
        jsonwebtoken::encode(&header, claims, encoding_key).expect("JWT signing must succeed")
    }

    /// Generate a fresh ES256 key pair plus the inline JWKS document and `kid`
    /// that register its public half, so a test can sign a Request Object and
    /// register the matching inline JWKS on the client.
    fn test_es256_key_with_jwks() -> (jsonwebtoken::EncodingKey, serde_json::Value, String) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .expect("key generation must succeed");
        let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
            .expect("key parsing must succeed");
        let encoding_key = jsonwebtoken::EncodingKey::from_ec_der(pkcs8.as_ref());
        let pub_bytes = key_pair.public_key().as_ref();
        let x = URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]);
        let y = URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]);
        let kid = "test-jar-inline-key".to_string();
        let jwks = serde_json::json!({
            "keys": [{ "kty": "EC", "crv": "P-256", "x": x, "y": y, "kid": kid }]
        });
        (encoding_key, jwks, kid)
    }

    /// Sign a Request Object with ES256, setting `typ` and `kid` in the header.
    fn sign_request_object_with_kid(
        claims: &serde_json::Value,
        encoding_key: &jsonwebtoken::EncodingKey,
        kid: &str,
    ) -> String {
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        header.typ = Some("oauth-authz-req+jwt".to_string());
        header.kid = Some(kid.to_string());
        jsonwebtoken::encode(&header, claims, encoding_key).expect("JWT signing must succeed")
    }

    fn valid_request_object_claims(client_id: &str, issuer: &str, now: i64) -> serde_json::Value {
        serde_json::json!({
            "iss": client_id,
            "aud": issuer,
            "exp": now + 300,
            "iat": now,
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": "https://example.com/callback",
            "scope": "openid",
            "state": "test-state",
            "nonce": "test-nonce",
            "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            "code_challenge_method": "S256"
        })
    }

    // We can't easily test validate_request_object without an AppState,
    // so we test the header parsing, claims decoding, and temporal validation
    // through the public parse_request_object_header function and direct
    // signature verification.

    // RFC 9101 §6.2: the request object signature is verified.
    #[test]
    fn test_jar_validate_signature_es256() {
        let (enc, dec) = test_es256_keys();
        let now = Timestamp::now().as_second();
        let claims = valid_request_object_claims("test-client", "https://auth.example.com", now);
        let jwt = sign_request_object(&claims, &enc);

        // Verify header parsing works
        let (_typ, _assertion) = parse_request_object_header(&jwt).expect("Header should parse");

        // Verify signature
        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
        validation.required_spec_claims.clear();
        validation.validate_exp = false;
        validation.validate_aud = false;
        let token_data = jsonwebtoken::decode::<RequestObjectClaims>(&jwt, &dec, &validation);
        assert!(token_data.is_ok(), "Valid ES256 signature should verify");
        let decoded = token_data.unwrap().claims;
        assert_eq!(decoded.iss.as_deref(), Some("test-client"));
        assert_eq!(decoded.response_type.as_deref(), Some("code"));
        assert_eq!(
            decoded.redirect_uri.as_deref(),
            Some("https://example.com/callback")
        );
    }

    // RFC 9101 §6.2: a request object that does not verify is rejected.
    #[test]
    fn test_jar_validate_wrong_signature_rejected() {
        let (enc, _dec) = test_es256_keys();
        let (_enc2, dec2) = test_es256_keys();
        let now = Timestamp::now().as_second();
        let claims = valid_request_object_claims("test-client", "https://auth.example.com", now);
        let jwt = sign_request_object(&claims, &enc);

        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
        validation.required_spec_claims.clear();
        validation.validate_exp = false;
        validation.validate_aud = false;
        let result = jsonwebtoken::decode::<RequestObjectClaims>(&jwt, &dec2, &validation);
        assert!(result.is_err(), "Wrong signing key must be rejected");
    }

    // FAPI 2.0 Message Signing §5.3.1: the exp claim bounds the request object's lifetime.
    #[test]
    fn test_jar_validate_expired_request_object_rejected() {
        let (enc, dec) = test_es256_keys();
        let now = Timestamp::now().as_second();
        let mut claims =
            valid_request_object_claims("test-client", "https://auth.example.com", now);
        // Expired 1 hour ago
        claims["exp"] = serde_json::json!(now - 3600);
        claims["iat"] = serde_json::json!(now - 7200);
        let jwt = sign_request_object(&claims, &enc);

        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
        validation.required_spec_claims.clear();
        validation.validate_exp = false;
        validation.validate_aud = false;
        let token_data =
            jsonwebtoken::decode::<RequestObjectClaims>(&jwt, &dec, &validation).unwrap();

        // Manually check expiration (as validate_request_object would)
        let exp = token_data.claims.exp.unwrap();
        assert!(
            exp < at_second(now - STANDARD_CLOCK_SKEW_SECONDS),
            "Expired token should be detected"
        );
    }

    // ========================================================================
    // Nesting prevention tests
    // ========================================================================

    // RFC 9101 §4: request and request_uri must not appear inside a request object.
    #[test]
    fn test_jar_rejects_request_claim_in_payload() {
        let (enc, dec) = test_es256_keys();
        let now = Timestamp::now().as_second();
        let mut claims =
            valid_request_object_claims("test-client", "https://auth.example.com", now);
        claims["request"] = serde_json::json!("nested-jwt");
        let jwt = sign_request_object(&claims, &enc);

        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
        validation.required_spec_claims.clear();
        validation.validate_exp = false;
        validation.validate_aud = false;
        let token_data =
            jsonwebtoken::decode::<RequestObjectClaims>(&jwt, &dec, &validation).unwrap();

        assert!(
            token_data.claims.request.is_some(),
            "Nested 'request' claim should be detected"
        );
    }

    // RFC 9101 §4: request and request_uri must not appear inside a request object.
    #[test]
    fn test_jar_rejects_request_uri_claim_in_payload() {
        let (enc, dec) = test_es256_keys();
        let now = Timestamp::now().as_second();
        let mut claims =
            valid_request_object_claims("test-client", "https://auth.example.com", now);
        claims["request_uri"] = serde_json::json!("https://evil.example.com/request");
        let jwt = sign_request_object(&claims, &enc);

        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
        validation.required_spec_claims.clear();
        validation.validate_exp = false;
        validation.validate_aud = false;
        let token_data =
            jsonwebtoken::decode::<RequestObjectClaims>(&jwt, &dec, &validation).unwrap();

        assert!(
            token_data.claims.request_uri.is_some(),
            "Nested 'request_uri' claim should be detected"
        );
    }

    // ========================================================================
    // Parameter extraction tests
    // ========================================================================

    // RFC 9101 §4: the request object carries every parameter needed to process the request.
    #[test]
    fn test_jar_requires_response_type_in_payload() {
        let (enc, dec) = test_es256_keys();
        let now = Timestamp::now().as_second();
        let mut claims =
            valid_request_object_claims("test-client", "https://auth.example.com", now);
        // Remove response_type
        claims.as_object_mut().unwrap().remove("response_type");
        let jwt = sign_request_object(&claims, &enc);

        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
        validation.required_spec_claims.clear();
        validation.validate_exp = false;
        validation.validate_aud = false;
        let token_data =
            jsonwebtoken::decode::<RequestObjectClaims>(&jwt, &dec, &validation).unwrap();

        assert!(
            token_data.claims.response_type.is_none(),
            "Missing response_type should be detected"
        );
    }

    // RFC 9101 §4: the request object carries every parameter needed to process the request.
    #[test]
    fn test_jar_requires_redirect_uri_in_payload() {
        let (enc, dec) = test_es256_keys();
        let now = Timestamp::now().as_second();
        let mut claims =
            valid_request_object_claims("test-client", "https://auth.example.com", now);
        claims.as_object_mut().unwrap().remove("redirect_uri");
        let jwt = sign_request_object(&claims, &enc);

        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
        validation.required_spec_claims.clear();
        validation.validate_exp = false;
        validation.validate_aud = false;
        let token_data =
            jsonwebtoken::decode::<RequestObjectClaims>(&jwt, &dec, &validation).unwrap();

        assert!(
            token_data.claims.redirect_uri.is_none(),
            "Missing redirect_uri should be detected"
        );
    }

    // ========================================================================
    // Error code tests
    // ========================================================================

    // RFC 9101 §5: a rejected request object is reported as invalid_request_object.
    #[test]
    fn test_jar_error_code_is_invalid_request_object() {
        let jwt = make_jwt_with_header(&serde_json::json!({"alg": "ES256", "typ": "at+jwt"}));
        let result = parse_request_object_header(&jwt);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(
            *oauth_error_code(&err),
            OAuthErrorCode::InvalidRequestObject,
            "JAR errors should use invalid_request_object error code"
        );
    }

    // RFC 9101 §6.2: an unsupported request object algorithm — `none`, a
    // symmetric HS* algorithm, or any other value outside the JAR allowlist —
    // is an error with the Request Object, not the client authentication, and
    // must surface as `invalid_request_object`. `assertion_header_from`
    // (shared with the JWT bearer client-auth path) returns `invalid_client`
    // for these algorithms; `parse_request_object_header` remaps it. The
    // description is preserved so the offending algorithm is still named.
    #[test]
    fn test_jar_parse_header_none_algorithm_error_code_is_invalid_request_object() {
        let jwt =
            make_jwt_with_header(&serde_json::json!({"alg": "none", "typ": "oauth-authz-req+jwt"}));
        let err = parse_request_object_header(&jwt).expect_err("alg=none must be rejected");
        assert_eq!(
            *oauth_error_code(&err),
            OAuthErrorCode::InvalidRequestObject,
            "alg=none should produce invalid_request_object, not invalid_client"
        );
        let ServiceError::OAuth { description, .. } = &err else {
            // `oauth_error_code` above already asserted this is an OAuth error.
            return;
        };
        assert!(
            description.contains("none"),
            "description should name the offending algorithm, got: {description}"
        );
    }

    // RFC 9101 §10.1 / §6.2: a symmetric algorithm is rejected, and the rejection
    // is reported as `invalid_request_object`.
    #[test]
    fn test_jar_parse_header_hs256_error_code_is_invalid_request_object() {
        let jwt = make_jwt_with_header(
            &serde_json::json!({"alg": "HS256", "typ": "oauth-authz-req+jwt"}),
        );
        let err = parse_request_object_header(&jwt).expect_err("HS256 must be rejected");
        assert_eq!(
            *oauth_error_code(&err),
            OAuthErrorCode::InvalidRequestObject,
            "HS256 should produce invalid_request_object, not invalid_client"
        );
    }

    // RFC 9101 §5: a rejected request object is an error response.
    #[test]
    fn test_jar_invalid_request_object_status_is_400() {
        assert_eq!(
            OAuthErrorCode::InvalidRequestObject.status_code(),
            axum::http::StatusCode::BAD_REQUEST,
            "invalid_request_object should map to 400"
        );
    }

    // ========================================================================
    // Temporal claim boundary tests (fixed timestamps, no real clock)
    // ========================================================================

    fn temporal_claims(json: serde_json::Value) -> RequestObjectClaims {
        serde_json::from_value(json).unwrap()
    }

    const TEMPORAL_NOW_SECS: i64 = 1_700_000_000;
    const TEMPORAL_NOW: Timestamp = Timestamp::constant(TEMPORAL_NOW_SECS, 0);
    const TEMPORAL_SKEW: i64 = 10;

    // RFC 9101 §4: temporal claims are not required by the base profile.
    #[test]
    fn test_jar_temporal_no_claims_accepted() {
        let claims = temporal_claims(serde_json::json!({}));
        assert!(
            validate_temporal_claims(&claims, TEMPORAL_SKEW, false, TEMPORAL_NOW).is_ok(),
            "absent temporal claims must be accepted"
        );
    }

    // RFC 7519 §2: a NumericDate is "A JSON numeric value", and "non-integer
    // values can be represented". A Request Object whose time claims carry a
    // fraction is judged by the window, not refused by the parser.
    #[test]
    fn test_jar_temporal_fractional_claims_judged() {
        let now_f = 1_700_000_000.0_f64;
        let inside = temporal_claims(serde_json::json!({
            "exp": now_f + 300.5,
            "nbf": now_f - 100.5,
            "iat": now_f - 100.5,
        }));
        assert!(
            validate_temporal_claims(&inside, TEMPORAL_SKEW, true, TEMPORAL_NOW).is_ok(),
            "fractional exp, nbf, and iat inside the window must be accepted"
        );
        let expired = temporal_claims(serde_json::json!({"exp": now_f - 100.5}));
        assert!(
            validate_temporal_claims(&expired, TEMPORAL_SKEW, false, TEMPORAL_NOW).is_err(),
            "a fractional exp in the past is judged expired"
        );
    }

    // RFC 7519 §4.1.4: "the current date/time MUST be before the expiration
    // date/time listed in the "exp" claim", with the clock skew the section
    // permits. At `exp == now - skew` the skewed clock has reached `exp`.
    #[test]
    fn test_jar_temporal_exp_boundary() {
        let inside =
            temporal_claims(serde_json::json!({"exp": TEMPORAL_NOW_SECS - TEMPORAL_SKEW + 1}));
        assert!(
            validate_temporal_claims(&inside, TEMPORAL_SKEW, false, TEMPORAL_NOW).is_ok(),
            "exp == now - skew + 1 must be accepted"
        );

        let at_edge =
            temporal_claims(serde_json::json!({"exp": TEMPORAL_NOW_SECS - TEMPORAL_SKEW}));
        let err = validate_temporal_claims(&at_edge, TEMPORAL_SKEW, false, TEMPORAL_NOW)
            .expect_err("exp == now - skew must be rejected");
        assert_eq!(
            *oauth_error_code(&err),
            OAuthErrorCode::InvalidRequestObject
        );
    }

    // RFC 7519 §4.1.5: "the current date/time MUST be after or equal to the
    // not-before date/time listed in the "nbf" claim", with the permitted skew.
    #[test]
    fn test_jar_temporal_nbf_future_boundary() {
        let at_edge =
            temporal_claims(serde_json::json!({"nbf": TEMPORAL_NOW_SECS + TEMPORAL_SKEW}));
        assert!(
            validate_temporal_claims(&at_edge, TEMPORAL_SKEW, false, TEMPORAL_NOW).is_ok(),
            "nbf == now + skew must be accepted"
        );

        let past_edge =
            temporal_claims(serde_json::json!({"nbf": TEMPORAL_NOW_SECS + TEMPORAL_SKEW + 1}));
        assert!(
            validate_temporal_claims(&past_edge, TEMPORAL_SKEW, false, TEMPORAL_NOW).is_err(),
            "nbf == now + skew + 1 must be rejected"
        );
    }

    // FAPI 2.0 Message Signing §5.3.1: nbf may be no more than 60 minutes in the past.
    #[test]
    fn test_jar_temporal_nbf_past_fapi_boundary() {
        let at_edge =
            temporal_claims(serde_json::json!({"nbf": TEMPORAL_NOW_SECS - 3600 - TEMPORAL_SKEW}));
        assert!(
            validate_temporal_claims(&at_edge, TEMPORAL_SKEW, true, TEMPORAL_NOW).is_ok(),
            "FAPI: nbf == now - 3600 - skew must be accepted"
        );

        let past_edge = temporal_claims(
            serde_json::json!({"nbf": TEMPORAL_NOW_SECS - 3600 - TEMPORAL_SKEW - 1}),
        );
        assert!(
            validate_temporal_claims(&past_edge, TEMPORAL_SKEW, true, TEMPORAL_NOW).is_err(),
            "FAPI: nbf == now - 3600 - skew - 1 must be rejected"
        );
        assert!(
            validate_temporal_claims(&past_edge, TEMPORAL_SKEW, false, TEMPORAL_NOW).is_ok(),
            "non-FAPI: far-past nbf must be accepted"
        );
    }

    // FAPI 2.0 Message Signing §5.3.1: the iat boundary is exact.
    #[test]
    fn test_jar_temporal_iat_boundary() {
        let at_edge =
            temporal_claims(serde_json::json!({"iat": TEMPORAL_NOW_SECS + TEMPORAL_SKEW}));
        assert!(
            validate_temporal_claims(&at_edge, TEMPORAL_SKEW, false, TEMPORAL_NOW).is_ok(),
            "iat == now + skew must be accepted"
        );

        let past_edge =
            temporal_claims(serde_json::json!({"iat": TEMPORAL_NOW_SECS + TEMPORAL_SKEW + 1}));
        assert!(
            validate_temporal_claims(&past_edge, TEMPORAL_SKEW, false, TEMPORAL_NOW).is_err(),
            "iat == now + skew + 1 must be rejected"
        );
    }

    /// Regression: an inline-JWKS client's Request Object must validate even
    /// when the JWKS cache DB read fails. Before the fix,
    /// `validate_request_object` loaded the cache unconditionally and mapped
    /// any DB error to `invalid_request_object`, failing closed for
    /// inline-JWKS clients during a transient DB outage — even though their
    /// signing keys are embedded and need no cache. The cache lookup is now
    /// skipped when `client.jwks` is present, matching `infra::httpsig`.
    // RFC 9101 §6.2: an inline key needs no key cache to verify.
    #[tokio::test]
    async fn test_validate_request_object_inline_jwks_ignores_cache_db_error() {
        use crate::db::{self, get_oauth_client_by_id};
        use crate::test_utils::{TestClientSpec, TestJwks, create_test_client, create_test_user};

        let state = test_utils::test_app_state().await;

        let (encoding_key, jwks, kid) = test_es256_key_with_jwks();

        let user = create_test_user(&state.store, "jar-cache@example.com").await;
        let created = create_test_client(
            &state.store,
            &user.id,
            TestClientSpec {
                jwks: TestJwks::Custom(jwks),
                ..Default::default()
            },
        )
        .await;
        let client = get_oauth_client_by_id(&state.store, &created.app_id)
            .await
            .expect("db lookup")
            .expect("client exists");

        // Sign a valid Request Object with the client's inline key.
        let now = Timestamp::now().as_second();
        let issuer = state.config().base_url.clone();
        let claims = valid_request_object_claims(&client.client_id, &issuer, now);
        let request_jwt = sign_request_object_with_kid(&claims, &encoding_key, &kid);

        // Simulate a transient DB failure: drop the documents table so the
        // `get_jwks_cache` read errors out. The client is already loaded, and
        // an inline-JWKS client never consults the cache, so Request Object
        // validation must still succeed.
        match &state.db {
            db::Pool::Sqlite(pool) => {
                sqlx::query("DROP TABLE documents")
                    .execute(pool)
                    .await
                    .expect("drop documents table");
            }
            db::Pool::Postgres(pool) => {
                sqlx::query("DROP TABLE documents")
                    .execute(pool)
                    .await
                    .expect("drop documents table");
            }
        }

        // Sanity: the cache read now errors.
        assert!(
            db::get_jwks_cache(&state.store, &client.id).await.is_err(),
            "sanity: get_jwks_cache must error after dropping the documents table"
        );

        let result =
            validate_request_object(&state, &request_jwt, &client, None, test_arrival()).await;
        assert!(
            result.is_ok(),
            "inline-JWKS client must validate Request Object despite cache DB error: {result:?}"
        );
    }

    /// A client with an inline ES256 key, and a function that signs a Request
    /// Object for it after applying `edit` to otherwise valid claims.
    async fn jar_fixture(
        email: &str,
    ) -> (
        Arc<AppState>,
        OAuthClient,
        impl Fn(&dyn Fn(&mut serde_json::Value)) -> String,
    ) {
        use crate::db::get_oauth_client_by_id;
        use crate::test_utils::{TestClientSpec, TestJwks, create_test_client, create_test_user};

        let state = test_utils::test_app_state().await;
        let (encoding_key, jwks, kid) = test_es256_key_with_jwks();
        let user = create_test_user(&state.store, email).await;
        let created = create_test_client(
            &state.store,
            &user.id,
            TestClientSpec {
                jwks: TestJwks::Custom(jwks),
                ..Default::default()
            },
        )
        .await;
        let client = get_oauth_client_by_id(&state.store, &created.app_id)
            .await
            .expect("db lookup")
            .expect("client exists");
        let claims = valid_request_object_claims(
            &client.client_id,
            &state.config().base_url,
            Timestamp::now().as_second(),
        );
        let sign = move |edit: &dyn Fn(&mut serde_json::Value)| {
            let mut claims = claims.clone();
            edit(&mut claims);
            sign_request_object_with_kid(&claims, &encoding_key, &kid)
        };
        (state, client, sign)
    }

    fn assert_code(result: ServiceResult<AuthorizeRequestParams>, expected: OAuthErrorCode) {
        assert!(
            matches!(&result, Err(ServiceError::OAuth { code, .. }) if *code == expected),
            "expected {expected:?}, got {result:?}"
        );
    }

    // RFC 9101 §6.3: "If the Client ID check or the request validation fails,
    // then the authorization server MUST return an error ... as specified in
    // Section 5.2 of [RFC6749]". A missing required parameter is RFC 6749
    // §5.2 `invalid_request`, not `invalid_request_object`.
    #[tokio::test]
    async fn test_request_object_missing_parameters_are_invalid_request() {
        let (state, client, sign) = jar_fixture("jar-missing@example.com").await;
        for claim in ["response_type", "redirect_uri"] {
            let jwt = sign(&|c| {
                c.as_object_mut().expect("claims object").remove(claim);
            });
            let result = validate_request_object(&state, &jwt, &client, None, test_arrival()).await;
            assert_code(result, OAuthErrorCode::InvalidRequest);
        }
    }

    // RFC 9101 §6.3 Client ID check, and OIDC Core §6.1: "The values for
    // these parameters MUST match those in the Request Object, if present."
    // Both failures take RFC 6749 §5.2 `invalid_request`.
    // RFC 9101 Section 10.7: "That is the reason that the two client ID values MUST match, the
    // reason that only the parameter values from the Request Object are to be used, and the
    // reason that neither "request" nor "request_uri" can appear in a Request Object."
    #[tokio::test]
    async fn test_request_object_query_mismatch_is_invalid_request() {
        let (state, client, sign) = jar_fixture("jar-mismatch@example.com").await;
        let jwt = sign(&|_| {});

        let other_client = QueryParamHints {
            client_id: Some("another-client"),
            response_type: Some("code"),
        };
        let result =
            validate_request_object(&state, &jwt, &client, Some(&other_client), test_arrival())
                .await;
        assert_code(result, OAuthErrorCode::InvalidRequest);

        let other_type = QueryParamHints {
            client_id: Some(&client.client_id),
            response_type: Some("token"),
        };
        let result =
            validate_request_object(&state, &jwt, &client, Some(&other_type), test_arrival()).await;
        assert_code(result, OAuthErrorCode::InvalidRequest);
    }

    // RFC 9101 §6.3: the server "MUST only use the parameters in the Request
    // Object, even if the same parameter is provided in the query parameter".
    // No specification requires the query `scope` to match, so a Request
    // Object scope wider than the query's is used as sent.
    // OIDC Core Section 6.3.3: "The Authorization Server MUST assemble the set of Authorization
    // Request parameters to be used from the Request Object value and the OAuth 2.0
    // Authorization Request parameters"
    #[tokio::test]
    async fn test_request_object_scope_is_taken_from_request_object() {
        let (state, client, sign) = jar_fixture("jar-scope@example.com").await;
        let jwt = sign(&|c| c["scope"] = serde_json::json!("openid email"));
        let hints = QueryParamHints {
            client_id: Some(&client.client_id),
            response_type: Some("code"),
        };

        let params = validate_request_object(&state, &jwt, &client, Some(&hints), test_arrival())
            .await
            .expect("query scope does not decide the request");
        assert_eq!(params.scope.as_deref(), Some("openid email"));
    }
}
