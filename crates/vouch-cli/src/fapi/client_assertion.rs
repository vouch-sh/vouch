// SPDX-License-Identifier: Apache-2.0 OR MIT
//! RFC 7523 `private_key_jwt` client assertion generation.
//!
//! Client assertions allow a confidential client to authenticate to an OAuth 2.0
//! authorization server using a signed JWT instead of a shared secret.
//! This is required by FAPI 2.0 (RFC 9700).

use serde::Serialize;

use super::error::FapiError;
use super::key::ClientKey;
use vouch_common::protocol::CLIENT_ASSERTION_TYPE_JWT_BEARER;

/// JWT header for a `private_key_jwt` client assertion.
#[derive(Debug, Serialize)]
struct ClientAssertionHeader<'a> {
    /// Token type.
    typ: &'static str,
    /// Algorithm — the client key's JWS `alg`.
    alg: &'static str,
    /// Key ID the server selects the registered key by.
    kid: &'a str,
}

/// JWT claims for a `private_key_jwt` client assertion (RFC 7523 Section 3).
#[derive(Debug, Serialize)]
struct ClientAssertionClaims {
    /// Issuer — must equal the `client_id`.
    iss: String,
    /// Subject — must equal the `client_id`.
    sub: String,
    /// Audience — the authorization server's issuer URL (FAPI 2.0 Section 5.3.2.1-8).
    aud: String,
    /// JWT ID — prevents replay attacks.
    jti: String,
    /// Issued-at time (Unix seconds).
    iat: i64,
    /// Expiration time (Unix seconds). Short-lived: 60 seconds.
    exp: i64,
}

/// A signed client assertion ready to be included in a token request.
pub struct ClientAssertion {
    /// The signed JWT assertion string.
    pub assertion: secrecy::SecretString,
    /// The assertion type URI per RFC 7523.
    pub assertion_type: &'static str,
}

// The assertion is a signed JWT used as a client credential.
impl std::fmt::Debug for ClientAssertion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientAssertion")
            .field("assertion", &"[REDACTED]")
            .field("assertion_type", &self.assertion_type)
            .finish()
    }
}

impl ClientAssertion {
    /// The `client_assertion_type` value for `private_key_jwt` per RFC 7523
    /// §2.2. Shared with the server via [`vouch_common::protocol`].
    pub const TYPE: &'static str = CLIENT_ASSERTION_TYPE_JWT_BEARER;
}

/// Builder for `private_key_jwt` client assertions.
///
/// # Examples
///
/// ```rust,ignore
/// let assertion = ClientAssertionBuilder::new("my-client-id", "https://server.example.com")
///     .build(&client_key)?;
/// // Use assertion.assertion and assertion.assertion_type in the token request
/// ```
pub struct ClientAssertionBuilder {
    /// OAuth 2.0 client ID.
    client_id: String,
    /// Authorization server issuer URL (FAPI 2.0 Section 5.3.2.1-8).
    audience: String,
}

impl ClientAssertionBuilder {
    /// Create a new client assertion builder.
    ///
    /// `audience` should be the authorization server's issuer URL (base URL),
    /// not a specific endpoint URL, per FAPI 2.0 Section 5.3.2.1-8.
    #[must_use]
    pub fn new(client_id: &str, audience: &str) -> Self {
        Self {
            client_id: client_id.to_string(),
            audience: audience.to_string(),
        }
    }

    /// Build and sign the client assertion JWT.
    ///
    /// The JWT header includes the key ID (`kid`). The assertion is valid for
    /// 60 seconds.
    ///
    /// # Errors
    ///
    /// Returns [`FapiError::JwtSigning`] if signing fails.
    pub fn build(self, key: &ClientKey) -> Result<ClientAssertion, FapiError> {
        #[expect(
            clippy::disallowed_methods,
            reason = "the CLI has no request clock; this reads local wall time"
        )]
        let now = jiff::Timestamp::now().as_second();

        let header = ClientAssertionHeader {
            typ: "JWT",
            alg: key.algorithm().jws_alg(),
            kid: key.kid(),
        };

        let claims = ClientAssertionClaims {
            iss: self.client_id.clone(),
            sub: self.client_id,
            aud: self.audience,
            jti: uuid::Uuid::now_v7().to_string(),
            iat: now,
            exp: now.saturating_add(60),
        };

        Ok(ClientAssertion {
            assertion: key.sign_jwt(&header, &claims)?.into(),
            assertion_type: ClientAssertion::TYPE,
        })
    }
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test code: panic on assertion failure is acceptable"
)]
mod tests {
    use super::*;
    use crate::fapi::key::ClientKey;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use secrecy::ExposeSecret;

    fn decode_jwt_payload(token: &str) -> serde_json::Value {
        let parts: Vec<&str> = token.split('.').collect();
        let payload_b64 = parts[1];
        let bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .expect("valid base64url");
        serde_json::from_slice(&bytes).expect("valid JSON")
    }

    fn decode_jwt_header(token: &str) -> serde_json::Value {
        let parts: Vec<&str> = token.split('.').collect();
        let header_b64 = parts[0];
        let bytes = URL_SAFE_NO_PAD.decode(header_b64).expect("valid base64url");
        serde_json::from_slice(&bytes).expect("valid JSON")
    }

    #[test]
    fn test_client_assertion_structure() {
        let key = ClientKey::generate().unwrap();
        let assertion = ClientAssertionBuilder::new("my-client-id", "https://server.example.com")
            .build(&key)
            .unwrap();

        assert_eq!(assertion.assertion_type, ClientAssertion::TYPE);
        assert!(!assertion.assertion.expose_secret().is_empty());

        // JWT must have 3 parts
        let parts: Vec<&str> = assertion.assertion.expose_secret().split('.').collect();
        assert_eq!(parts.len(), 3);
    }

    #[test]
    fn test_client_assertion_header() {
        let key = ClientKey::generate().unwrap();
        let assertion = ClientAssertionBuilder::new("my-client-id", "https://server.example.com")
            .build(&key)
            .unwrap();

        let header = decode_jwt_header(assertion.assertion.expose_secret());
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["typ"], "JWT");
        assert_eq!(header["kid"], key.kid());
    }

    #[test]
    fn test_client_assertion_claims() {
        let key = ClientKey::generate().unwrap();
        let assertion = ClientAssertionBuilder::new("my-client-id", "https://server.example.com")
            .build(&key)
            .unwrap();

        let claims = decode_jwt_payload(assertion.assertion.expose_secret());
        assert_eq!(claims["iss"], "my-client-id");
        assert_eq!(claims["sub"], "my-client-id");
        assert_eq!(claims["aud"], "https://server.example.com");
        assert!(claims.get("jti").is_some(), "must have jti");
        assert!(claims.get("iat").is_some(), "must have iat");
        assert!(claims.get("exp").is_some(), "must have exp");

        // exp must be roughly iat + 60
        let iat = claims["iat"].as_i64().unwrap();
        let exp = claims["exp"].as_i64().unwrap();
        assert_eq!(exp - iat, 60, "assertion must expire in 60 seconds");
    }

    #[test]
    fn test_client_assertion_type_constant() {
        assert_eq!(
            ClientAssertion::TYPE,
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        );
    }

    #[test]
    fn test_client_assertion_jti_is_unique() {
        let key = ClientKey::generate().unwrap();

        let a1 = ClientAssertionBuilder::new("client", "https://example.com")
            .build(&key)
            .unwrap();
        let a2 = ClientAssertionBuilder::new("client", "https://example.com")
            .build(&key)
            .unwrap();

        let claims1 = decode_jwt_payload(a1.assertion.expose_secret());
        let claims2 = decode_jwt_payload(a2.assertion.expose_secret());

        assert_ne!(
            claims1["jti"], claims2["jti"],
            "each assertion must have a unique jti"
        );
    }

    // FAPI 2.0 Section 5.3.3.1: "if using private_key_jwt, shall use the authorization server's
    // issuer identifier value (as defined in [RFC8414]) in the aud claim in client
    // authentication assertions."
    #[test]
    fn test_client_assertion_audience_is_issuer_url() {
        // FAPI 2.0 Security Profile §5.3.3.1 item 5, on clients: "if using
        // private_key_jwt, shall use the authorization server's issuer
        // identifier value (as defined in [RFC8414]) in the aud claim in
        // client authentication assertions. The issuer identifier value shall
        // be sent as a string not as an item in an array." This prevents
        // regression where the CLI was sending aud=token_endpoint_url, which
        // FAPI servers reject.
        let key = ClientKey::generate().unwrap();
        let issuer = "https://auth.example.com";
        let assertion = ClientAssertionBuilder::new("client-1", issuer)
            .build(&key)
            .unwrap();

        let claims = decode_jwt_payload(assertion.assertion.expose_secret());
        assert!(
            claims["aud"].is_string(),
            "audience must be a single string, not an array: {}",
            claims["aud"]
        );
        assert_eq!(
            claims["aud"].as_str().unwrap(),
            issuer,
            "audience must be the issuer URL without any path suffix"
        );
        assert!(
            !claims["aud"].as_str().unwrap().contains("/oauth/token"),
            "audience must not contain /oauth/token endpoint path"
        );
    }
}
