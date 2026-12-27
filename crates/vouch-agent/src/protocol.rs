// SPDX-License-Identifier: Apache-2.0 OR MIT
//! JSON-RPC 2.0 protocol types for agent IPC.

use jiff::Timestamp;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use tracing::warn;

/// JSON-RPC protocol version.
pub const JSONRPC_VERSION: &str = "2.0";

/// Supported JSON-RPC methods for agent IPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    Ping,
    GetSession,
    StoreSession,
    ClearSession,
    GetToken,
    StoreSshCredentials,
    ClearSshCredentials,
    HasSshCredentials,
    CacheCredential,
    GetCachedCredential,
    ClearCredentialCache,
}

/// JSON-RPC 2.0 request.
#[derive(Debug, Serialize, Deserialize)]
pub struct Request {
    /// JSON-RPC version (always "2.0").
    pub jsonrpc: String,
    /// Request ID.
    pub id: u64,
    /// Method name.
    pub method: Method,
    /// Method parameters (optional).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<serde_json::Value>,
}

/// JSON-RPC 2.0 response.
#[derive(Debug, Serialize, Deserialize)]
pub struct Response {
    /// JSON-RPC version (always "2.0").
    pub jsonrpc: String,
    /// Request ID (matches request).
    pub id: u64,
    /// Result (if successful).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    /// Error (if failed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl Response {
    /// Create a successful response.
    ///
    /// # Errors
    ///
    /// Returns `serde_json::Error` if the result cannot be serialized.
    pub fn success<T: Serialize>(id: u64, result: T) -> Result<Self, serde_json::Error> {
        let result = serde_json::to_value(result)?;
        Ok(Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            result: Some(result),
            error: None,
        })
    }

    /// Create an error response.
    pub fn error(id: u64, code: i32, message: &str) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            result: None,
            error: Some(RpcError {
                code,
                message: message.to_string(),
                data: None,
            }),
        }
    }

    /// Create a "not authenticated" error response.
    pub fn not_authenticated(id: u64) -> Self {
        Self::error(id, NOT_AUTHENTICATED, "not authenticated")
    }

    /// Create an "invalid params" error response.
    pub fn invalid_params(id: u64, detail: &str) -> Self {
        Self::error(id, INVALID_PARAMS, &format!("invalid params: {detail}"))
    }

    /// Create a "cache miss" error response (no cached credential found).
    pub fn cache_miss(id: u64) -> Self {
        Self::error(id, CACHE_MISS, "cache miss")
    }

    /// Create a "method not found" error response.
    pub fn method_not_found(id: u64) -> Self {
        Self::error(id, METHOD_NOT_FOUND, "method not found")
    }
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Serialize, Deserialize)]
pub struct RpcError {
    /// Error code.
    pub code: i32,
    /// Error message.
    pub message: String,
    /// Additional error data (optional).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

// Standard JSON-RPC 2.0 error codes
pub const PARSE_ERROR: i32 = -32700;
pub const METHOD_NOT_FOUND: i32 = -32601;
pub const INVALID_PARAMS: i32 = -32602;
pub const INTERNAL_ERROR: i32 = -32603;

// Application-specific error codes (starting at -32000)
pub const NOT_AUTHENTICATED: i32 = -32000;
pub const SESSION_EXPIRED: i32 = -32001;
pub const CACHE_MISS: i32 = -32002;

/// Whether a stored session may replace the one the agent holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreMode {
    /// Replace any session: a login or enroll that just completed.
    #[default]
    Replace,
    /// Store only while the agent holds no live session: a session handed
    /// back from the config file, which must not overwrite a login that
    /// finished while it was being checked with the server.
    IfNoLiveSession,
}

/// Parameters for `store_session` method.
#[derive(Serialize, Deserialize)]
pub struct StoreSessionParams {
    /// JWT token (redacted in Debug output via `SecretString`).
    #[serde(serialize_with = "vouch_common::serialize_secret_string")]
    pub token: SecretString,
    /// User's email.
    pub user_email: String,
    /// ISO 8601 expiration timestamp.
    pub expires_at: String,
    /// Server URL for credential refresh (optional).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
    /// Whether to replace a live session. Absent means `Replace`, what a
    /// client that predates the field expects.
    #[serde(default)]
    pub mode: StoreMode,
}

impl std::fmt::Debug for StoreSessionParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreSessionParams")
            .field("token", &"[REDACTED]")
            .field("user_email", &self.user_email)
            .field("expires_at", &self.expires_at)
            .field("server_url", &self.server_url)
            .field("mode", &self.mode)
            .finish()
    }
}

/// Parameters for `store_ssh_credentials` method.
#[derive(Debug, Serialize, Deserialize)]
pub struct StoreSshCredentialsParams {
    /// Path to SSH private key.
    pub key_path: String,
    /// Path to SSH certificate.
    pub cert_path: String,
    /// Session expiration timestamp (ISO 8601).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_expires_at: Option<String>,
    /// Server URL the CLI obtained the certificate from.
    ///
    /// Accepted for wire compatibility and not used: the agent pairs a
    /// certificate only with the server URL of the session it was stored
    /// with, never one supplied beside it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
}

/// Parameters for `cache_credential` method.
#[derive(Serialize, Deserialize)]
pub struct CacheCredentialParams {
    /// Credential type (e.g., "aws", "github").
    pub credential_type: String,
    /// Credential data (service-specific JSON fields).
    pub data: serde_json::Value,
    /// When the credential expires (ISO 8601).
    pub expires_at: String,
}

impl std::fmt::Debug for CacheCredentialParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheCredentialParams")
            .field("credential_type", &self.credential_type)
            .field("data", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Parameters for `get_cached_credential` method.
#[derive(Debug, Serialize, Deserialize)]
pub struct GetCachedCredentialParams {
    /// Credential type to retrieve (e.g., "aws", "github").
    pub credential_type: String,
}

/// Serializable session info for IPC responses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionInfo {
    /// User's email address.
    pub user_email: String,
    /// ISO 8601 expiration timestamp.
    pub expires_at: String,
    /// ISO 8601 authentication timestamp.
    pub authenticated_at: String,
    /// Seconds until expiration.
    pub expires_in_seconds: u64,
    /// Server URL the session is connected to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
}

/// Cached credential for non-SSH services (AWS, GitHub, etc.).
///
/// Credential data is stored as a [`SecretString`] containing JSON, which is
/// automatically zeroized when dropped. This prevents sensitive material
/// (e.g. AWS secret keys, GitHub tokens) from lingering in process memory
/// after the credential expires or is evicted.
#[derive(Clone, Serialize, Deserialize)]
#[serde(from = "CachedCredentialWire", into = "CachedCredentialWire")]
pub struct CachedCredential {
    /// Credential data as JSON string, zeroized on drop.
    data: SecretString,
    /// When the credential expires.
    expires_at: Timestamp,
    /// When the credential was cached.
    cached_at: Timestamp,
}

/// Wire format for [`CachedCredential`] used in JSON-RPC serialization.
#[derive(Serialize, Deserialize)]
struct CachedCredentialWire {
    data: serde_json::Value,
    expires_at: String,
    cached_at: String,
}

impl From<CachedCredentialWire> for CachedCredential {
    fn from(wire: CachedCredentialWire) -> Self {
        let expires_at = wire.expires_at.parse().unwrap_or_else(|e| {
            warn!(
                "invalid expires_at timestamp '{}': {e}; treating as expired",
                wire.expires_at
            );
            Timestamp::UNIX_EPOCH
        });
        let cached_at = wire.cached_at.parse().unwrap_or_else(|e| {
            warn!(
                "invalid cached_at timestamp '{}': {e}; defaulting to epoch",
                wire.cached_at
            );
            Timestamp::UNIX_EPOCH
        });
        Self {
            data: SecretString::from(wire.data.to_string()),
            expires_at,
            cached_at,
        }
    }
}

impl From<CachedCredential> for CachedCredentialWire {
    fn from(cred: CachedCredential) -> Self {
        let data =
            serde_json::from_str(cred.data.expose_secret()).unwrap_or(serde_json::Value::Null);
        Self {
            data,
            expires_at: cred.expires_at.to_string(),
            cached_at: cred.cached_at.to_string(),
        }
    }
}

impl std::fmt::Debug for CachedCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedCredential")
            .field("data", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("cached_at", &self.cached_at)
            .finish()
    }
}

impl CachedCredential {
    /// Create a new cached credential from a JSON value.
    #[expect(
        clippy::disallowed_methods,
        reason = "the agent has no request clock; this reads local wall time"
    )]
    pub fn new(data: serde_json::Value, expires_at: Timestamp) -> Self {
        Self {
            data: SecretString::from(data.to_string()),
            expires_at,
            cached_at: Timestamp::now(),
        }
    }

    /// Access the credential data as a JSON Value.
    ///
    /// Returns `Value::Null` if the stored JSON is somehow invalid (should not
    /// happen under normal operation since we always store valid JSON).
    pub fn data(&self) -> serde_json::Value {
        serde_json::from_str(self.data.expose_secret()).unwrap_or(serde_json::Value::Null)
    }

    /// Get the expiration timestamp.
    pub fn expires_at(&self) -> Timestamp {
        self.expires_at
    }

    /// Check if this cached credential is still valid (not expired).
    #[expect(
        clippy::disallowed_methods,
        reason = "the agent has no request clock; this reads local wall time"
    )]
    pub fn is_valid(&self) -> bool {
        Timestamp::now() < self.expires_at
    }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "test code: panic on assertion failure is acceptable"
)]
mod tests {
    use super::*;

    #[test]
    fn test_response_success() {
        let resp = Response::success(1, "pong").unwrap();

        assert_eq!(resp.jsonrpc, "2.0");
        assert_eq!(resp.id, 1);
        assert!(resp.result.is_some());
        assert!(resp.error.is_none());
        assert_eq!(resp.result.as_ref().and_then(|v| v.as_str()), Some("pong"));
    }

    #[test]
    fn test_response_error() {
        let resp = Response::error(1, NOT_AUTHENTICATED, "Not authenticated");

        assert_eq!(resp.jsonrpc, "2.0");
        assert_eq!(resp.id, 1);
        assert!(resp.result.is_none());
        assert!(resp.error.is_some());

        let err = resp.error.as_ref().expect("error should exist");
        assert_eq!(err.code, NOT_AUTHENTICATED);
        assert_eq!(err.message, "Not authenticated");
    }

    #[test]
    fn test_request_serialization() {
        let req = Request {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id: 42,
            method: Method::GetSession,
            params: None,
        };
        let json = serde_json::to_string(&req).expect("serialization should succeed");

        assert!(json.contains("\"jsonrpc\":\"2.0\""));
        assert!(json.contains("\"id\":42"));
        assert!(json.contains("\"method\":\"get_session\""));
    }

    #[test]
    fn test_method_serde_roundtrip() {
        // Verify all variants serialize to snake_case and roundtrip correctly
        let methods = [
            (Method::Ping, "\"ping\""),
            (Method::GetSession, "\"get_session\""),
            (Method::StoreSession, "\"store_session\""),
            (Method::ClearSession, "\"clear_session\""),
            (Method::GetToken, "\"get_token\""),
            (Method::StoreSshCredentials, "\"store_ssh_credentials\""),
            (Method::ClearSshCredentials, "\"clear_ssh_credentials\""),
            (Method::HasSshCredentials, "\"has_ssh_credentials\""),
            (Method::CacheCredential, "\"cache_credential\""),
            (Method::GetCachedCredential, "\"get_cached_credential\""),
            (Method::ClearCredentialCache, "\"clear_credential_cache\""),
        ];
        for (method, expected_json) in methods {
            let json = serde_json::to_string(&method).expect("serialize");
            assert_eq!(json, expected_json, "serialization mismatch for {method:?}");
            let back: Method = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, method, "roundtrip mismatch for {method:?}");
        }
    }

    #[test]
    fn test_response_deserialization() {
        let json = r#"{"jsonrpc":"2.0","id":1,"result":"pong"}"#;
        let resp: Response = serde_json::from_str(json).expect("deserialization should succeed");

        assert_eq!(resp.id, 1);
        assert_eq!(resp.result.as_ref().and_then(|v| v.as_str()), Some("pong"));
        assert!(resp.error.is_none());
    }

    #[test]
    fn test_error_codes() {
        // Verify standard JSON-RPC error codes
        assert_eq!(PARSE_ERROR, -32700);
        assert_eq!(METHOD_NOT_FOUND, -32601);
        assert_eq!(INVALID_PARAMS, -32602);
        assert_eq!(INTERNAL_ERROR, -32603);

        // Verify application-specific error codes
        assert_eq!(NOT_AUTHENTICATED, -32000);
        assert_eq!(SESSION_EXPIRED, -32001);
        assert_eq!(CACHE_MISS, -32002);
    }
}
