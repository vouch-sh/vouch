// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Shared types for vouch CLI and server.

// File replacement goes through `vouch_common::fs::atomic_write`, which keeps
// symlinks. `disallowed_methods` is configured in `.clippy.toml` and left at
// `allow` workspace-wide; this is where it is switched on.
#![warn(clippy::disallowed_methods)]

pub mod aaguid;
pub mod agent;
pub(crate) mod api;
pub mod aws;
pub mod client_attestation;
pub mod dns;
pub mod encoding;
pub mod env;
pub(crate) mod error;
pub mod fido2_types;
pub mod fixtures;
pub mod fs;
pub mod http;
pub mod jwk;
pub mod paths;
pub mod posture;
pub mod protocol;
pub mod random;
pub mod resource_label;
pub mod ssh_cert;
pub(crate) mod url;

#[cfg(test)]
mod api_tests;
#[cfg(test)]
mod encoding_tests;

pub use encoding::{Base64Url, Bounds, ConvertEncoding, Encoded, Encoding, Raw};
pub use fido2_types::{
    AttestationObject, AttestationObjectData, AuthData, AuthenticatorDataMarker, Challenge,
    ChallengeData, ClientDataJson, ClientDataJsonData, CoseKey, CoseKeyData, CredentialId,
    CredentialIdData, Signature, SignatureData, StateToken, UserHandle, UserHandleData,
};

pub use aaguid::{
    AaguidPolicy, extract_aaguid_from_auth_data, extract_public_key_from_auth_data, is_fips,
    is_yubikey_5, lookup_device_model,
};
pub use api::{
    AwsTokenResponse, BrowserLoginCompleteRequest, BrowserLoginCompleteResponse,
    BrowserLoginStartRequest, BrowserLoginStartResponse, BrowserRegisterCompleteRequest,
    BrowserRegisterStartResponse, CloudTokenResponse, DeleteKeyResponse, DeviceCodeRequest,
    DeviceCodeResponse, DeviceTokenRequest, DeviceTokenResponse, Fido2ChallengeResponse,
    GitHubAccountStatus, GitHubStatusResponse, GitHubTokenRequest, GitHubTokenResponse, KeyInfo,
    ListKeysResponse, OAuthError, RegisterCompleteRequest, RegisterCompleteResponse,
    RegisterStartRequest, RegisterStartResponse, RenameKeyRequest, RenameKeyResponse,
    SessionStatus, SshCaPublicKeyResponse, SshCertificateRequest, SshCertificateResponse,
    serialize_opt_secret_string, serialize_secret_string,
};
pub use error::ApiError;
pub use resource_label::{ResourceLabel, ResourceLabelError};
pub use ssh_cert::{ssh_cert_issued_to, ssh_cert_key_id};
pub use url::{
    ALLOW_INSECURE_ENV, UrlSecurity, allow_insecure_from_env, check_url_security, is_loopback_host,
    normalize_git_host, parse_allow_insecure, strip_default_https_port,
};

/// Session cookie name with `__Host-` prefix (RFC 6265bis).
///
/// The `__Host-` prefix provides browser-enforced guarantees:
/// - Cookie must be set with `Secure` flag
/// - Cookie must be set from a secure origin
/// - Cookie must not include a `Domain` attribute
/// - Cookie must have `Path=/`
pub const SESSION_COOKIE_NAME: &str = "__Host-vouch_session";

/// SSH certificate refresh/reissue threshold in seconds (1 hour).
///
/// Used by both the CLI (skip re-issuance if cert has more remaining)
/// and the agent (trigger background refresh when cert has less remaining).
pub const SSH_CERT_REFRESH_THRESHOLD_SECS: i64 = 60 * 60;
