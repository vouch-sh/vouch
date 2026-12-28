// SPDX-License-Identifier: Apache-2.0 OR MIT
//! How a CLI proves, when it registers its client key, that it is a genuine
//! `vouch` build.
//!
//! The exchange rides on RFC 7591 registration. The CLI registers with
//! `vouch_os`; a server that wants proof answers with
//! [`AttestationRequired`], and the CLI registers again with
//! `vouch_attestation`. RFC 7591 Section 2: "The authorization server MUST
//! ignore any client metadata sent by the client that it does not understand".
//! Section 3.2.2 says the same of a client reading an error response: "Other members MAY also be included and, if they are not
//! understood, they MUST be ignored."

use aws_lc_rs::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};

use crate::encoding::Base64Url;
use crate::fido2_types::{AttestationObject, StateToken};

/// The `error` value of an [`AttestationRequired`] response.
pub const ERROR_ATTESTATION_REQUIRED: &str = "vouch_attestation_required";

/// The `vouch_attestation` member of a registration request.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "format")]
pub enum ClientAttestation {
    /// Apple App Attest, from a build signed with Vouch's Developer ID.
    #[serde(rename = "apple-appattest")]
    AppleAppAttest {
        /// The challenge the server issued.
        challenge: StateToken,
        /// The attestation object Apple returned for [`client_data_hash`].
        object: AttestationObject<Base64Url>,
    },
    /// The build cannot attest: it is not signed with Vouch's Developer ID.
    #[serde(rename = "none")]
    Unavailable,
}

/// The registration error that asks for a [`ClientAttestation`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationRequired {
    /// [`ERROR_ATTESTATION_REQUIRED`].
    pub error: String,
    /// Text for the client developer.
    pub error_description: String,
    /// The challenge to attest over. It is accepted once.
    pub vouch_attestation_challenge: StateToken,
}

/// What an attestation signs: the server's challenge and the RFC 7638
/// thumbprint of the client key being registered. Covering the key means the
/// attestation cannot be used to register a different one.
///
/// The thumbprint has a fixed length, so the two cannot run into each other.
#[must_use]
pub fn client_data_hash(challenge: &StateToken, jwk_thumbprint: &str) -> [u8; 32] {
    let mut context = Context::new(&SHA256);
    context.update(challenge.as_str().as_bytes());
    context.update(jwk_thumbprint.as_bytes());
    let mut hash = [0; 32];
    hash.copy_from_slice(context.finish().as_ref());
    hash
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    reason = "test code: panic on assertion failure is acceptable"
)]
mod tests {
    use super::*;

    #[test]
    fn wire_format_is_stable() {
        let none = serde_json::to_value(ClientAttestation::Unavailable).unwrap();
        assert_eq!(none, serde_json::json!({ "format": "none" }));

        let json = serde_json::json!({
            "format": "apple-appattest", "challenge": "abc", "object": "AQID"
        });
        let parsed: ClientAttestation = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), json);
    }

    #[test]
    fn unknown_formats_and_empty_objects_are_refused() {
        for json in [
            serde_json::json!({ "format": "android-key" }),
            serde_json::json!({ "format": "apple-appattest", "challenge": "abc" }),
            serde_json::json!({ "format": "apple-appattest", "challenge": "abc", "object": "" }),
        ] {
            assert!(serde_json::from_value::<ClientAttestation>(json).is_err());
        }
    }

    #[test]
    fn hash_covers_the_challenge_and_the_key() {
        let hash =
            |challenge: &str, jkt| client_data_hash(&StateToken::from(challenge.to_string()), jkt);
        let expected = aws_lc_rs::digest::digest(&SHA256, b"challengethumbprint");
        assert_eq!(hash("challenge", "thumbprint"), expected.as_ref());
        assert_ne!(hash("challenge", "thumbprint"), hash("other", "thumbprint"));
        assert_ne!(hash("challenge", "thumbprint"), hash("challenge", "other"));
    }
}
