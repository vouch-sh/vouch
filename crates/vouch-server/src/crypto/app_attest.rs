// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Apple App Attest: verifies that a genuine, unmodified `vouch` build made an
//! attestation.
//!
//! Follows Apple's "Verify the attestation" steps
//! (<https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server>),
//! and requires the macOS key policy that page gives and the Developer ID
//! validation category.
//!
//! One step has nothing to check. Apple says to verify the
//! `apple_bundle_version_01` extension, but the attestation of a real `vouch`
//! build in the tests does not carry it.

use super::attestation_chain::{AttestationChainError, validate_path};
use super::oid;
use aws_lc_rs::digest::{SHA256, digest};
use ciborium::Value;
use const_oid::ObjectIdentifier;
use der::asn1::{Any, OctetString};
use der::{Decode, DecodePem, Tag, TagNumber};
use jiff::Timestamp;
use serde::Deserialize;
use std::sync::LazyLock;
use thiserror::Error;
use x509_cert::Certificate;

/// Apple App Attestation Root CA.
/// Source: <https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem>
/// SHA-256: 1C:B9:82:3B:A2:8B:A6:AD:2D:33:A0:06:94:1D:E2:AE:
///          4F:51:3E:F1:D4:E8:31:B9:F7:E0:FA:7B:62:42:C9:32
const ROOT_CA_PEM: &str = include_str!("../../root_certs/apple-app-attestation-root-ca.pem");

/// The `vouch` CLI's App ID: Vouch's Apple team, then the bundle identifier.
pub(crate) const APP_ID: &str = "V62ZX68ELA.sh.vouch.cli";

/// `fmt` of an App Attest attestation object.
const FORMAT: &str = "apple-appattest";

/// The AAGUID of the production App Attest environment.
pub(crate) const AAGUID: &[u8; 16] = b"appattest\0\0\0\0\0\0\0";

/// The key policy of a key attested on a Mac running with System Integrity
/// Protection and Full Security. Apple: "Attested keys on macOS should only be
/// trusted for this exact hash value". Base64 of these bytes is
/// `MEAMAjExMDowCQwCb2uhAwEB/zAJDAJvYaEDAQH/MAsMBG9kZWyhAwEB/zAVDARvc2duoAYMBHJzZWMwBaYDAgEB`.
pub(crate) const MACOS_KEY_POLICY: &[u8] = b"\x30\x40\x0c\x0211\
    \x30\x3a\
    \x30\x09\x0c\x02ok\xa1\x03\x01\x01\xff\
    \x30\x09\x0c\x02oa\xa1\x03\x01\x01\xff\
    \x30\x0b\x0c\x04odel\xa1\x03\x01\x01\xff\
    \x30\x15\x0c\x04osgn\xa0\x06\x0c\x04rsec\x30\x05\xa6\x03\x02\x01\x01";

/// The authenticator data extension naming how the app was signed.
pub(crate) const VALIDATION_CATEGORY: &str = "apple_validation_category_01";

/// [`VALIDATION_CATEGORY`] of a build signed with a Developer ID, as a
/// little-endian 32-bit integer.
pub(crate) const DEVELOPER_ID: [u8; 4] = 6_u32.to_le_bytes();

/// Why an attestation was refused.
#[derive(Debug, Error)]
pub(crate) enum AppAttestError {
    /// The object does not have the App Attest structure.
    #[error("malformed attestation: {0}")]
    Malformed(&'static str),
    /// Apple did not issue the certificate.
    #[error(transparent)]
    Chain(#[from] AttestationChainError),
    /// The attestation was made for another challenge or client key.
    #[error("attestation does not match the challenge and client key")]
    Nonce,
    /// The Mac does not enforce System Integrity Protection and Full Security.
    #[error("the Mac must have System Integrity Protection and Full Security enabled")]
    KeyPolicy,
    /// Another app made the attestation.
    #[error("attestation is from a different app")]
    AppId,
    /// The attested key was used before.
    #[error("attested key has already been used")]
    Counter,
    /// The attestation is from Apple's development environment.
    #[error("attestation is not from the production environment")]
    Environment,
    /// The credential is not the key in the certificate.
    #[error("credential ID does not match the attested key")]
    CredentialId,
    /// The app is not signed with a Developer ID.
    #[error("the app is not a Developer ID build")]
    ValidationCategory,
}

/// The certificate authorities whose attestations are accepted.
#[derive(Debug, Clone)]
pub(crate) struct AppAttestTrust {
    roots: Vec<Certificate>,
}

impl Default for AppAttestTrust {
    /// Apple's root.
    fn default() -> Self {
        Self {
            roots: vec![APPLE_ROOT.clone()],
        }
    }
}

#[expect(
    clippy::expect_used,
    reason = "embedded PEM is a build-time constant; .expect surfaces invalid build"
)]
static APPLE_ROOT: LazyLock<Certificate> = LazyLock::new(|| {
    Certificate::from_pem(ROOT_CA_PEM).expect("embedded Apple App Attest root is invalid")
});

#[derive(Deserialize)]
struct AttestationObject {
    fmt: String,
    #[serde(rename = "attStmt")]
    att_stmt: AttestationStatement,
    #[serde(rename = "authData")]
    auth_data: Value,
}

#[derive(Deserialize)]
struct AttestationStatement {
    x5c: Vec<Value>,
}

impl AppAttestTrust {
    /// Trust `root` instead of Apple.
    #[cfg(any(test, feature = "test-utils"))]
    pub(crate) fn for_test(root: Certificate) -> Self {
        Self { roots: vec![root] }
    }

    /// Verify that a genuine Developer ID build of `vouch` attested to
    /// `client_data_hash`. Certificates are judged at `now`.
    ///
    /// # Errors
    ///
    /// Returns the first check the attestation fails.
    pub(crate) fn verify(
        &self,
        object: &[u8],
        client_data_hash: &[u8; 32],
        now: Timestamp,
    ) -> Result<(), AppAttestError> {
        let object: AttestationObject = ciborium::from_reader(object)
            .map_err(|_| AppAttestError::Malformed("not an attestation object"))?;
        if object.fmt != FORMAT {
            return Err(AppAttestError::Malformed("fmt is not apple-appattest"));
        }
        let mut certs = Vec::with_capacity(object.att_stmt.x5c.len());
        for cert in &object.att_stmt.x5c {
            let der = cert
                .as_bytes()
                .ok_or(AppAttestError::Malformed("x5c member is not a byte string"))?;
            certs.push(
                Certificate::from_der(der)
                    .map_err(|e| AttestationChainError::CertParse(e.to_string()))?,
            );
        }
        let auth_data = object
            .auth_data
            .as_bytes()
            .ok_or(AppAttestError::Malformed("authData is not a byte string"))?;

        validate_path(&certs, &self.roots, now)?;
        let leaf = certs.first().ok_or(AttestationChainError::EmptyChain)?;

        let mut signed = auth_data.clone();
        signed.extend_from_slice(client_data_hash);
        let nonce = tagged_octets(leaf, oid::extension::APPLE_ATTEST_NONCE, TagNumber(1))?;
        if nonce.as_bytes() != digest(&SHA256, &signed).as_ref() {
            return Err(AppAttestError::Nonce);
        }

        let policy = tagged_octets(leaf, oid::extension::APPLE_ATTEST_KEY_POLICY, TagNumber(3));
        if policy.map_err(|_| AppAttestError::KeyPolicy)?.as_bytes() != MACOS_KEY_POLICY {
            return Err(AppAttestError::KeyPolicy);
        }

        let attested_key = leaf
            .tbs_certificate()
            .subject_public_key_info()
            .subject_public_key
            .raw_bytes();
        check_auth_data(auth_data, attested_key)
    }
}

/// The OCTET STRING under context tag `number` in the SEQUENCE that is the
/// value of `cert`'s extension `id`.
fn tagged_octets(
    cert: &Certificate,
    id: ObjectIdentifier,
    number: TagNumber,
) -> Result<OctetString, AppAttestError> {
    let malformed = || AppAttestError::Malformed("certificate extension");
    let extensions = cert.tbs_certificate().extensions().ok_or_else(malformed)?;
    let mut matching = extensions.iter().filter(|ext| ext.extn_id == id);
    let (Some(extension), None) = (matching.next(), matching.next()) else {
        return Err(malformed());
    };
    let members = Vec::<Any>::from_der(extension.extn_value.as_bytes()).map_err(|_| malformed())?;
    let wanted = Tag::ContextSpecific {
        constructed: true,
        number,
    };
    let member = members
        .iter()
        .find(|member| der::Tagged::tag(*member) == wanted)
        .ok_or_else(malformed)?;
    OctetString::from_der(member.value()).map_err(|_| malformed())
}

/// Check the authenticator data (WebAuthn Level 2 Section 6.1): made by
/// [`APP_ID`], with the never-used `attested_key`, in a Developer ID build.
fn check_auth_data(auth_data: &[u8], attested_key: &[u8]) -> Result<(), AppAttestError> {
    let truncated = AppAttestError::Malformed("authenticator data is truncated");
    let Some((rp_id_hash, rest)) = auth_data.split_first_chunk::<32>() else {
        return Err(truncated);
    };
    let Some((_flags, rest)) = rest.split_first() else {
        return Err(truncated);
    };
    let Some((counter, rest)) = rest.split_first_chunk::<4>() else {
        return Err(truncated);
    };
    let Some((aaguid, rest)) = rest.split_first_chunk::<16>() else {
        return Err(truncated);
    };
    let Some((id_len, rest)) = rest.split_first_chunk::<2>() else {
        return Err(truncated);
    };
    let Some((credential_id, mut rest)) =
        rest.split_at_checked(usize::from(u16::from_be_bytes(*id_len)))
    else {
        return Err(truncated);
    };

    if rp_id_hash != digest(&SHA256, APP_ID.as_bytes()).as_ref() {
        return Err(AppAttestError::AppId);
    }
    if counter != &[0; 4] {
        return Err(AppAttestError::Counter);
    }
    if aaguid != AAGUID {
        return Err(AppAttestError::Environment);
    }
    if credential_id != digest(&SHA256, attested_key).as_ref() {
        return Err(AppAttestError::CredentialId);
    }

    let _credential_public_key: Value = ciborium::from_reader(&mut rest)
        .map_err(|_| AppAttestError::Malformed("credential public key"))?;
    let extensions: Value =
        ciborium::from_reader(&mut rest).map_err(|_| AppAttestError::ValidationCategory)?;
    let category = extensions
        .as_map()
        .into_iter()
        .flatten()
        .find(|(name, _)| name.as_text() == Some(VALIDATION_CATEGORY))
        .and_then(|(_, category)| category.as_bytes());
    if category.is_none_or(|category| category.as_slice() != DEVELOPER_ID) {
        return Err(AppAttestError::ValidationCategory);
    }
    Ok(())
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::disallowed_methods,
    reason = "test code: panics are failures, and the test CA issues certificates from the real clock"
)]
mod tests;
