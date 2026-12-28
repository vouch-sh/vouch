// SPDX-License-Identifier: Apache-2.0 OR MIT
//! macOS Secure Enclave storage for the FAPI 2.0 client key.
//!
//! The Enclave generates the key and never releases it: this process holds a
//! reference and asks for signatures. The reference is in the Data Protection
//! keychain, in the access group of the signed app, so another program of the
//! same user cannot load it. Both need the entitlements and provisioning
//! profile of a release build; everywhere else these calls fail with
//! `errSecMissingEntitlement`.

use core_foundation::base::CFOptionFlags;
use security_framework::access_control::{ProtectionMode, SecAccessControl};
use security_framework::item::{
    ItemClass, ItemSearchOptions, KeyClass, Location, Reference, SearchResult,
};
use security_framework::key::{Algorithm, GenerateKeyOptions, KeyType, SecKey, Token};

use crate::fapi::error::FapiError;
use crate::fapi::key::ClientKey;

/// The app's own keychain access group, from
/// `packaging/macos/vouch.entitlements`.
const ACCESS_GROUP: &str = "V62ZX68ELA.sh.vouch.cli";

/// Keychain label of the ES256 key. It names the algorithm, so a key for
/// another one gets its own item.
const LABEL_ES256: &str = "Vouch client key (ES256)";

/// `kSecAccessControlPrivateKeyUsage`: the key may sign, without asking the
/// user each time.
const PRIVATE_KEY_USAGE: CFOptionFlags = 1 << 30;

/// `errSecItemNotFound`.
const ITEM_NOT_FOUND: i32 = -25300;

/// Load the client key, or create it if this Mac has none.
///
/// # Errors
///
/// Returns [`FapiError::KeychainAccess`] or [`FapiError::KeyGeneration`]. There
/// is no software fallback: a key outside the Enclave could be copied.
pub(super) fn load_or_create() -> Result<ClientKey, FapiError> {
    if let Some(key) = load()? {
        return Ok(key);
    }
    let key = create()?;
    tracing::debug!("Created Secure Enclave client key: kid={}", key.kid());
    Ok(key)
}

/// Load the client key; `None` if this Mac has none.
///
/// # Errors
///
/// Returns [`FapiError::KeychainAccess`] if the keychain refuses the lookup.
pub(super) fn load() -> Result<Option<ClientKey>, FapiError> {
    let found = ItemSearchOptions::new()
        .class(ItemClass::key())
        .key_class(KeyClass::private())
        .label(LABEL_ES256)
        .access_group(ACCESS_GROUP)
        .ignore_legacy_keychains()
        .load_refs(true)
        .search();
    let items = match found {
        Ok(items) => items,
        Err(e) if e.code() == ITEM_NOT_FOUND => return Ok(None),
        Err(e) => return Err(FapiError::KeychainAccess(e.to_string())),
    };
    for item in items {
        if let SearchResult::Ref(Reference::Key(key)) = item {
            return client_key(key).map(Some);
        }
    }
    Ok(None)
}

fn create() -> Result<ClientKey, FapiError> {
    // After first unlock, not only while unlocked: `credential_process` and SSH
    // sessions ask for signatures while the screen is locked.
    let access = SecAccessControl::create_with_protection(
        Some(ProtectionMode::AccessibleAfterFirstUnlockThisDeviceOnly),
        PRIVATE_KEY_USAGE,
    )
    .map_err(|e| FapiError::KeyGeneration(e.to_string()))?;

    let mut options = GenerateKeyOptions::default();
    options
        .set_key_type(KeyType::ec_sec_prime_random())
        .set_size_in_bits(256)
        .set_label(LABEL_ES256)
        .set_token(Token::SecureEnclave)
        .set_location(Location::DataProtectionKeychain)
        .set_access_control(access);
    let key = SecKey::new(&options).map_err(|e| FapiError::KeyGeneration(e.to_string()))?;
    client_key(key)
}

fn client_key(key: SecKey) -> Result<ClientKey, FapiError> {
    let public_point = key
        .public_key()
        .and_then(|public| public.external_representation())
        .ok_or_else(|| {
            FapiError::KeychainAccess("Secure Enclave key has no public key".to_string())
        })?
        .to_vec();
    ClientKey::from_secure_enclave(key, public_point)
}

/// Sign `data` with ES256, in the `r || s` form JWS uses.
pub(in crate::fapi) fn sign(key: &SecKey, data: &[u8]) -> Result<Vec<u8>, FapiError> {
    let der = key
        .create_signature(Algorithm::ECDSASignatureMessageX962SHA256, data)
        .map_err(|e| FapiError::JwtSigning(e.to_string()))?;
    der_to_fixed(&der)
}

/// Convert Security.framework's DER signature to `r || s`, each 32 bytes.
fn der_to_fixed(der: &[u8]) -> Result<Vec<u8>, FapiError> {
    p256::ecdsa::Signature::from_der(der)
        .map(|signature| signature.to_bytes().to_vec())
        .map_err(|e| FapiError::JwtSigning(format!("DER signature: {e}")))
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    reason = "test code: panic on assertion failure is acceptable"
)]
mod tests {
    use super::*;

    /// `value` as a 32-byte big-endian integer.
    fn padded(value: &[u8]) -> Vec<u8> {
        let mut out = vec![0; 32_usize.saturating_sub(value.len())];
        out.extend_from_slice(value);
        out
    }

    fn der(r: &[u8], s: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        for int in [r, s] {
            body.push(0x02);
            body.push(u8::try_from(int.len()).unwrap());
            body.extend_from_slice(int);
        }
        let mut out = vec![0x30, u8::try_from(body.len()).unwrap()];
        out.extend(body);
        out
    }

    // RFC 7518 §3.4: "The octet sequence representations MUST NOT be shortened
    // to omit any leading zero octets contained in the values."
    #[test]
    fn short_integers_are_padded_to_32_bytes() {
        let fixed = der_to_fixed(&der(&[0x01], &[0x12, 0x34])).unwrap();
        assert_eq!(fixed, [padded(&[0x01]), padded(&[0x12, 0x34])].concat());
    }

    /// DER prefixes an integer whose top bit is set with a zero octet, which
    /// is not part of the value.
    #[test]
    fn high_bit_integers_lose_the_der_sign_octet() {
        let mut high = vec![0x80];
        high.extend([0x11; 31]);
        let signed = [vec![0x00], high.clone()].concat();
        let fixed = der_to_fixed(&der(&signed, &signed)).unwrap();
        assert_eq!(fixed, [high.clone(), high].concat());
    }

    #[test]
    fn malformed_der_is_refused() {
        for bad in [&[][..], &[0x30, 0x00], &[0x04, 0x01, 0x00], &[0xff; 70]] {
            assert!(matches!(der_to_fixed(bad), Err(FapiError::JwtSigning(_))));
        }
    }

    /// This test binary has no entitlements, like a release build whose bundle
    /// or profile is broken. It must fail, not fall back to a software key.
    #[test]
    fn without_entitlements_no_key_is_returned() {
        assert!(load_or_create().is_err());
        assert!(create().is_err());
    }
}
