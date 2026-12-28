// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Windows TPM storage for the FAPI 2.0 client key.
//!
//! The key belongs to the Microsoft Platform Crypto Provider, which creates it
//! in the TPM and never releases it: this process holds a handle and asks for
//! signatures. Unlike the Secure Enclave this needs no signed build, but any
//! program of the same user can open the key by name and ask too.

use aws_lc_rs::digest::{SHA256, digest};
use windows::Win32::Foundation::{NTE_BAD_KEYSET, NTE_EXISTS};
use windows::Win32::Security::Cryptography::{
    BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDSA_PUBLIC_P256_MAGIC, CERT_KEY_SPEC,
    MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_ECDSA_P256_ALGORITHM, NCRYPT_EXPORT_POLICY_PROPERTY,
    NCRYPT_FLAGS, NCRYPT_KEY_HANDLE, NCRYPT_OVERWRITE_KEY_FLAG, NCRYPT_PROV_HANDLE,
    NCRYPT_SILENT_FLAG, NCryptCreatePersistedKey, NCryptExportKey, NCryptFinalizeKey,
    NCryptOpenKey, NCryptOpenStorageProvider, NCryptSetProperty, NCryptSignHash,
};
use windows::core::{Owned, PCWSTR, Result as WindowsResult, w};

use crate::fapi::error::FapiError;
use crate::fapi::key::ClientKey;

/// The client key. Its name includes the algorithm, so a key for another one
/// gets its own entry.
const CLIENT_KEY: StoredKey = StoredKey {
    provider: MS_PLATFORM_CRYPTO_PROVIDER,
    name: w!("Vouch client key (ES256)"),
};

/// Not one of the legacy CryptoAPI key types.
const NO_LEGACY_KEY_SPEC: CERT_KEY_SPEC = CERT_KEY_SPEC(0);

/// Export policy that allows no export of the private key.
const NO_EXPORT: [u8; 4] = [0; 4];

/// Size of a P-256 coordinate, and of each half of an ES256 signature.
const COORDINATE_LEN: usize = 32;

/// Load the client key, or create it if this PC has no usable one.
///
/// # Errors
///
/// Returns [`FapiError::KeyGeneration`] or [`FapiError::KeychainAccess`],
/// including when the PC has no usable TPM. There is no software fallback: a
/// key outside the TPM could be copied.
pub(super) fn load_or_create() -> Result<ClientKey, FapiError> {
    CLIENT_KEY.load_or_create()
}

/// Load the client key; `None` if this PC has none.
///
/// # Errors
///
/// Returns [`FapiError::KeychainAccess`] if the TPM or its key store fails.
pub(super) fn load() -> Result<Option<ClientKey>, FapiError> {
    CLIENT_KEY.load()
}

/// An open key.
pub(in crate::fapi) struct TpmKey {
    key: Owned<NCRYPT_KEY_HANDLE>,
    /// Kept open while `key` is in use; fields drop in this order.
    _provider: Owned<NCRYPT_PROV_HANDLE>,
}

impl TpmKey {
    /// Sign `data` with ES256, in the `r || s` form JWS uses.
    #[expect(
        unsafe_code,
        reason = "CNG call into a caller-owned buffer; safety documented inline"
    )]
    pub(in crate::fapi) fn sign(&self, data: &[u8]) -> Result<Vec<u8>, FapiError> {
        let hash = digest(&SHA256, data);
        let mut signature = vec![0_u8; COORDINATE_LEN.saturating_mul(2)];
        let mut written = 0_u32;
        // SAFETY: the handle is open for the life of `self`; the hash and the
        // signature are live slices whose lengths the binding passes on, and
        // `written` is a live `u32`.
        unsafe {
            NCryptSignHash(
                *self.key,
                None,
                hash.as_ref(),
                Some(&mut signature),
                &raw mut written,
                NCRYPT_SILENT_FLAG,
            )
        }
        .map_err(|e| FapiError::JwtSigning(e.to_string()))?;
        if usize::try_from(written) != Ok(signature.len()) {
            return Err(FapiError::JwtSigning(format!(
                "expected a {}-byte signature, got {written}",
                signature.len()
            )));
        }
        Ok(signature)
    }

    /// The public key as an uncompressed point.
    #[expect(
        unsafe_code,
        reason = "CNG call into a caller-owned buffer; safety documented inline"
    )]
    fn public_point(&self) -> Result<Vec<u8>, FapiError> {
        // A P-256 blob is 72 bytes; `written` tells if it was not.
        let mut blob = [0_u8; 128];
        let mut written = 0_u32;
        // SAFETY: the handle is open for the life of `self`; `blob` is a live
        // slice whose length the binding passes on, and `written` a live `u32`.
        unsafe {
            NCryptExportKey(
                *self.key,
                None,
                BCRYPT_ECCPUBLIC_BLOB,
                None,
                Some(&mut blob),
                &raw mut written,
                NCRYPT_SILENT_FLAG,
            )
        }
        .map_err(|e| FapiError::KeychainAccess(e.to_string()))?;
        usize::try_from(written)
            .ok()
            .and_then(|len| blob.get(..len))
            .and_then(point_from_blob)
            .ok_or_else(|| FapiError::InvalidKeyFormat("not a P-256 ECCPUBLICBLOB".to_string()))
    }
}

/// Convert a `BCRYPT_ECCKEY_BLOB` to an uncompressed point: the header is a
/// magic number and the coordinate length, and X and Y follow.
fn point_from_blob(blob: &[u8]) -> Option<Vec<u8>> {
    let (magic, rest) = blob.split_first_chunk::<4>()?;
    let (len, coordinates) = rest.split_first_chunk::<4>()?;
    let is_p256 = u32::from_le_bytes(*magic) == BCRYPT_ECDSA_PUBLIC_P256_MAGIC
        && usize::try_from(u32::from_le_bytes(*len)) == Ok(COORDINATE_LEN)
        && coordinates.len() == COORDINATE_LEN.saturating_mul(2);
    is_p256.then(|| [&[0x04], coordinates].concat())
}

/// A named key of the current user in a CNG key storage provider.
struct StoredKey {
    provider: PCWSTR,
    name: PCWSTR,
}

impl StoredKey {
    fn load_or_create(&self) -> Result<ClientKey, FapiError> {
        if let Some(key) = self.load_usable() {
            return Ok(key);
        }
        let created = match self.create(NCRYPT_FLAGS(0)) {
            Err(e) if e.code() == NTE_EXISTS => {
                // Either another `vouch` just created it, or the stored key no
                // longer works: clearing or replacing the TPM leaves its entry.
                if let Some(key) = self.load_usable() {
                    return Ok(key);
                }
                tracing::warn!("The stored client key no longer works; replacing it");
                self.create(NCRYPT_OVERWRITE_KEY_FLAG)
            }
            result => result,
        };
        created.map_err(|e| FapiError::KeyGeneration(e.to_string()))?;
        // By name, so that processes creating the key at once use the same one.
        let key = self.load()?.ok_or_else(|| {
            FapiError::KeychainAccess("the new client key was not stored".to_string())
        })?;
        tracing::debug!("Created TPM client key: kid={}", key.kid());
        Ok(key)
    }

    /// Load the key if it exists and can sign.
    fn load_usable(&self) -> Option<ClientKey> {
        self.load()
            .and_then(|key| {
                if let Some(key) = &key {
                    key.sign_raw(&[])?;
                }
                Ok(key)
            })
            .inspect_err(|e| tracing::debug!("Cannot use the stored client key: {e}"))
            .ok()
            .flatten()
    }

    fn load(&self) -> Result<Option<ClientKey>, FapiError> {
        let key = match self.open() {
            Ok(key) => key,
            Err(e) if e.code() == NTE_BAD_KEYSET => return Ok(None),
            Err(e) => return Err(FapiError::KeychainAccess(e.to_string())),
        };
        let public_point = key.public_point()?;
        ClientKey::from_tpm(key, public_point).map(Some)
    }

    #[expect(
        unsafe_code,
        reason = "CNG call that fills a caller-owned handle; safety documented inline"
    )]
    fn open(&self) -> WindowsResult<TpmKey> {
        let provider = self.open_provider()?;
        let mut handle = NCRYPT_KEY_HANDLE::default();
        // SAFETY: the provider is open, `handle` is live, and the name is a
        // static NUL-terminated string.
        unsafe {
            NCryptOpenKey(
                *provider,
                &raw mut handle,
                self.name,
                NO_LEGACY_KEY_SPEC,
                NCRYPT_SILENT_FLAG,
            )
        }?;
        Ok(TpmKey {
            // SAFETY: the call succeeded, so the handle is open and only ours.
            key: unsafe { Owned::new(handle) },
            _provider: provider,
        })
    }

    /// Create and store the key. Fails with `NTE_EXISTS` if the name is taken,
    /// unless `flags` has `NCRYPT_OVERWRITE_KEY_FLAG`.
    #[expect(
        unsafe_code,
        reason = "CNG calls on a handle this function owns; safety documented inline"
    )]
    fn create(&self, flags: NCRYPT_FLAGS) -> WindowsResult<()> {
        let provider = self.open_provider()?;
        let mut handle = NCRYPT_KEY_HANDLE::default();
        // SAFETY: the provider is open, `handle` is live, and both strings are
        // static and NUL-terminated.
        unsafe {
            NCryptCreatePersistedKey(
                *provider,
                &raw mut handle,
                NCRYPT_ECDSA_P256_ALGORITHM,
                self.name,
                NO_LEGACY_KEY_SPEC,
                flags,
            )
        }?;
        // SAFETY: the call succeeded, so the handle is open and only ours.
        let key = unsafe { Owned::new(handle) };
        // SAFETY: `key` is open, and the value is a live slice whose length the
        // binding passes on.
        unsafe {
            NCryptSetProperty(
                (*key).into(),
                NCRYPT_EXPORT_POLICY_PROPERTY,
                &NO_EXPORT,
                NCRYPT_SILENT_FLAG,
            )
        }?;
        // SAFETY: `key` is open and not yet finalized.
        unsafe { NCryptFinalizeKey(*key, NCRYPT_SILENT_FLAG) }
    }

    /// Fails with `NTE_DEVICE_NOT_READY` if the provider is the TPM's and the
    /// PC has none.
    #[expect(
        unsafe_code,
        reason = "CNG call that fills a caller-owned handle; safety documented inline"
    )]
    fn open_provider(&self) -> WindowsResult<Owned<NCRYPT_PROV_HANDLE>> {
        let mut handle = NCRYPT_PROV_HANDLE::default();
        // SAFETY: `handle` is live and the name is a static NUL-terminated
        // string.
        unsafe { NCryptOpenStorageProvider(&raw mut handle, self.provider, 0) }?;
        // SAFETY: the call succeeded, so the handle is open and only ours.
        Ok(unsafe { Owned::new(handle) })
    }
}

/// CI has no TPM, so these run the same calls against Windows' software
/// provider. Each test has its own key name.
#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    reason = "test code: panic on assertion failure is acceptable"
)]
mod tests {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use vouch_httpsig::algorithm::VerifyingAlgorithm;
    use vouch_httpsig::algorithm::ecdsa_p256::EcdsaP256Verifier;
    use windows::Win32::Security::Cryptography::{
        BCRYPT_ECCPRIVATE_BLOB, MS_KEY_STORAGE_PROVIDER, NCRYPT_ECDSA_P384_ALGORITHM,
        NCryptDeleteKey,
    };

    use super::*;

    /// A key in the software provider, deleted before and after the test.
    struct TestKey(StoredKey);

    impl TestKey {
        fn new(name: PCWSTR) -> Self {
            let key = Self(StoredKey {
                provider: MS_KEY_STORAGE_PROVIDER,
                name,
            });
            key.delete();
            key
        }

        #[expect(unsafe_code, reason = "deletes a key this test created")]
        fn delete(&self) {
            if let Ok(mut open) = self.0.open() {
                // Taken from its owner: `NCryptDeleteKey` releases the handle.
                let handle = std::mem::take(&mut *open.key);
                // SAFETY: the handle is open and not used again.
                unsafe { NCryptDeleteKey(handle, 0) }.unwrap();
            }
        }

        /// Store a key `vouch` cannot use, as a cleared TPM leaves behind.
        #[expect(unsafe_code, reason = "creates a key of another type")]
        fn store_unusable(&self) {
            let provider = self.0.open_provider().unwrap();
            let mut handle = NCRYPT_KEY_HANDLE::default();
            // SAFETY: the provider is open, `handle` is live, and the strings
            // are static and NUL-terminated.
            let key = unsafe {
                NCryptCreatePersistedKey(
                    *provider,
                    &raw mut handle,
                    NCRYPT_ECDSA_P384_ALGORITHM,
                    self.0.name,
                    NO_LEGACY_KEY_SPEC,
                    NCRYPT_FLAGS(0),
                )
                .unwrap();
                Owned::new(handle)
            };
            // SAFETY: `key` is open and not yet finalized.
            unsafe { NCryptFinalizeKey(*key, NCRYPT_SILENT_FLAG) }.unwrap();
        }
    }

    impl Drop for TestKey {
        fn drop(&mut self) {
            self.delete();
        }
    }

    fn blob(magic: u32, len: u32, coordinates: &[u8]) -> Vec<u8> {
        [&magic.to_le_bytes()[..], &len.to_le_bytes(), coordinates].concat()
    }

    #[test]
    fn missing_key_is_none() {
        let key = TestKey::new(w!("Vouch test: missing"));
        assert!(key.0.load().unwrap().is_none());
    }

    #[test]
    fn created_key_is_loaded_again() {
        let key = TestKey::new(w!("Vouch test: reload"));
        let created = key.0.load_or_create().unwrap();
        assert_eq!(key.0.load().unwrap().unwrap().kid(), created.kid());
        assert_eq!(key.0.load_or_create().unwrap().kid(), created.kid());
    }

    // RFC 7518 §3.4: "Concatenate the two octet sequences in the order R and
    // then S. [...] The resulting 64-octet sequence is the JWS Signature value."
    #[test]
    fn signature_verifies_with_the_public_key() {
        let key = TestKey::new(w!("Vouch test: sign"));
        let created = key.0.load_or_create().unwrap();
        let jwk = created.public_jwk().unwrap();
        let x = URL_SAFE_NO_PAD.decode(jwk.x).unwrap();
        let y = URL_SAFE_NO_PAD.decode(jwk.y).unwrap();
        let point = [&[0x04][..], &x, &y].concat();
        let verifier = EcdsaP256Verifier::new(&point);
        let signature = created.sign_raw(b"signed data").unwrap();
        verifier.verify(b"signed data", &signature).unwrap();
        assert!(verifier.verify(b"other data", &signature).is_err());
    }

    #[test]
    fn existing_key_is_not_overwritten() {
        let key = TestKey::new(w!("Vouch test: exists"));
        let created = key.0.load_or_create().unwrap();
        let again = key.0.create(NCRYPT_FLAGS(0)).unwrap_err();
        assert_eq!(again.code(), NTE_EXISTS);
        assert_eq!(key.0.load().unwrap().unwrap().kid(), created.kid());
    }

    #[test]
    fn unusable_key_is_replaced_at_login_only() {
        let key = TestKey::new(w!("Vouch test: unusable"));
        key.store_unusable();
        assert!(key.0.load().is_err());
        let replacement = key.0.load_or_create().unwrap();
        assert_eq!(key.0.load().unwrap().unwrap().kid(), replacement.kid());
    }

    #[test]
    #[expect(unsafe_code, reason = "tries to export the private key")]
    fn private_key_cannot_be_exported() {
        let key = TestKey::new(w!("Vouch test: export"));
        key.0.load_or_create().unwrap();
        let open = key.0.open().unwrap();
        let mut buf = [0_u8; 256];
        let mut written = 0_u32;
        // SAFETY: the handle is open, and `buf` and `written` are live.
        let exported = unsafe {
            NCryptExportKey(
                *open.key,
                None,
                BCRYPT_ECCPRIVATE_BLOB,
                None,
                Some(&mut buf),
                &raw mut written,
                NCRYPT_SILENT_FLAG,
            )
        };
        assert!(exported.is_err());
    }

    /// Stands in for a PC without a TPM, where the provider does not open.
    #[test]
    fn without_a_provider_no_key_is_returned() {
        let key = StoredKey {
            provider: w!("Vouch test: no such provider"),
            name: w!("Vouch test: no provider"),
        };
        assert!(matches!(key.load(), Err(FapiError::KeychainAccess(_))));
        assert!(matches!(
            key.load_or_create(),
            Err(FapiError::KeyGeneration(_))
        ));
    }

    #[test]
    fn p256_blob_becomes_an_uncompressed_point() {
        let coordinates = [[0x11; 32], [0x22; 32]].concat();
        let point = point_from_blob(&blob(BCRYPT_ECDSA_PUBLIC_P256_MAGIC, 32, &coordinates));
        assert_eq!(point.unwrap(), [&[0x04][..], &coordinates].concat());
    }

    #[test]
    fn other_blobs_are_refused() {
        let coordinates = [0x11; 64];
        for bad in [
            Vec::new(),
            vec![0; 7],
            blob(0, 32, &coordinates),
            blob(BCRYPT_ECDSA_PUBLIC_P256_MAGIC, 48, &coordinates),
            blob(BCRYPT_ECDSA_PUBLIC_P256_MAGIC, 32, &[0x11; 63]),
            blob(BCRYPT_ECDSA_PUBLIC_P256_MAGIC, 32, &[0x11; 65]),
        ] {
            assert!(point_from_blob(&bad).is_none());
        }
    }
}
