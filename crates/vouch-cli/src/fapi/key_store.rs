// SPDX-License-Identifier: Apache-2.0 OR MIT
//! OS keychain storage for the FAPI 2.0 client key.
//!
//! Uses the [`keyring_core`] crate with a platform-native credential store
//! (registered via [`init_default_store`] at startup) to store and retrieve
//! the [`ClientKeyFile`] JSON:
//!
//! - **macOS**: Security framework (Keychain); development builds only
//! - **Linux**: Secret Service (GNOME Keyring / KDE Wallet) or `keyutils`
//!
//! All functions return [`FapiError::KeychainAccess`] on failure, allowing
//! callers to fall back to file-based storage (e.g., in CI/headless environments).
//!
//! A macOS release build uses none of this: its key is in the Secure Enclave
//! (`macos`), with no fallback. Nor does any Windows build: its key is in the
//! TPM (`windows`), with no fallback. Windows opens Credential Manager only to
//! remove the software key that earlier versions kept there.

#[cfg(target_os = "macos")]
pub(super) mod macos;
#[cfg(target_os = "windows")]
pub(super) mod windows;

use super::error::FapiError;
use super::key::ClientKey;
#[cfg(not(target_os = "windows"))]
use super::key::ClientKeyFile;
use crate::tr;
#[cfg(target_os = "macos")]
use vouch_agent::code_signature;
use vouch_common::paths;

/// Keyring service name for vouch credentials.
///
/// Stable format: the Playwright test harness reads the CLI's session from
/// outside this repo using these two names; a test pins them.
const SERVICE: &str = "vouch";
/// Keyring account name for the FAPI client key.
const ACCOUNT: &str = "client_key";

/// Register the platform-native credential store as keyring-core's default.
///
/// Must be called once at process startup before any [`keyring_core::Entry`]
/// is created. Failure is non-fatal: callers fall back to file-based storage
/// in [`load_or_create_client_key`].
///
/// # Errors
///
/// Returns [`FapiError::KeychainAccess`] if the platform store cannot be
/// instantiated.
pub fn init_default_store() -> Result<(), FapiError> {
    #[cfg(target_os = "macos")]
    let store = apple_native_keyring_store::keychain::Store::new()
        .map_err(|e| FapiError::KeychainAccess(e.to_string()))?;
    #[cfg(target_os = "windows")]
    let store = windows_native_keyring_store::Store::new()
        .map_err(|e| FapiError::KeychainAccess(e.to_string()))?;
    #[cfg(target_os = "linux")]
    let store = linux_keyutils_keyring_store::Store::new()
        .map_err(|e| FapiError::KeychainAccess(e.to_string()))?;

    keyring_core::set_default_store(store);
    Ok(())
}

/// Load a [`ClientKeyFile`] from the OS keychain.
///
/// Returns `Ok(Some(key_file))` if the entry exists and is valid JSON,
/// `Ok(None)` if the entry does not exist, or `Err` on other failures.
///
/// # Errors
///
/// Returns [`FapiError::KeychainAccess`] if the keychain cannot be accessed.
/// Returns [`FapiError::Serialization`] if the stored value is not valid JSON.
#[cfg(not(target_os = "windows"))]
pub fn load_from_keychain() -> Result<Option<ClientKeyFile>, FapiError> {
    let entry = keyring_core::Entry::new(SERVICE, ACCOUNT)
        .map_err(|e| FapiError::KeychainAccess(e.to_string()))?;

    match entry.get_password() {
        Ok(json) => {
            let key_file: ClientKeyFile = serde_json::from_str(&json)?;
            Ok(Some(key_file))
        }
        Err(keyring_core::Error::NoEntry) => Ok(None),
        Err(e) => Err(FapiError::KeychainAccess(e.to_string())),
    }
}

/// Save a [`ClientKeyFile`] to the OS keychain.
///
/// # Errors
///
/// Returns [`FapiError::KeychainAccess`] if the keychain cannot be accessed.
/// Returns [`FapiError::Serialization`] if the key file cannot be serialized.
#[cfg(not(target_os = "windows"))]
pub fn save_to_keychain(key_file: &ClientKeyFile) -> Result<(), FapiError> {
    let json = serde_json::to_string(key_file)?;

    let entry = keyring_core::Entry::new(SERVICE, ACCOUNT)
        .map_err(|e| FapiError::KeychainAccess(e.to_string()))?;

    entry
        .set_password(&json)
        .map_err(|e| FapiError::KeychainAccess(e.to_string()))
}

/// Load the [`ClientKey`] (read-only).
///
/// A macOS release build looks only in the Secure Enclave. Other builds check,
/// in order:
/// 1. OS keychain (preferred — encrypted at rest)
/// 2. `$XDG_DATA_HOME/vouch/client_key.json` (fallback)
///
/// Returns `None` if no key is found. Never generates a new key — that
/// happens only in the enroll/login flows via [`load_or_create_client_key`].
/// This is intentionally non-fatal: resource requests fall back to `Bearer`
/// auth when no key is available.
#[cfg(not(target_os = "windows"))]
pub fn load_client_key() -> Option<ClientKey> {
    #[cfg(target_os = "macos")]
    if code_signature::self_is_release_build(code_signature::VOUCH_CLI) {
        return macos::load()
            .inspect_err(|e| tracing::warn!("Cannot load the Secure Enclave client key: {e}"))
            .ok()
            .flatten();
    }

    // 1. Try the OS keychain first.
    match load_from_keychain() {
        Ok(Some(key_file)) => match ClientKey::from_key_file(&key_file) {
            Ok(key) => {
                tracing::debug!("Loaded FAPI key from keychain: kid={}", key.kid());
                return Some(key);
            }
            Err(e) => {
                tracing::warn!("Keychain has FAPI key but it failed to parse: {e}");
            }
        },
        Ok(None) => {
            tracing::debug!("No FAPI key in keychain");
        }
        Err(e) => {
            tracing::warn!("Cannot access keychain for FAPI key: {e}");
        }
    }

    // 2. Fall back to disk.
    let key_path = paths::client_key_file()?;

    if !key_path.exists() {
        tracing::debug!("No FAPI key on disk at {}", key_path.display());
        return None;
    }

    match ClientKey::load(&key_path) {
        Ok(key) => {
            tracing::debug!("Loaded FAPI key from disk: kid={}", key.kid());
            Some(key)
        }
        Err(e) => {
            tracing::warn!("FAPI key exists on disk but failed to load: {e}");
            eprintln!(
                "Warning: existing FAPI key at {} could not be loaded.",
                key_path.display()
            );
            None
        }
    }
}

/// Load the [`ClientKey`] from the TPM (read-only).
///
/// Returns `None` if no key is found or the TPM cannot be used. Never generates
/// a new key — that happens only in the enroll/login flows via
/// [`load_or_create_client_key`].
#[cfg(target_os = "windows")]
pub fn load_client_key() -> Option<ClientKey> {
    let key = windows::load()
        .inspect_err(|e| tracing::warn!("Cannot load the TPM client key: {e}"))
        .ok()?;
    match &key {
        Some(key) => tracing::debug!("Loaded TPM client key: kid={}", key.kid()),
        None => tracing::debug!("No client key in the TPM"),
    }
    key
}

/// Load the FAPI client key, or generate a new one.
///
/// A macOS release build uses only the Secure Enclave and fails without it.
/// Other builds check, in order:
/// 1. OS keychain (preferred — encrypted at rest)
/// 2. `$XDG_DATA_HOME/vouch/client_key.json` (fallback — migrated to keychain if possible)
/// 3. Generate new key → save to keychain (or file if keychain unavailable)
///
/// If the key is found on disk but not in the keychain, it is migrated to the
/// keychain and the file is removed. If the keychain is unavailable (CI, headless),
/// file storage is used as a fallback.
///
/// # Errors
///
/// Returns an error if the key cannot be loaded, generated, or saved.
#[cfg(not(target_os = "windows"))]
pub fn load_or_create_client_key() -> anyhow::Result<ClientKey> {
    use anyhow::Context;

    #[cfg(target_os = "macos")]
    if code_signature::self_is_release_build(code_signature::VOUCH_CLI) {
        return macos::load_or_create().context(tr!("err-failed-generate-fapi-client-key"));
    }

    // 1. Try existing key (keychain → disk, read-only).
    if let Some(key) = load_client_key() {
        // If the key was loaded from disk (file still exists), migrate to keychain.
        // Verify the write by reading back — some platforms claim success but
        // don't actually persist the entry.
        if let Some(key_path) = paths::client_key_file()
            && key_path.exists()
            && let Ok(key_file) = key.to_key_file()
            && save_to_keychain(&key_file).is_ok()
            && load_from_keychain().is_ok_and(|v| v.is_some())
        {
            tracing::debug!("Migrated client key to keychain");
            if let Err(e) = std::fs::remove_file(&key_path) {
                tracing::debug!("Could not remove old key file: {e}");
            }
        }
        return Ok(key);
    }

    let key_path = paths::client_key_file().context(tr!("err-cannot-determine-data-directory"))?;

    // 2. Generate a new key.
    let key = ClientKey::generate().context(tr!("err-failed-generate-fapi-client-key"))?;
    tracing::debug!("Generated new FAPI client key: kid={}", key.kid());

    // Save to keychain first, verify it persisted, fall back to disk.
    // Some platforms (notably macOS with unsigned debug builds) report
    // success on write but the entry doesn't actually persist.
    if let Ok(key_file) = key.to_key_file()
        && save_to_keychain(&key_file).is_ok()
        && load_from_keychain().is_ok_and(|v| v.is_some())
    {
        tracing::debug!("Saved new client key to keychain");
        return Ok(key);
    }

    // Keychain unavailable or unreliable — save to disk.
    tracing::debug!("Keychain unreliable, saving client key to disk");
    key.save(&key_path)
        .context(tr!("err-failed-save-fapi-client-key-disk"))?;
    tracing::debug!("Saved new client key to disk");

    Ok(key)
}

/// Load the FAPI client key from the TPM, or create one there.
///
/// Removes the software key that earlier versions stored.
///
/// # Errors
///
/// Returns an error if this PC has no usable TPM. There is no fallback.
#[cfg(target_os = "windows")]
pub fn load_or_create_client_key() -> anyhow::Result<ClientKey> {
    use anyhow::Context;

    let key = windows::load_or_create().context(tr!("err-tpm-client-key"))?;
    remove_software_key();
    Ok(key)
}

/// Remove the software key from Credential Manager and from disk. A failure is
/// only logged: the key no longer belongs to a registered client, and the next
/// login tries again.
#[cfg(target_os = "windows")]
fn remove_software_key() {
    match keyring_core::Entry::new(SERVICE, ACCOUNT).and_then(|entry| entry.delete_credential()) {
        Ok(()) => tracing::debug!("Removed the software client key from Credential Manager"),
        Err(keyring_core::Error::NoEntry) => {}
        Err(e) => tracing::warn!("Cannot remove the software client key: {e}"),
    }
    let Some(path) = paths::client_key_file() else {
        return;
    };
    match std::fs::remove_file(&path) {
        Ok(()) => tracing::debug!("Removed the software client key at {}", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!("Cannot remove {}: {e}", path.display()),
    }
}

#[cfg(test)]
mod tests {
    /// External readers look the key up under these names.
    #[test]
    fn test_keychain_item_names_are_stable() {
        assert_eq!(super::SERVICE, "vouch");
        assert_eq!(super::ACCOUNT, "client_key");
    }
}
