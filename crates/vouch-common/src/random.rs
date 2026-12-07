// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Random bytes and keys from the aws-lc-rs system RNG.
//!
//! The server, CLI, and agent all draw randomness here, so the workspace has
//! one RNG and an RNG failure is an error the caller handles rather than a
//! panic.
//!
//! Every helper returns its bytes in [`Zeroizing`], so the buffer is wiped on
//! drop without each caller having to decide whether its value is secret. The
//! wipe covers that buffer only: a copy the caller makes (an encoded string,
//! a `to_vec()`) is the caller's to protect.

use aws_lc_rs::error::Unspecified;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use secrecy::SecretString;
use ssh_key::PrivateKey;
use ssh_key::private::Ed25519Keypair;
use zeroize::Zeroizing;

/// Generate `len` cryptographically secure random bytes.
///
/// # Errors
///
/// Returns an error if the system RNG fails.
pub fn random_bytes(len: usize) -> Result<Zeroizing<Vec<u8>>, Unspecified> {
    let mut bytes = Zeroizing::new(vec![0u8; len]);
    aws_lc_rs::rand::fill(bytes.as_mut_slice())?;
    Ok(bytes)
}

/// Generate a fixed-size array of cryptographically secure random bytes.
///
/// # Errors
///
/// Returns an error if the system RNG fails.
pub fn random_array<const N: usize>() -> Result<Zeroizing<[u8; N]>, Unspecified> {
    let mut bytes = Zeroizing::new([0u8; N]);
    aws_lc_rs::rand::fill(bytes.as_mut_slice())?;
    Ok(bytes)
}

/// Generate a bearer secret: `prefix` followed by `len` random bytes encoded
/// as unpadded base64url.
///
/// The random bytes and the string they are encoded into are both wiped, so
/// the only copy left is the one inside the returned [`SecretString`].
///
/// # Errors
///
/// Returns an error if the system RNG fails.
pub fn random_token(prefix: &str, len: usize) -> Result<SecretString, Unspecified> {
    let bytes = random_bytes(len)?;
    let mut token = Zeroizing::new(String::from(prefix));
    URL_SAFE_NO_PAD.encode_string(bytes.as_slice(), &mut token);
    Ok(SecretString::from(token.as_str()))
}

/// Generate an Ed25519 SSH private key.
///
/// ssh-key's own `PrivateKey::random` takes a `rand_core` RNG, whose OS-backed
/// source panics when the OS RNG fails. The seed is drawn here instead and
/// zeroized once the key is built.
///
/// # Errors
///
/// Returns an error if the system RNG fails.
pub fn generate_ed25519_ssh_key() -> Result<PrivateKey, Unspecified> {
    let seed = random_array::<32>()?;
    Ok(PrivateKey::from(Ed25519Keypair::from_seed(&seed)))
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    reason = "test code: panic on assertion failure is acceptable"
)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;
    use ssh_key::{Algorithm, LineEnding};

    #[test]
    fn random_bytes_has_requested_length() {
        assert_eq!(random_bytes(0).unwrap().len(), 0);
        assert_eq!(random_bytes(48).unwrap().len(), 48);
    }

    #[test]
    fn random_arrays_differ() {
        let a = random_array::<32>().unwrap();
        let b = random_array::<32>().unwrap();
        assert_ne!(*a, *b);
        assert_ne!(*a, [0u8; 32]);
    }

    #[test]
    fn random_token_is_prefix_plus_unpadded_base64url() {
        let token = random_token("vouch_", 32).unwrap();
        let suffix = token.expose_secret().strip_prefix("vouch_").unwrap();
        // 32 bytes encode to 43 unpadded base64url characters.
        assert_eq!(suffix.len(), 43);
        assert!(
            suffix
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        );
        let other = random_token("vouch_", 32).unwrap();
        assert_ne!(token.expose_secret(), other.expose_secret());
    }

    #[test]
    fn generated_ssh_keys_are_distinct_ed25519() {
        let a = generate_ed25519_ssh_key().unwrap();
        let b = generate_ed25519_ssh_key().unwrap();
        assert_eq!(a.algorithm(), Algorithm::Ed25519);
        assert_ne!(a.public_key().key_data(), b.public_key().key_data());
    }

    #[test]
    fn generated_ssh_key_round_trips_through_openssh() {
        let key = generate_ed25519_ssh_key().unwrap();
        let pem = key.to_openssh(LineEnding::LF).unwrap();
        let parsed = PrivateKey::from_openssh(pem.as_str()).unwrap();
        assert_eq!(parsed.public_key().key_data(), key.public_key().key_data());
    }
}
