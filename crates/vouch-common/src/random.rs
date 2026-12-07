// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Random bytes and keys from the aws-lc-rs system RNG.
//!
//! The server, CLI, and agent all draw randomness here, so the workspace has
//! one RNG and an RNG failure is an error the caller handles rather than a
//! panic.

use aws_lc_rs::error::Unspecified;
use ssh_key::PrivateKey;
use ssh_key::private::Ed25519Keypair;
use zeroize::Zeroizing;

/// Generate `len` cryptographically secure random bytes.
///
/// # Errors
///
/// Returns an error if the system RNG fails.
pub fn random_bytes(len: usize) -> Result<Vec<u8>, Unspecified> {
    let mut bytes = vec![0u8; len];
    aws_lc_rs::rand::fill(&mut bytes)?;
    Ok(bytes)
}

/// Generate a fixed-size array of cryptographically secure random bytes.
///
/// # Errors
///
/// Returns an error if the system RNG fails.
pub fn random_array<const N: usize>() -> Result<[u8; N], Unspecified> {
    let mut bytes = [0u8; N];
    aws_lc_rs::rand::fill(&mut bytes)?;
    Ok(bytes)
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
    let mut seed = Zeroizing::new([0u8; 32]);
    aws_lc_rs::rand::fill(seed.as_mut())?;
    Ok(PrivateKey::from(Ed25519Keypair::from_seed(&seed)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_key::Algorithm;

    #[test]
    fn random_bytes_has_requested_length() {
        assert_eq!(random_bytes(0).map(|b| b.len()), Ok(0));
        assert_eq!(random_bytes(48).map(|b| b.len()), Ok(48));
    }

    #[test]
    fn random_arrays_differ() {
        let a: [u8; 32] = random_array().unwrap_or_default();
        let b: [u8; 32] = random_array().unwrap_or_default();
        assert_ne!(a, b);
        assert_ne!(a, [0u8; 32]);
    }

    #[test]
    fn generated_ssh_keys_are_distinct_ed25519() {
        let (Ok(a), Ok(b)) = (generate_ed25519_ssh_key(), generate_ed25519_ssh_key()) else {
            return assert!(false, "system RNG failed");
        };
        assert_eq!(a.algorithm(), Algorithm::Ed25519);
        assert_ne!(a.public_key().key_data(), b.public_key().key_data());
    }

    #[test]
    fn generated_ssh_key_round_trips_through_openssh() {
        let Ok(key) = generate_ed25519_ssh_key() else {
            return assert!(false, "system RNG failed");
        };
        let Ok(pem) = key.to_openssh(ssh_key::LineEnding::LF) else {
            return assert!(false, "key did not serialize");
        };
        let parsed = PrivateKey::from_openssh(pem.as_str());
        assert_eq!(
            parsed.map(|k| k.public_key().key_data().clone()).ok(),
            Some(key.public_key().key_data().clone())
        );
    }
}
