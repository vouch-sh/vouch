// SPDX-License-Identifier: Apache-2.0 OR MIT
//! SSH Certificate Authority for signing user SSH certificates.
//!
//! This module provides functionality to:
//! - Generate and manage an Ed25519 CA keypair (Local variant)
//! - Sign using AWS KMS Ed25519 keys (Kms variant)
//! - Sign user SSH public keys as certificates
//! - Extract principals from user email addresses

use anyhow::{Context, Result, bail};
use ssh_key::{
    Algorithm, LineEnding, PrivateKey, PublicKey,
    certificate::{Builder, CertType},
    private::Ed25519Keypair,
};
use std::path::Path;
use vouch_common::random::random_array;

use super::kms_signer::KmsSignerEd25519;

/// Generate an Ed25519 SSH private key from an aws-lc-rs seed.
///
/// ssh-key's own `PrivateKey::random` takes a `rand_core` RNG, whose OS-backed
/// source panics when the OS RNG fails; here that failure is an error, and the
/// seed is wiped once the key is built.
fn generate_ed25519_ssh_key() -> Result<PrivateKey, aws_lc_rs::error::Unspecified> {
    Ok(PrivateKey::from(Ed25519Keypair::from_seed(
        &*random_array()?
    )))
}

/// A CA private key that has been checked to be Ed25519.
///
/// Vouch's SSH CA issues `ssh-ed25519` certificates only, and the KMS
/// variant is Ed25519 by construction. [`Ed25519CaKey::new`] is the sole
/// way to build one and rejects every other algorithm, so [`SshCa::Local`]
/// cannot be assembled around an RSA key: the wrong algorithm stops at load
/// with an operator-facing error instead of failing later or producing a
/// certificate the rest of the system does not expect.
pub(crate) struct Ed25519CaKey(Box<PrivateKey>);

impl Ed25519CaKey {
    /// Wrap `key`, rejecting any algorithm other than Ed25519.
    ///
    /// # Errors
    /// Returns an error naming the offending algorithm when `key` is not
    /// Ed25519.
    fn new(key: PrivateKey) -> Result<Self> {
        let algorithm = key.algorithm();
        if algorithm != Algorithm::Ed25519 {
            bail!(
                "SSH CA key must be Ed25519, but the supplied key is {}. \
                 Vouch issues ssh-ed25519 certificates only — regenerate the \
                 CA key with `ssh-keygen -t ed25519`.",
                algorithm.as_str()
            );
        }
        Ok(Self(Box::new(key)))
    }

    /// The CA public key.
    fn public_key(&self) -> &PublicKey {
        self.0.public_key()
    }
}

impl AsRef<PrivateKey> for Ed25519CaKey {
    fn as_ref(&self) -> &PrivateKey {
        &self.0
    }
}

/// SSH Certificate Authority.
///
/// Supports two modes:
/// - `Local`: Uses a local Ed25519 private key (file or PEM content)
/// - `Kms`: Uses an AWS KMS Ed25519 key via `kms:Sign`
pub(crate) enum SshCa {
    /// Local Ed25519 private key for signing certificates.
    Local {
        /// CA private key for signing certificates.
        private_key: Ed25519CaKey,
        /// Relying party ID (used in certificate key ID).
        rp_id: String,
    },
    /// AWS KMS Ed25519 key for signing certificates.
    Kms {
        /// KMS signer that calls `kms:Sign` for each operation.
        signer: KmsSignerEd25519,
        /// Relying party ID (used in certificate key ID).
        rp_id: String,
    },
}

impl SshCa {
    /// Load the SSH CA from PEM content directly.
    ///
    /// This is used when the key content is provided via environment variable
    /// rather than a file path. Supports both raw PEM and base64-encoded PEM.
    pub(crate) fn from_pem(pem_content: &str, rp_id: &str) -> Result<Self> {
        let pem =
            super::pem::decode_base64_pem(pem_content).context("Failed to decode SSH CA key")?;
        let private_key = PrivateKey::from_openssh(pem.trim())
            .map_err(|e| anyhow::anyhow!("Failed to parse SSH CA key from PEM: {e}"))?;
        let private_key = Ed25519CaKey::new(private_key)?;

        tracing::info!(
            "SSH CA loaded from PEM: {}",
            private_key
                .public_key()
                .to_openssh()
                .unwrap_or_else(|_| String::from("<unable to display>"))
        );

        Ok(Self::Local {
            private_key,
            rp_id: rp_id.to_string(),
        })
    }

    /// Create a KMS-backed SSH CA.
    ///
    /// Calls `kms:GetPublicKey` to fetch and cache the Ed25519 public key.
    pub(crate) async fn from_kms(
        kms_client: aws_sdk_kms::Client,
        key_id: String,
        rp_id: &str,
    ) -> Result<Self> {
        let signer = KmsSignerEd25519::new(kms_client, key_id).await?;
        Ok(Self::Kms {
            signer,
            rp_id: rp_id.to_string(),
        })
    }

    /// Load or create the SSH CA keypair.
    ///
    /// If the key file exists, it loads the private key.
    /// Otherwise, it generates a new Ed25519 keypair and saves it.
    pub(crate) fn load_or_create(key_path: &Path, rp_id: &str) -> Result<Self> {
        let private_key = if key_path.exists() {
            Self::load_private_key(key_path)?
        } else {
            Self::create_and_save_key(key_path, rp_id)?
        };

        Ok(Self::Local {
            private_key,
            rp_id: rp_id.to_string(),
        })
    }

    /// Load from PEM content if provided, otherwise load from file path.
    ///
    /// Priority: PEM content > file path > generate new key
    pub(crate) fn load(
        pem_content: Option<&str>,
        key_path: Option<&str>,
        rp_id: &str,
    ) -> Result<Option<Self>> {
        // First, check if PEM content is provided
        if let Some(pem) = pem_content
            && !pem.trim().is_empty()
        {
            return Ok(Some(Self::from_pem(pem, rp_id)?));
        }

        // Second, check if key path is provided
        if let Some(path) = key_path {
            if path.is_empty() {
                tracing::info!("SSH CA disabled (empty key path)");
                return Ok(None);
            }
            return Ok(Some(Self::load_or_create(Path::new(path), rp_id)?));
        }

        // No configuration provided
        Ok(None)
    }

    /// Load an existing private key from file.
    fn load_private_key(path: &Path) -> Result<Ed25519CaKey> {
        let key_data = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read SSH CA key from {}", path.display()))?;
        let key = PrivateKey::from_openssh(&key_data)
            .map_err(|e| anyhow::anyhow!("Failed to parse SSH CA key: {e}"))?;
        Ed25519CaKey::new(key).with_context(|| format!("SSH CA key at {}", path.display()))
    }

    /// Generate a new Ed25519 keypair and save it.
    fn create_and_save_key(path: &Path, rp_id: &str) -> Result<Ed25519CaKey> {
        tracing::info!("Generating new SSH CA keypair at {}", path.display());

        // Generate new Ed25519 keypair
        let private_key = generate_ed25519_ssh_key()
            .map_err(|_| anyhow::anyhow!("Failed to generate SSH CA key: system RNG failure"))?;

        // Create parent directory if needed
        if let Some(parent) = path.parent()
            && !parent.exists()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create directory {}", parent.display()))?;
        }

        // Save private key with comment
        let comment = format!("vouch-ca@{rp_id}");
        let key_data = private_key
            .to_openssh(LineEnding::LF)
            .map_err(|e| anyhow::anyhow!("Failed to serialize SSH CA key: {e}"))?;
        std::fs::write(path, key_data.as_bytes())
            .with_context(|| format!("Failed to write SSH CA key to {}", path.display()))?;

        // Set restrictive permissions on the key file (Unix only)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(path, perms)
                .with_context(|| format!("Failed to set permissions on {}", path.display()))?;
        }

        tracing::info!(
            "SSH CA keypair created: {}",
            private_key
                .public_key()
                .to_openssh()
                .unwrap_or_else(|_| String::from("<unable to display>"))
        );

        // Also save public key alongside private key for convenience
        let pub_path = path.with_added_extension("pub");
        let pub_key_str = format!(
            "{} {}\n",
            private_key
                .public_key()
                .to_openssh()
                .map_err(|e| anyhow::anyhow!("Failed to serialize CA public key: {e}"))?,
            comment
        );
        std::fs::write(&pub_path, pub_key_str)
            .with_context(|| format!("Failed to write CA public key to {}", pub_path.display()))?;

        Ed25519CaKey::new(private_key)
    }

    /// Get the CA public key in OpenSSH format.
    pub(crate) fn public_key(&self) -> Result<String> {
        match self {
            Self::Local { private_key, .. } => private_key
                .public_key()
                .to_openssh()
                .map_err(|e| anyhow::anyhow!("Failed to format CA public key: {e}")),
            Self::Kms { signer, .. } => signer
                .ssh_public_key()?
                .to_openssh()
                .map_err(|e| anyhow::anyhow!("Failed to format KMS CA public key: {e}")),
        }
    }

    /// Get the CA public key comment.
    #[must_use]
    pub(crate) fn public_key_comment(&self) -> String {
        let rp_id = match self {
            Self::Local { rp_id, .. } | Self::Kms { rp_id, .. } => rp_id,
        };
        format!("vouch-ca@{rp_id}")
    }

    /// Sign a user's public key and return an SSH certificate.
    ///
    /// # Arguments
    /// * `user_public_key` - The user's SSH public key in OpenSSH format
    /// * `user_email` - The user's email address (used for principals)
    /// * `valid_seconds` - How long the certificate should be valid (in seconds)
    ///
    /// # Returns
    /// The signed SSH certificate in OpenSSH format
    pub(crate) fn sign_certificate(
        &self,
        user_public_key: &str,
        user_email: &str,
        valid_seconds: u64,
    ) -> Result<SignedCertificate> {
        // Parse the user's public key
        let user_key = PublicKey::from_openssh(user_public_key)
            .map_err(|e| anyhow::anyhow!("Invalid SSH public key: {e}"))?;

        // Extract principals from email
        let principals = Self::extract_principals(user_email)?;
        if principals.is_empty() {
            bail!("Could not extract valid principals from email");
        }

        // Generate serial number: full 64 bits of randomness.
        // The certificate itself carries valid_after/valid_before, so
        // encoding a timestamp in the serial is unnecessary. Using 64
        // random bits makes collision probability negligible (~2^-64).
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let serial = random_array()
            .map(|bytes| u64::from_be_bytes(*bytes))
            .map_err(|_| anyhow::anyhow!("Failed to generate random serial bytes"))?;

        // Calculate validity period
        let valid_after = now;
        let valid_before = now.saturating_add(valid_seconds);

        // Create key ID (identifies the certificate)
        let rp_id = match self {
            Self::Local { rp_id, .. } | Self::Kms { rp_id, .. } => rp_id,
        };
        let key_id = vouch_common::ssh_cert_key_id(user_email, rp_id);

        // Build the certificate
        let nonce = random_array::<{ Builder::RECOMMENDED_NONCE_SIZE }>()
            .map_err(|_| anyhow::anyhow!("Failed to generate certificate nonce"))?;
        let mut builder = Builder::new(nonce.to_vec(), user_key, valid_after, valid_before)
            .map_err(|e| anyhow::anyhow!("Failed to create certificate builder: {e}"))?;

        builder
            .serial(serial)
            .map_err(|e| anyhow::anyhow!("Failed to set serial: {e}"))?;
        builder
            .key_id(&key_id)
            .map_err(|e| anyhow::anyhow!("Failed to set key ID: {e}"))?;
        builder
            .cert_type(CertType::User)
            .map_err(|e| anyhow::anyhow!("Failed to set cert type: {e}"))?;

        for principal in &principals {
            builder
                .valid_principal(principal)
                .map_err(|e| anyhow::anyhow!("Failed to add principal {principal}: {e}"))?;
        }

        // Add standard OpenSSH extensions for user certificates
        builder
            .extension("permit-X11-forwarding", "")
            .map_err(|e| anyhow::anyhow!("Failed to add extension: {e}"))?;
        builder
            .extension("permit-agent-forwarding", "")
            .map_err(|e| anyhow::anyhow!("Failed to add extension: {e}"))?;
        builder
            .extension("permit-port-forwarding", "")
            .map_err(|e| anyhow::anyhow!("Failed to add extension: {e}"))?;
        builder
            .extension("permit-pty", "")
            .map_err(|e| anyhow::anyhow!("Failed to add extension: {e}"))?;
        builder
            .extension("permit-user-rc", "")
            .map_err(|e| anyhow::anyhow!("Failed to add extension: {e}"))?;

        // Sign the certificate. Both variants produce ssh-ed25519
        // certificates: `Ed25519CaKey` constrains the local key, and the KMS
        // signer is Ed25519 by construction.
        let certificate = match self {
            Self::Local { private_key, .. } => builder
                .sign(private_key.as_ref())
                .map_err(|e| anyhow::anyhow!("Failed to sign certificate: {e}"))?,
            Self::Kms { signer, .. } => builder
                .sign(signer)
                .map_err(|e| anyhow::anyhow!("Failed to sign certificate via KMS: {e}"))?,
        };

        // Convert to OpenSSH format
        let cert_string = certificate
            .to_openssh()
            .map_err(|e| anyhow::anyhow!("Failed to serialize certificate: {e}"))?;

        Ok(SignedCertificate {
            certificate: cert_string,
            serial,
            principals,
            valid_for_seconds: valid_seconds,
        })
    }

    /// Extract principals (usernames) from an email address.
    ///
    /// Returns two principals:
    /// 1. The full email address (user@domain.com)
    /// 2. The username part (user)
    ///
    /// Folding stays local rather than using `crate::email::Email` — the
    /// crypto layer imports no other layer — and stays full-Unicode
    /// `to_lowercase`: SSH principals are matched by sshd against
    /// `AuthorizedPrincipals` entries, not against Vouch's ASCII-folded
    /// email index, so changing the fold would break issued certificates.
    fn extract_principals(email: &str) -> Result<Vec<String>> {
        let email = email.trim().to_lowercase();

        // Validate email format
        let at_pos = email
            .find('@')
            .ok_or_else(|| anyhow::anyhow!("Invalid email format: {email}"))?;
        if email.is_empty() || at_pos == 0 {
            bail!("Invalid email format: {email}");
        }

        let username = email
            .get(..at_pos)
            .ok_or_else(|| anyhow::anyhow!("Invalid email format: {email}"))?;

        // Return both the full email and the username as principals
        // This allows SSH hosts to accept either format
        Ok(vec![email.clone(), username.to_string()])
    }
}

/// A signed SSH certificate with metadata.
pub(crate) struct SignedCertificate {
    /// The certificate in OpenSSH format.
    pub certificate: String,
    /// Certificate serial number.
    pub serial: u64,
    /// Valid principals (usernames).
    pub principals: Vec<String>,
    /// Validity period in seconds.
    pub valid_for_seconds: u64,
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: panic on assertion failure is acceptable"
)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_principals_valid() {
        let principals = SshCa::extract_principals("john@example.com").unwrap();
        assert_eq!(principals.len(), 2);
        assert_eq!(principals.first(), Some(&"john@example.com".to_string()));
        assert_eq!(principals.get(1), Some(&"john".to_string()));
    }

    #[test]
    fn test_extract_principals_uppercase() {
        let principals = SshCa::extract_principals("John.Doe@Example.COM").unwrap();
        assert_eq!(principals.len(), 2);
        assert_eq!(
            principals.first(),
            Some(&"john.doe@example.com".to_string())
        );
        assert_eq!(principals.get(1), Some(&"john.doe".to_string()));
    }

    #[test]
    fn test_extract_principals_invalid() {
        assert!(SshCa::extract_principals("notanemail").is_err());
        assert!(SshCa::extract_principals("").is_err());
        assert!(SshCa::extract_principals("@domain.com").is_err());
    }

    #[test]
    fn test_serial_is_full_64bit_random() {
        let ca_key = generate_ed25519_ssh_key().unwrap();
        let ca = SshCa::Local {
            private_key: Ed25519CaKey::new(ca_key).unwrap(),
            rp_id: "test.example.com".to_string(),
        };

        let user_key = generate_ed25519_ssh_key().unwrap();
        let user_pub = user_key.public_key().to_openssh().unwrap();

        // Generate multiple certificates and verify serial uniqueness
        let mut serials = std::collections::HashSet::new();
        for _ in 0..50 {
            let signed = ca
                .sign_certificate(&user_pub, "serial-test@example.com", 3600)
                .unwrap();
            assert!(
                serials.insert(signed.serial),
                "Serial collision detected: {}",
                signed.serial
            );
        }

        // With 64-bit random serials, the probability of all 50 fitting
        // in the lower 32 bits is astronomically small (~2^-1600).
        let has_high_bits = serials.iter().any(|s| *s > u64::from(u32::MAX));
        assert!(
            has_high_bits,
            "Expected at least one serial using bits above 32. \
             All serials fit in 32 bits, suggesting entropy is too low."
        );
    }

    #[test]
    fn test_certificate_includes_standard_extensions() {
        use ssh_key::certificate::Certificate;

        // Generate a CA keypair
        let ca_key = generate_ed25519_ssh_key().unwrap();
        let ca = SshCa::Local {
            private_key: Ed25519CaKey::new(ca_key).unwrap(),
            rp_id: "test.example.com".to_string(),
        };

        // Generate a user keypair
        let user_key = generate_ed25519_ssh_key().unwrap();
        let user_pub = user_key.public_key().to_openssh().unwrap();

        // Sign a certificate
        let signed = ca
            .sign_certificate(&user_pub, "alice@example.com", 3600)
            .unwrap();

        // Parse the certificate back
        let cert = Certificate::from_openssh(&signed.certificate).unwrap();
        let extensions = cert.extensions();

        // Verify all five standard OpenSSH extensions are present
        let expected = [
            "permit-X11-forwarding",
            "permit-agent-forwarding",
            "permit-port-forwarding",
            "permit-pty",
            "permit-user-rc",
        ];
        for ext in &expected {
            assert!(
                extensions.get(*ext).is_some(),
                "Missing expected extension: {ext}"
            );
        }
    }

    /// Build a syntactically valid RSA private key without embedding real key
    /// material. `TryFrom<KeypairData>` derives the public half and does not
    /// validate RSA arithmetic, so arbitrary `Mpint` values are enough to
    /// exercise an algorithm check.
    fn rsa_private_key() -> PrivateKey {
        use ssh_key::Mpint;
        use ssh_key::private::{KeypairData, RsaKeypair, RsaPrivateKey};
        use ssh_key::public::RsaPublicKey;

        let mpint = |b: &[u8]| Mpint::from_bytes(b).unwrap();
        let keypair = RsaKeypair::new(
            RsaPublicKey::new(mpint(&[0x01, 0x00, 0x01]), mpint(&[0xC0; 256])).unwrap(),
            RsaPrivateKey::new(
                mpint(&[0x11; 256]),
                mpint(&[0x22; 128]),
                mpint(&[0x33; 128]),
                mpint(&[0x44; 128]),
            )
            .unwrap(),
        )
        .unwrap();
        PrivateKey::new(KeypairData::Rsa(keypair), "rsa-test").unwrap()
    }

    /// The SSH CA is Ed25519-only. `ssh-key` parses RSA keys happily, so
    /// without an explicit check an RSA CA key reaches certificate signing.
    #[test]
    fn test_ca_key_rejects_rsa() {
        let err = Ed25519CaKey::new(rsa_private_key())
            .err()
            .expect("an RSA key must not be accepted as an SSH CA key")
            .to_string();

        assert!(
            err.contains("ssh-rsa"),
            "error must name the offending algorithm: {err}"
        );
        assert!(
            err.contains("Ed25519"),
            "error must name the expected algorithm: {err}"
        );
    }

    #[test]
    fn test_ca_key_accepts_ed25519() {
        let key = generate_ed25519_ssh_key().unwrap();
        assert!(Ed25519CaKey::new(key).is_ok());
    }

    /// `VOUCH_SSH_CA_KEY` (PEM content) is an operator-supplied path into the
    /// CA, so the rejection must happen at load rather than at signing time.
    #[test]
    fn test_from_pem_rejects_rsa() {
        let pem = rsa_private_key().to_openssh(LineEnding::LF).unwrap();
        let err = SshCa::from_pem(&pem, "test.example.com")
            .err()
            .expect("from_pem must reject a non-Ed25519 CA key")
            .to_string();
        assert!(err.contains("ssh-rsa"), "{err}");
    }

    /// The key-file path is the other operator-supplied entry point.
    #[test]
    fn test_load_or_create_rejects_rsa_key_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca_key");
        let pem = rsa_private_key().to_openssh(LineEnding::LF).unwrap();
        std::fs::write(&path, pem.as_bytes()).unwrap();

        let err = SshCa::load_or_create(&path, "test.example.com")
            .err()
            .expect("a non-Ed25519 key file must be rejected at load")
            .to_string();
        assert!(
            err.contains(&path.display().to_string()),
            "error must name the offending file: {err}"
        );
    }

    /// Generating a fresh CA still yields a usable Ed25519 key.
    // RFC 8032 Section 8.5: "In summary, if a high 128-bit security level is enough, use of
    // Ed25519 is RECOMMENDED; otherwise, Ed448 is RECOMMENDED."
    #[test]
    fn test_load_or_create_generates_ed25519() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca_key");

        let ca = SshCa::load_or_create(&path, "test.example.com").unwrap();
        match &ca {
            SshCa::Local { private_key, .. } => {
                assert_eq!(private_key.as_ref().algorithm(), Algorithm::Ed25519);
            }
            SshCa::Kms { .. } => panic!("expected a Local CA"),
        }

        // Reloading the key just written must also pass the algorithm check.
        assert!(SshCa::load_or_create(&path, "test.example.com").is_ok());
    }
}
