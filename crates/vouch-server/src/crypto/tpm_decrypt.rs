// SPDX-License-Identifier: Apache-2.0 OR MIT
//! NitroTPM-attested KMS decryption.
//!
//! This module provides optional AWS KMS decryption with NitroTPM attestation.
//! When running on an EC2 instance with NitroTPM enabled, `kms:Decrypt` calls
//! include a `Recipient` parameter with a TPM attestation document, ensuring
//! plaintext is only recoverable on attested instances.
//!
//! ## How it works
//!
//! 1. Generate an ephemeral RSA-2048 key pair (via `aws-lc-rs`)
//! 2. Get a NitroTPM attestation document embedding the RSA public key
//!    (via the `nitro-tpm-attest` CLI tool from `aws-nitro-tpm-tools`)
//! 3. Call `kms:Decrypt` with a `Recipient` parameter containing the attestation document
//! 4. KMS returns `CiphertextForRecipient` — a CMS (PKCS#7) envelope with the plaintext
//!    encrypted to the ephemeral RSA public key
//! 5. Parse the CMS envelope and RSA-OAEP decrypt to recover the plaintext
//!
//! ## Fallback
//!
//! When NitroTPM is not available (dev machines, on-prem), `kms_decrypt()` sends
//! a plain `kms:Decrypt` request without attestation.
//!
//! ## Dependencies
//!
//! - `aws-sdk-kms`: KMS API client
//! - `aws-lc-rs`: RSA key generation, RSA-OAEP decryption, AES-256-CBC decryption
//! - `nitro-tpm-attest` CLI: Installed on NitroTPM-enabled AMIs via `aws-nitro-tpm-tools`

use anyhow::{Context, Result};
use aws_sdk_kms::Client as KmsClient;
use zeroize::Zeroizing;

use der::asn1::OctetString;
use der::{Decode as _, EncodingRules, Header, Reader as _, SliceReader, Tag, TagNumber};

// ============================================================================
// NitroTPM Detection
// ============================================================================

/// Path to the NitroTPM device.
const TPM_DEVICE_PATH: &str = "/dev/tpm0";

/// Name of the attestation CLI tool (from `aws-nitro-tpm-tools` package).
const ATTEST_BINARY: &str = "nitro-tpm-attest";

/// Check if NitroTPM is available on this instance.
#[must_use]
pub(crate) fn is_nitro_tpm_available() -> bool {
    std::path::Path::new(TPM_DEVICE_PATH).exists()
}

/// Check if the `nitro-tpm-attest` binary is in PATH.
///
/// Searches PATH entries directly instead of shelling out to `which`
/// (which is not POSIX and may not be present on minimal AMIs).
#[must_use]
pub(crate) fn is_attest_binary_available() -> bool {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|dir| dir.join(ATTEST_BINARY).is_file()))
        .is_some_and(|found| found)
}

/// Exercise the full NitroTPM attestation path.
///
/// Generates an ephemeral RSA key pair, requests an attestation document,
/// and returns the document size in bytes. Used as a startup health check
/// to surface NitroTPM issues (burstable instance limits, broken device,
/// etc.) without blocking server startup.
///
/// # Errors
///
/// Returns an error if key generation fails, the attestation binary is
/// missing, or the TPM device rejects the request.
pub(crate) fn probe_attestation() -> Result<usize> {
    let keypair = generate_ephemeral_rsa_keypair()?;
    let doc = get_attestation_document(&keypair.public_key_der)?;
    Ok(doc.len())
}

// ============================================================================
// RSA Key Pair Generation (for encryption/decryption, not signing)
// ============================================================================

/// Ephemeral RSA key pair for attested KMS decryption.
///
/// The public key is embedded in the NitroTPM attestation document.
/// KMS encrypts the response to this public key (RSA-OAEP-SHA256).
/// Only this instance can decrypt the response using the private key.
struct EphemeralRsaKeyPair {
    /// The RSA private decrypting key (for OAEP decryption).
    private_key: aws_lc_rs::rsa::PrivateDecryptingKey,
    /// DER-encoded SubjectPublicKeyInfo (SPKI) public key.
    public_key_der: Vec<u8>,
}

/// Generate an ephemeral RSA-2048 key pair for attested KMS calls.
fn generate_ephemeral_rsa_keypair() -> Result<EphemeralRsaKeyPair> {
    use aws_lc_rs::encoding::AsDer;
    use aws_lc_rs::rsa::{KeySize, PrivateDecryptingKey};

    // Generate RSA-2048 key pair using the encryption API
    let private_key = PrivateDecryptingKey::generate(KeySize::Rsa2048)
        .map_err(|e| anyhow::anyhow!("RSA-2048 key generation failed: {e}"))?;

    // Export public key as X.509 SubjectPublicKeyInfo DER
    let public_key = private_key.public_key();
    let public_key_x509_der = public_key
        .as_der()
        .map_err(|e| anyhow::anyhow!("Failed to serialize RSA public key to DER: {e}"))?;

    Ok(EphemeralRsaKeyPair {
        public_key_der: public_key_x509_der.as_ref().to_vec(),
        private_key,
    })
}

// ============================================================================
// NitroTPM Attestation Document
// ============================================================================

/// Get a NitroTPM attestation document with the given public key embedded.
///
/// Shells out to `nitro-tpm-attest --public-key <tmpfile>` and captures
/// the raw attestation document bytes from stdout.
///
/// This runs synchronously (blocking) since it's called once at startup.
fn get_attestation_document(public_key_der: &[u8]) -> Result<Vec<u8>> {
    // Write public key to a temp file (the CLI reads from a file path)
    let tmp_dir = tempfile::tempdir().context("Failed to create temp directory")?;
    let pub_key_path = tmp_dir.path().join("rsa_pub.der");
    std::fs::write(&pub_key_path, public_key_der)
        .context("Failed to write public key to temp file")?;

    let output = std::process::Command::new(ATTEST_BINARY)
        .arg("--public-key")
        .arg(&pub_key_path)
        .output()
        .context("Failed to execute nitro-tpm-attest")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);

        // Detect NV_DefineSpace size error and provide actionable context.
        // nitro-tpm-attest allocates an 8192-byte NV index for the attestation message
        // buffer. If the NitroTPM's TPM2_PT_NV_INDEX_MAX is smaller (e.g. 2048 on
        // burstable t3/t4g instances), NV_DefineSpace fails with TPM_RC_SIZE (0x2d5).
        if stderr.contains("NV_DefineSpace") || stderr.contains("0x000002d5") {
            anyhow::bail!(
                "nitro-tpm-attest failed: NV_DefineSpace rejected the 8192-byte message buffer. \
                 This instance's NitroTPM TPM2_PT_NV_INDEX_MAX is likely smaller than 8192 \
                 (burstable instance types t3/t4g have a 2048-byte limit). \
                 Use a non-burstable instance type (m5, c7g, etc.). \
                 See https://github.com/aws/NitroTPM-Tools/issues/7 \
                 stderr: {stderr}"
            );
        }

        anyhow::bail!(
            "nitro-tpm-attest failed (exit {}): {}",
            output.status,
            stderr
        );
    }

    if output.stdout.is_empty() {
        anyhow::bail!("nitro-tpm-attest returned empty attestation document");
    }

    tracing::debug!("Got attestation document ({} bytes)", output.stdout.len());

    Ok(output.stdout)
}

// ============================================================================
// KMS Decrypt (with optional NitroTPM attestation)
// ============================================================================

/// Decrypt a KMS ciphertext blob, optionally using NitroTPM attestation.
///
/// When `use_attestation` is true, adds a `Recipient` parameter with a
/// NitroTPM attestation document. KMS returns `CiphertextForRecipient`
/// instead of plaintext, which is RSA-OAEP + CMS decrypted locally.
///
/// When `use_attestation` is false, sends a plain `kms:Decrypt` request.
///
/// The caller determines `use_attestation` from the startup probe result
/// (see `probe_attestation()`), not from per-call device checks.
pub(crate) async fn kms_decrypt(
    kms_client: &KmsClient,
    key_id: &str,
    ciphertext_blob: &[u8],
    use_attestation: bool,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut request = kms_client
        .decrypt()
        .key_id(key_id)
        .ciphertext_blob(aws_smithy_types::Blob::new(ciphertext_blob));

    let attestation = if use_attestation {
        let keypair = generate_ephemeral_rsa_keypair()?;
        let pub_key_der = keypair.public_key_der.clone();
        let doc = tokio::task::spawn_blocking(move || get_attestation_document(&pub_key_der))
            .await
            .context("Attestation task panicked")?
            .context("Failed to get attestation document")?;

        let recipient = aws_sdk_kms::types::RecipientInfo::builder()
            .key_encryption_algorithm(aws_sdk_kms::types::KeyEncryptionMechanism::RsaesOaepSha256)
            .attestation_document(aws_smithy_types::Blob::new(doc))
            .build();
        request = request.recipient(recipient);
        tracing::debug!("kms:Decrypt with NitroTPM attestation for key {key_id}");
        Some(keypair)
    } else {
        tracing::debug!("kms:Decrypt (plain) for key {key_id}");
        None
    };

    let response = request.send().await.context("kms:Decrypt failed")?;

    if let Some(keypair) = attestation {
        let cms_blob = response
            .ciphertext_for_recipient()
            .context("KMS response missing CiphertextForRecipient")?;
        decrypt_cms_envelope(cms_blob.as_ref(), keypair.private_key)
    } else {
        let pt = response
            .plaintext()
            .context("KMS Decrypt response missing plaintext")?;
        Ok(Zeroizing::new(pt.as_ref().to_vec()))
    }
}

// ============================================================================
// CMS Envelope Decryption
// ============================================================================

/// Decrypt a CMS (PKCS#7) EnvelopedData structure from KMS `CiphertextForRecipient`.
///
/// The CMS envelope from KMS contains:
/// - A `KeyTransRecipientInfo` with the data key RSA-OAEP encrypted to our public key
/// - An `EncryptedContentInfo` with the actual plaintext encrypted using a content encryption key
///
/// We parse the DER structure minimally to extract the encrypted key and content,
/// then use `aws-lc-rs` for RSA-OAEP decryption and AES-256-CBC decryption.
fn decrypt_cms_envelope(
    cms_der: &[u8],
    private_key: aws_lc_rs::rsa::PrivateDecryptingKey,
) -> Result<Zeroizing<Vec<u8>>> {
    // Parse the CMS EnvelopedData to extract the encrypted key and encrypted content.
    let (encrypted_key, encrypted_content, iv) = parse_cms_enveloped_data(cms_der)
        .context("Failed to parse CMS EnvelopedData from KMS response")?;

    // RSA-OAEP decrypt the content encryption key.
    // Takes ownership of private_key (avoids cloning RSA key material).
    use aws_lc_rs::rsa::{OAEP_SHA256_MGF1SHA256, OaepPrivateDecryptingKey};

    let key_size = private_key.key_size_bytes();
    let oaep_key = OaepPrivateDecryptingKey::new(private_key)
        .map_err(|e| anyhow::anyhow!("Failed to create OAEP decrypting key: {e}"))?;

    let mut decrypted_key_buf = Zeroizing::new(vec![0u8; key_size]);
    let content_key = oaep_key
        .decrypt(
            &OAEP_SHA256_MGF1SHA256,
            &encrypted_key,
            &mut decrypted_key_buf,
            None,
        )
        .map_err(|e| {
            anyhow::anyhow!("RSA-OAEP decryption of content encryption key failed: {e}")
        })?;

    let content_key = Zeroizing::new(content_key.to_vec());

    // AES-256-CBC decrypt the content (KMS uses AES-256-CBC for CMS content encryption)
    let plaintext = aes_256_cbc_decrypt(&content_key, &iv, &encrypted_content)
        .context("AES-256-CBC decryption of CMS content failed")?;

    Ok(plaintext)
}

/// Maximum CMS envelope size (64 KiB). KMS responses are typically ~4 KiB.
const MAX_CMS_SIZE: usize = 64 * 1024;

/// Minimal ASN.1 DER parser to extract fields from a CMS EnvelopedData structure.
///
/// Returns `(encrypted_key, encrypted_content, iv)`.
///
/// The CMS structure from KMS is always:
/// ```text
/// SEQUENCE (ContentInfo) {
///   OID 1.2.840.113549.1.7.3 (envelopedData)
///   [0] EXPLICIT {
///     SEQUENCE (EnvelopedData) {
///       INTEGER (version = 0)
///       SET (RecipientInfos) {
///         SEQUENCE (KeyTransRecipientInfo) {
///           INTEGER (version = 0)
///           ...
///           SEQUENCE (keyEncryptionAlgorithm) { OID (rsaOAEP), ... }
///           OCTET STRING (encryptedKey)         <-- we extract this
///         }
///       }
///       SEQUENCE (EncryptedContentInfo) {
///         OID 1.2.840.113549.1.7.1 (data)
///         SEQUENCE (contentEncryptionAlgorithm) {
///           OID 2.16.840.1.101.3.4.1.42 (aes-256-cbc)
///           OCTET STRING (iv)                   <-- we extract this
///         }
///         [0] IMPLICIT OCTET STRING (encryptedContent)  <-- we extract this
///           (BER: may be constructed 0xa0 with inner OCTET STRING chunks)
///       }
///     }
///   }
/// }
/// ```
///
// Note: The parser only processes ciphertext (RSA-OAEP encrypted key,
// AES-CBC encrypted content) and non-secret parameters (IVs, OIDs).
// Plaintext key material never enters the parser -- decryption happens
// downstream in aws-lc-rs with Zeroizing wrappers.
pub(crate) fn parse_cms_enveloped_data(der: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    if der.len() > MAX_CMS_SIZE {
        anyhow::bail!(
            "CMS envelope too large ({} bytes, max {})",
            der.len(),
            MAX_CMS_SIZE
        );
    }

    let mut reader = SliceReader::new_with_encoding_rules(der, EncodingRules::Ber)
        .context("CMS envelope length")?;
    parse_content_info(&mut reader).context("malformed CMS EnvelopedData")
}

/// RFC 5652 §1: "each content type permits single pass processing using
/// indefinite-length Basic Encoding Rules (BER) encoding", so every
/// constructed element below may carry an indefinite length.
fn parse_content_info(reader: &mut SliceReader<'_>) -> der::Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let explicit_0 = Tag::ContextSpecific {
        constructed: true,
        number: TagNumber(0),
    };
    constructed(reader, Tag::Sequence, |ci| {
        skip_element(ci)?; // contentType OID (envelopedData)
        constructed(ci, explicit_0, |e0| {
            constructed(e0, Tag::Sequence, |ed| {
                skip_element(ed)?; // version
                let encrypted_key = constructed(ed, Tag::Set, |ri| {
                    constructed(ri, Tag::Sequence, |ktri| {
                        skip_element(ktri)?; // version
                        skip_element(ktri)?; // rid
                        skip_element(ktri)?; // keyEncryptionAlgorithm
                        Ok(OctetString::decode(ktri)?.into_bytes().into_vec())
                    })
                })?;
                let (iv, encrypted_content) = constructed(ed, Tag::Sequence, |eci| {
                    skip_element(eci)?; // contentType OID (data)
                    let iv = constructed(eci, Tag::Sequence, |cea| {
                        skip_element(cea)?; // algorithm OID (aes-256-cbc)
                        Ok(OctetString::decode(cea)?.into_bytes().into_vec())
                    })?;
                    Ok((iv, read_encrypted_content(eci)?))
                })?;
                Ok((encrypted_key, encrypted_content, iv))
            })
        })
    })
}

/// Read a constructed element tagged `tag`, decode the leading fields with
/// `f`, then skip any later fields this parser does not need along with the
/// end-of-contents octets of an indefinite-length encoding.
fn constructed<'a, T>(
    reader: &mut SliceReader<'a>,
    tag: Tag,
    f: impl FnOnce(&mut SliceReader<'a>) -> der::Result<T>,
) -> der::Result<T> {
    let header = Header::decode(reader)?;
    header.tag().assert_eq(tag)?;
    reader.read_nested(header.length(), |inner| {
        let value = f(inner)?;
        while !inner.is_finished() {
            if inner.peek_byte() == Some(0) {
                let eoc = inner.read_slice(2u8.into())?;
                if eoc != [0, 0] {
                    return Err(inner.error(der::ErrorKind::Noncanonical { tag }));
                }
            } else {
                skip_element(inner)?;
            }
        }
        Ok(value)
    })
}

/// Skip one element of any tag. A BER indefinite length decodes to the size
/// of the contents plus the end-of-contents octets, so one slice read covers
/// the whole element.
fn skip_element(reader: &mut SliceReader<'_>) -> der::Result<()> {
    let header = Header::decode(reader)?;
    reader.read_slice(header.length())?;
    Ok(())
}

/// Read `encryptedContent [0] IMPLICIT OCTET STRING` (RFC 5652 §6.1).
///
/// BER lets the sender encode an OCTET STRING as primitive, or as
/// constructed with OCTET STRING segments and either length form. KMS sends
/// the constructed form. der decodes constructed strings only with an
/// indefinite length (RustCrypto/formats#779), so the segments are
/// reassembled here for both length forms.
fn read_encrypted_content(reader: &mut SliceReader<'_>) -> der::Result<Vec<u8>> {
    let header = Header::peek(reader)?;
    match header.tag() {
        Tag::ContextSpecific {
            constructed: false,
            number: TagNumber(0),
        } => {
            let header = Header::decode(reader)?;
            Ok(reader.read_slice(header.length())?.to_vec())
        }
        tag @ Tag::ContextSpecific {
            constructed: true,
            number: TagNumber(0),
        } => {
            let mut content = Vec::new();
            constructed(reader, tag, |segments| {
                while !segments.is_finished() && segments.peek_byte() != Some(0) {
                    content.extend_from_slice(OctetString::decode(segments)?.as_bytes());
                }
                Ok(())
            })?;
            Ok(content)
        }
        tag => Err(tag.unexpected_error(None).to_error()),
    }
}

// ============================================================================
// AES-256-CBC Decryption (for CMS content)
// ============================================================================

/// AES-256-CBC decrypt with PKCS#7 padding removal.
///
/// Used to decrypt the CMS EncryptedContentInfo payload.
/// KMS uses AES-256-CBC (not GCM) for CMS content encryption.
fn aes_256_cbc_decrypt(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    use aws_lc_rs::cipher::{
        AES_256, DecryptionContext, PaddedBlockDecryptingKey, UnboundCipherKey,
    };
    use aws_lc_rs::iv::FixedLength;

    if key.len() != 32 {
        anyhow::bail!("AES-256-CBC requires 32-byte key, got {}", key.len());
    }

    let unbound_key = UnboundCipherKey::new(&AES_256, key)
        .map_err(|e| anyhow::anyhow!("Failed to create AES-256 key: {e}"))?;

    // Convert IV slice to FixedLength<16> (validates length is exactly 16 bytes)
    let iv_array: [u8; 16] = iv
        .try_into()
        .map_err(|_| anyhow::anyhow!("AES-256-CBC requires 16-byte IV, got {}", iv.len()))?;
    let context = DecryptionContext::Iv128(FixedLength::from(iv_array));

    let decrypting_key = PaddedBlockDecryptingKey::cbc_pkcs7(unbound_key)
        .map_err(|e| anyhow::anyhow!("Failed to create CBC decrypting key: {e}"))?;

    let mut in_out = Zeroizing::new(ciphertext.to_vec());
    let plaintext = decrypting_key
        .decrypt(&mut in_out, context)
        .map_err(|e| anyhow::anyhow!("AES-256-CBC decryption failed: {e}"))?;

    Ok(Zeroizing::new(plaintext.to_vec()))
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test code: panic on assertion failure is acceptable"
)]
mod tests;
