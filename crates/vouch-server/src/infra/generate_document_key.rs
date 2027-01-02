// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Generate a document encryption key pair via KMS.
//!
//! Uses `kms:GenerateDataKeyPairWithoutPlaintext` to produce a key pair where
//! the private key is returned only in encrypted form. The plaintext private
//! key never leaves KMS — the server decrypts it at startup via `kms:Decrypt`.
//! The output is the `document_keys` list of an S3 config holding the new
//! key as one entry, with `"is_primary": false`.
//!
//! P-384 is the only supported algorithm today; the `--algorithm` flag exists
//! so post-quantum algorithms (draft-ietf-hpke-pq) can be added without
//! changing the command's interface or output shape.
//!
//! ## Usage
//!
//! ```bash
//! vouch-server generate-document-key --kms-key-id mrk-abc > document_key.json
//! ```
//!
//! For a new deployment, merge the output into the S3 config JSON and set
//! `"is_primary": true`. To replace an existing key, follow the rotation
//! procedure in the operator docs (`docs/src/configuration/keys.md`): add the
//! entry to the existing `"document_keys"` list as printed, and mark it
//! `"is_primary": true` only once every server has loaded it.

use anyhow::{Context, Result};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use clap::Args;

use crate::config;
use crate::crypto::document_crypto::DocumentKeyId;
use crate::infra::s3_config::DocumentKeyAlgorithm;

/// Generate a document encryption key pair via KMS
/// (without plaintext private key).
#[derive(Args)]
pub struct GenerateDocumentKeyArgs {
    /// KMS key ID, ARN, or alias for
    /// `GenerateDataKeyPairWithoutPlaintext`.
    #[arg(long)]
    pub kms_key_id: String,

    /// Key algorithm for the generated key pair.
    #[arg(long, value_enum, default_value = "p384")]
    pub algorithm: DocumentKeyAlgorithm,

    /// AWS region override.
    #[arg(long, env = "AWS_REGION")]
    pub region: Option<String>,
}

/// Run the generate-document-key subcommand.
#[expect(
    clippy::print_stdout,
    reason = "the generated key is this subcommand's output, meant to be piped"
)]
pub async fn run(args: GenerateDocumentKeyArgs) -> Result<()> {
    // 1. Build AWS SDK config and create KMS client. This subcommand runs as
    // an operator CLI tool, not on EC2, so there is no resolved FIPS setting
    // to pass -- the SDK's own environment-based default applies.
    let sdk_config = config::aws_config_loader(args.region.as_deref(), None)?
        .load()
        .await;
    let kms_client = aws_sdk_kms::Client::new(&sdk_config);

    // 2. Generate a data key pair via KMS
    let key_pair_spec = match args.algorithm {
        DocumentKeyAlgorithm::P384 => aws_sdk_kms::types::DataKeyPairSpec::EccNistP384,
    };
    tracing::info!(
        "Generating {:?} data key pair via KMS (key: {})",
        args.algorithm,
        args.kms_key_id
    );

    let response = kms_client
        .generate_data_key_pair_without_plaintext()
        .key_id(&args.kms_key_id)
        .key_pair_spec(key_pair_spec)
        .send()
        .await
        .context("KMS GenerateDataKeyPairWithoutPlaintext failed")?;

    // 3. Extract the public key (informational for operators)
    let public_key_der_blob = response
        .public_key()
        .context("KMS response missing public_key")?;

    // 4. Extract the encrypted private key (KMS ciphertext blob)
    let encrypted_private_key_blob = response
        .private_key_ciphertext_blob()
        .context("KMS response missing private_key_ciphertext_blob")?;

    // 5. Output JSON
    // `kms_key_id` + `encrypted_private_key` + `algorithm` map to
    // S3DocumentKeyConfig fields.
    // `public_key` and `key_id` are informational for operators (not consumed
    // by the server). `key_id` is how the server's logs refer to this key.
    let key_id = match args.algorithm {
        DocumentKeyAlgorithm::P384 => {
            DocumentKeyId::from_p384_spki_der(public_key_der_blob.as_ref())
                .context("KMS returned an unexpected public key")?
        }
    };
    let output = config_fragment(
        &args.kms_key_id,
        args.algorithm,
        encrypted_private_key_blob.as_ref(),
        public_key_der_blob.as_ref(),
        key_id.as_str(),
    );

    let json = serde_json::to_string_pretty(&output).context("Failed to serialize output JSON")?;
    println!("{json}");

    tracing::info!("Document key {key_id} written to stdout as JSON");

    Ok(())
}

/// The S3 config fragment printed for a new key: a `document_keys` list with
/// the key as its one entry.
///
/// The entry is not primary. A key added to a running deployment must be
/// loaded by every server before any of them seals a document with it, so
/// making it primary is a separate, deliberate edit.
fn config_fragment(
    kms_key_id: &str,
    algorithm: DocumentKeyAlgorithm,
    encrypted_private_key: &[u8],
    public_key_der: &[u8],
    key_id: &str,
) -> serde_json::Value {
    serde_json::json!({
        "document_keys": [{
            "kms_key_id": kms_key_id,
            "encrypted_private_key": BASE64.encode(encrypted_private_key),
            "algorithm": algorithm,
            "public_key": BASE64.encode(public_key_der),
            "key_id": key_id,
            "is_primary": false,
        }]
    })
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        reason = "test code: panic on assertion failure is acceptable"
    )]
    use super::*;
    use crate::infra::s3_config::S3Config;

    #[test]
    fn output_is_a_document_keys_list_with_one_secondary_entry() {
        let fragment = config_fragment(
            "mrk-abc",
            DocumentKeyAlgorithm::P384,
            b"ciphertext",
            b"public",
            "0123456789abcdef",
        );
        let config: S3Config = serde_json::from_value(fragment).unwrap();

        assert!(config.document_key.is_none());
        assert_eq!(config.document_keys.len(), 1);
        assert_eq!(config.document_keys[0].key.kms_key_id, "mrk-abc");
        assert!(!config.document_keys[0].is_primary);
        // Pasted alone, the list has no primary key, and the server says so
        // rather than starting without one.
        let error = config.document_key_layout().unwrap_err().to_string();
        assert!(error.contains("exactly one"), "{error}");
    }
}
