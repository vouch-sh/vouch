// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Client-side document encryption using HPKE (RFC 9180).
//!
//! Provides two implementations of the [`DocumentCrypto`] trait:
//!
//! - [`HpkeDocumentCrypto`] — Production. Uses DHKEM(P-384) + HKDF-SHA384 + AES-256-GCM
//!   via `rustls::crypto::aws_lc_rs::hpke`. Writes require only the public key (no KMS call);
//!   reads require the private key (decrypted from KMS on startup).
//!
//! - [`PlaintextDocumentCrypto`] — Development. Identity functions: `seal()` returns plaintext
//!   JSON, `hmac_index()` returns plaintext values.
//!
//! ## Cipher-suite agility
//!
//! Every encapsulated key written since suite tagging landed is self-describing:
//! `hpke:<kem_id>:<kdf_id>:<aead_id>:<base64>` with the RFC 9180 codepoints in
//! four-digit lowercase hex. Untagged values (plain base64) predate tagging and
//! are read as [`LEGACY_SUITE`]. This lets rows sealed under different suites
//! coexist in one database, so a future KEM migration (e.g. the ML-KEM hybrids
//! from draft-ietf-hpke-pq) is a key rotation, not a format break.
//!
//! ## Key rotation
//!
//! [`HpkeDocumentCrypto`] holds one primary key and any number of secondary
//! keys. Only the primary key seals and indexes new rows; a secondary key can
//! only open and find rows written while it was the primary.
//!
//! A row can name the key that sealed it:
//! `hpke:<kem_id>:<kdf_id>:<aead_id>:<key_id>:<base64>`, where `<key_id>` is
//! [`DocumentKeyId`]. Such a row is opened with exactly that key. A row that
//! names no key is tried against each loaded key of its suite; HPKE's AEAD
//! makes a wrong key fail cleanly.
//!
//! A server that predates key IDs cannot parse the longer tag. Rows therefore
//! name their key when the keys come from the `document_keys` configuration
//! list ([`HpkeDocumentCrypto::name_key_on_write`]), which only servers that
//! read key IDs understand, and keep the shorter tag under the older single
//! `document_key` block.
//!
//! Each key derives its own blind-index HMAC key, so lookups match the index
//! value under every loaded key ([`DocumentCrypto::hmac_index_candidates`]).

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD};
use rustls::crypto::hpke::{Hpke, HpkePrivateKey, HpkePublicKey};
use zeroize::Zeroizing;

/// Encrypted document payload for storage.
#[derive(Debug, Clone)]
pub struct EncryptedDocument {
    /// Base64-encoded HPKE encapsulated key. `None` in dev/plaintext mode.
    pub encapped_key: Option<String>,
    /// Base64-encoded HPKE ciphertext (prod) or plaintext JSON (dev).
    pub data: String,
}

/// Trait for document-level encryption and index hashing.
///
/// `info` binds ciphertext to the document type (e.g., `b"user"`).
/// `aad` binds ciphertext to the specific document ID, preventing relocation.
pub trait DocumentCrypto: Send + Sync + std::fmt::Debug {
    /// Encrypt plaintext with the public key.
    ///
    /// # Errors
    ///
    /// Returns an error if HPKE sealing fails.
    fn seal(&self, info: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<EncryptedDocument>;

    /// Decrypt ciphertext with the private key.
    ///
    /// # Errors
    ///
    /// Returns an error if HPKE opening fails or the AAD/info don't match.
    fn open(&self, info: &[u8], aad: &[u8], doc: &EncryptedDocument) -> Result<Vec<u8>>;

    /// Compute a deterministic index value for blind equality lookups.
    ///
    /// In production: `base64url(HMAC-SHA256(hmac_key, value))`.
    /// In dev: returns `value` as-is.
    fn hmac_index(&self, value: &str) -> String;

    /// Every index value a row for `value` may be stored under: one per
    /// loaded key, the primary key's first, without duplicates.
    ///
    /// A row written before a key rotation is indexed under the key that was
    /// the primary key then. Lookups match any of these; writes use
    /// [`hmac_index`](Self::hmac_index) alone. Deliberately no default, so an
    /// implementation with several keys cannot silently search only one.
    fn hmac_index_candidates(&self, value: &str) -> Vec<String>;

    /// The loaded document keys; `None` when documents are not encrypted.
    ///
    /// A non-empty [`DocumentKeys::secondary`] means a key rotation is in
    /// progress: rows may still be sealed and indexed under a secondary key,
    /// and the store's re-seal pass moves them to the primary key.
    fn keys(&self) -> Option<DocumentKeys>;

    /// Whether documents are actually encrypted at rest.
    ///
    /// `true` for real (KMS-rooted) encryption, `false` for the development
    /// plaintext mode. Callers that persist private key material (per-org
    /// issuer signing keys) gate on this so a key is never stored in
    /// plaintext. Deliberately no default: every implementation must state
    /// its answer, so a new impl can't silently inherit the unsafe one.
    fn is_encrypted(&self) -> bool;
}

// ============================================================================
// Plaintext Implementation (Development)
// ============================================================================

/// Development-mode crypto that performs no encryption.
///
/// `seal()` stores plaintext JSON directly. `hmac_index()` returns the
/// plaintext value, enabling human-readable database inspection during
/// development.
#[derive(Debug)]
pub(crate) struct PlaintextDocumentCrypto;

impl DocumentCrypto for PlaintextDocumentCrypto {
    fn seal(&self, _info: &[u8], _aad: &[u8], plaintext: &[u8]) -> Result<EncryptedDocument> {
        let data = String::from_utf8(plaintext.to_vec()).context("plaintext is not valid UTF-8")?;
        Ok(EncryptedDocument {
            encapped_key: None,
            data,
        })
    }

    fn open(&self, _info: &[u8], _aad: &[u8], doc: &EncryptedDocument) -> Result<Vec<u8>> {
        Ok(doc.data.as_bytes().to_vec())
    }

    fn hmac_index(&self, value: &str) -> String {
        value.to_string()
    }

    fn hmac_index_candidates(&self, value: &str) -> Vec<String> {
        vec![value.to_string()]
    }

    fn keys(&self) -> Option<DocumentKeys> {
        None
    }

    fn is_encrypted(&self) -> bool {
        false
    }
}

// ============================================================================
// Cipher-Suite Identity
// ============================================================================

/// RFC 9180 cipher-suite identifier: KEM, KDF, and AEAD codepoints.
///
/// Persisted with every ciphertext (as a prefix on the encapsulated key) so
/// the suite a row was sealed under is recorded on the row itself rather than
/// implied by the compiled binary. New codepoints — such as the ML-KEM and
/// hybrid KEMs registered by draft-ietf-hpke-pq — only need an arm in
/// [`suite_for`] and key material; the storage format already carries them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HpkeSuiteId {
    /// RFC 9180 KEM codepoint (e.g. `0x0011` = DHKEM(P-384, HKDF-SHA384)).
    pub kem_id: u16,
    /// RFC 9180 KDF codepoint (e.g. `0x0002` = HKDF-SHA384).
    pub kdf_id: u16,
    /// RFC 9180 AEAD codepoint (e.g. `0x0002` = AES-256-GCM).
    pub aead_id: u16,
}

/// DHKEM(P-384, HKDF-SHA384) + HKDF-SHA384 + AES-256-GCM.
pub(crate) const SUITE_DHKEM_P384_SHA384_AES256: HpkeSuiteId = HpkeSuiteId {
    kem_id: 0x0011,
    kdf_id: 0x0002,
    aead_id: 0x0002,
};

/// Suite assumed for untagged (plain base64) encapsulated keys, which were
/// written before suite tagging existed. Fixed forever — do not repoint this
/// at a new suite, or pre-tagging rows become undecryptable.
pub(crate) const LEGACY_SUITE: HpkeSuiteId = SUITE_DHKEM_P384_SHA384_AES256;

impl HpkeSuiteId {
    /// Human-readable name for logs and operator output.
    #[must_use]
    pub fn label(self) -> &'static str {
        if self == SUITE_DHKEM_P384_SHA384_AES256 {
            "DHKEM(P-384)+HKDF-SHA384+AES-256-GCM"
        } else {
            "unknown"
        }
    }

    /// The tag prefix of an encapsulated key sealed under this suite, naming
    /// `key_id` when given.
    fn tag_prefix(self, key_id: Option<&DocumentKeyId>) -> String {
        let mut prefix = format!(
            "{SUITE_TAG_PREFIX}{:04x}:{:04x}:{:04x}:",
            self.kem_id, self.kdf_id, self.aead_id
        );
        if let Some(key_id) = key_id {
            prefix.push_str(key_id.as_str());
            prefix.push(':');
        }
        prefix
    }

    /// Encode an encapsulated key with its tag:
    /// `hpke:<kem_id>:<kdf_id>:<aead_id>:<base64>`, or with the sealing key
    /// named, `hpke:<kem_id>:<kdf_id>:<aead_id>:<key_id>:<base64>`
    /// (codepoints as four-digit lowercase hex).
    fn encode_encapped_key(self, key_id: Option<&DocumentKeyId>, enc: &[u8]) -> String {
        let mut encoded = self.tag_prefix(key_id);
        encoded.push_str(&BASE64.encode(enc));
        encoded
    }
}

impl std::fmt::Display for HpkeSuiteId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "kem=0x{:04x} kdf=0x{:04x} aead=0x{:04x}",
            self.kem_id, self.kdf_id, self.aead_id
        )
    }
}

/// Resolve a suite ID to its HPKE implementation.
///
/// The single place that maps codepoints to code. Adding a suite (e.g. an
/// ML-KEM hybrid from draft-ietf-hpke-pq once rustls/aws-lc-rs expose it)
/// means adding one arm here plus the matching key-material handling.
///
/// # Errors
///
/// Returns an error naming the codepoints if the suite is not supported by
/// this build — e.g. a row written by a newer server.
fn suite_for(id: HpkeSuiteId) -> Result<&'static dyn Hpke> {
    if id == SUITE_DHKEM_P384_SHA384_AES256 {
        return Ok(rustls::crypto::aws_lc_rs::hpke::DH_KEM_P384_HKDF_SHA384_AES_256);
    }
    bail!("unsupported HPKE suite ({id}); this server may be too old to read this document")
}

/// Tag prefix marking a self-describing encapsulated key.
///
/// Safe discriminator: standard base64 never contains `:`, so an untagged
/// (legacy) value can never be mistaken for a tagged one.
const SUITE_TAG_PREFIX: &str = "hpke:";

/// Identifier of a document key: the first 8 bytes of
/// `SHA-256("vouch-document-key-id" || 0x00 || public_key)` in lowercase hex.
///
/// Derived, never assigned, so every server that loads a key agrees on its
/// ID with no coordination. It is written into a row's encapsulated-key tag
/// and is not secret. The derivation is fixed: changing it orphans every row
/// that already names a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentKeyId(String);

impl DocumentKeyId {
    /// Length of a key ID in hex characters.
    const HEX_LEN: usize = 16;

    fn derive(public_key: &[u8]) -> Self {
        use aws_lc_rs::digest;

        let mut ctx = digest::Context::new(&digest::SHA256);
        ctx.update(b"vouch-document-key-id\0");
        ctx.update(public_key);
        let hash = ctx.finish();
        let prefix = hash.as_ref().get(..8).unwrap_or_default();
        Self(hex::encode(prefix))
    }

    /// Parse the key-ID field of an encapsulated-key tag.
    fn parse(text: &str) -> Result<Self> {
        let well_formed = text.len() == Self::HEX_LEN
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !well_formed {
            bail!("encapped_key suite tag has malformed key_id (expected 16 lowercase hex digits)");
        }
        Ok(Self(text.to_string()))
    }

    /// The ID as lowercase hex.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The ID of the P-384 document key whose public key is `spki_der`, a DER
    /// `SubjectPublicKeyInfo` as AWS KMS returns it.
    ///
    /// Lets `generate-document-key` print the ID the server will log for the key
    /// it just created, so an operator can tell which configuration block a log
    /// line is about.
    ///
    /// # Errors
    ///
    /// Returns an error if `spki_der` is not an uncompressed P-384 public key.
    pub(crate) fn from_p384_spki_der(spki_der: &[u8]) -> Result<Self> {
        /// RFC 5480 `SubjectPublicKeyInfo` for `id-ecPublicKey` on `secp384r1`,
        /// up to and including the BIT STRING's unused-bits octet. The 97-byte
        /// uncompressed point follows.
        const P384_SPKI_HEADER: [u8; 23] = [
            0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
        ];

        let point = spki_der
            .strip_prefix(&P384_SPKI_HEADER)
            .filter(|point| point.len() == 97 && point.first() == Some(&0x04))
            .context(
                "public key is not a DER SubjectPublicKeyInfo for an uncompressed P-384 key",
            )?;
        Ok(Self::derive(point))
    }

    /// The ID of the key a stored encapsulated key names, if it names one.
    pub(crate) fn named_in(encapped_key: &str) -> Option<Self> {
        decode_encapped_key(encapped_key).ok()?.key_id
    }
}

impl std::fmt::Display for DocumentKeyId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// `LIKE` pattern matching every encapsulated key that names its sealing
/// key, whichever key that is: four-digit suite codepoints, a 16-digit key
/// ID, then the key material. Standard base64 holds no `:`, so a value that
/// names no key cannot match.
pub(crate) const NAMED_KEY_LIKE_PATTERN: &str = "hpke:____:____:____:________________:%";

/// One loaded document key, as the store sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyTag {
    /// The key's ID.
    pub key_id: DocumentKeyId,
    /// What every encapsulated key sealed by this key and naming it starts
    /// with: `hpke:<kem_id>:<kdf_id>:<aead_id>:<key_id>:`. Contains no SQL
    /// `LIKE` wildcard, so it can be used as a literal prefix pattern.
    pub tag_prefix: String,
}

/// The loaded document keys ([`DocumentCrypto::keys`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentKeys {
    /// The key new rows are sealed and indexed under.
    pub primary: KeyTag,
    /// Keys kept only to read and find rows not yet moved to the primary key.
    pub secondary: Vec<KeyTag>,
}

impl DocumentKeys {
    /// Every loaded key, the primary key first.
    pub(crate) fn all(&self) -> impl Iterator<Item = &KeyTag> {
        std::iter::once(&self.primary).chain(&self.secondary)
    }
}

/// A stored encapsulated key, decoded.
#[derive(Debug, PartialEq, Eq)]
struct DecodedEncappedKey {
    /// Suite the row was sealed under.
    suite: HpkeSuiteId,
    /// Key that sealed the row, when the tag names one.
    key_id: Option<DocumentKeyId>,
    /// Raw encapsulated key bytes.
    enc: Vec<u8>,
}

/// Decode a stored encapsulated key.
///
/// Tagged values carry their own suite, and may name their key; untagged
/// values are read as [`LEGACY_SUITE`] and name no key.
///
/// # Errors
///
/// Returns an error on a malformed tag or invalid base64.
fn decode_encapped_key(value: &str) -> Result<DecodedEncappedKey> {
    let Some(rest) = value.strip_prefix(SUITE_TAG_PREFIX) else {
        let enc = BASE64
            .decode(value)
            .context("invalid base64 in encapped_key")?;
        return Ok(DecodedEncappedKey {
            suite: LEGACY_SUITE,
            key_id: None,
            enc,
        });
    };

    // Neither hex nor standard base64 contains `:`, so the field count alone
    // tells the two tag shapes apart.
    let mut parts = rest.split(':');
    let kem_id = parse_codepoint(parts.next(), "kem_id")?;
    let kdf_id = parse_codepoint(parts.next(), "kdf_id")?;
    let aead_id = parse_codepoint(parts.next(), "aead_id")?;
    let fourth = parts
        .next()
        .context("encapped_key suite tag is missing the key material")?;
    let (key_id, encoded) = match parts.next() {
        Some(encoded) => (Some(DocumentKeyId::parse(fourth)?), encoded),
        None => (None, fourth),
    };
    if parts.next().is_some() {
        bail!("encapped_key suite tag has too many fields");
    }
    let enc = BASE64
        .decode(encoded)
        .context("invalid base64 in encapped_key")?;

    Ok(DecodedEncappedKey {
        suite: HpkeSuiteId {
            kem_id,
            kdf_id,
            aead_id,
        },
        key_id,
        enc,
    })
}

/// Parse one four-digit lowercase-hex codepoint field of a suite tag.
fn parse_codepoint(part: Option<&str>, what: &str) -> Result<u16> {
    let text = part.with_context(|| format!("encapped_key suite tag is missing {what}"))?;
    if text.len() != 4 {
        bail!("encapped_key suite tag has malformed {what} (expected 4 hex digits)");
    }
    u16::from_str_radix(text, 16)
        .with_context(|| format!("encapped_key suite tag has malformed {what}"))
}

// ============================================================================
// HPKE Implementation (Production)
// ============================================================================

/// One loaded document key pair and everything derived from it.
struct LoadedKey {
    /// Derived from the public key; see [`DocumentKeyId`].
    id: DocumentKeyId,
    /// Suite the key pair belongs to.
    suite_id: HpkeSuiteId,
    /// Resolved implementation of `suite_id`.
    suite: &'static dyn Hpke,
    public_key: HpkePublicKey,
    private_key: HpkePrivateKey,
    /// Blind-index key derived from `public_key`.
    hmac_key: Zeroizing<Vec<u8>>,
}

impl LoadedKey {
    fn new(
        suite_id: HpkeSuiteId,
        public_key: HpkePublicKey,
        private_key: HpkePrivateKey,
    ) -> Result<Self> {
        let suite = suite_for(suite_id)?;
        let hmac_key = derive_hmac_key(&public_key.0)?;
        Ok(Self {
            id: DocumentKeyId::derive(&public_key.0),
            suite_id,
            suite,
            public_key,
            private_key,
            hmac_key: Zeroizing::new(hmac_key),
        })
    }

    fn hmac_index(&self, value: &str) -> String {
        let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &self.hmac_key);
        let tag = aws_lc_rs::hmac::sign(&key, value.as_bytes());
        URL_SAFE_NO_PAD.encode(tag.as_ref())
    }

    fn tag(&self) -> KeyTag {
        KeyTag {
            key_id: self.id.clone(),
            tag_prefix: self.suite_id.tag_prefix(Some(&self.id)),
        }
    }
}

/// Production crypto using HPKE (RFC 9180). New writes are sealed under the
/// primary key's suite (currently always DHKEM(P-384) + HKDF-SHA384 +
/// AES-256-GCM); reads resolve each row's suite and key from its tag.
///
/// A public key is used for `seal()` (no KMS call needed). The private keys
/// are used for `open()` (decrypted from KMS on startup). Each HMAC key is
/// derived from its public key via HKDF so that writers can compute index
/// values without access to the private key.
pub(crate) struct HpkeDocumentCrypto {
    /// The only key new rows are sealed and indexed under.
    primary: LoadedKey,
    /// Keys that only open and find rows written before a rotation.
    secondary: Vec<LoadedKey>,
    /// Whether written rows name their key; see [`Self::name_key_on_write`].
    names_key: bool,
}

impl std::fmt::Debug for HpkeDocumentCrypto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HpkeDocumentCrypto")
            .field("suite_id", &format_args!("{}", self.primary.suite_id))
            .field("primary_key", &format_args!("{}", self.primary.id))
            .field(
                "secondary_keys",
                &self
                    .secondary
                    .iter()
                    .map(|k| k.id.as_str())
                    .collect::<Vec<_>>(),
            )
            .field("private_keys", &"[REDACTED]")
            .field("hmac_keys", &"[REDACTED]")
            .finish()
    }
}

impl HpkeDocumentCrypto {
    /// Create a new HPKE document crypto instance whose primary key pair
    /// belongs to `suite_id`, with no secondary keys.
    ///
    /// # Errors
    ///
    /// Returns an error if the suite is unsupported or the HMAC key
    /// derivation fails.
    pub(crate) fn new(
        suite_id: HpkeSuiteId,
        public_key: HpkePublicKey,
        private_key: HpkePrivateKey,
    ) -> Result<Self> {
        Ok(Self {
            primary: LoadedKey::new(suite_id, public_key, private_key)?,
            secondary: Vec::new(),
            names_key: false,
        })
    }

    /// Load a secondary key: one that opens rows and matches index values but
    /// never seals or indexes a new row.
    ///
    /// Returns `false`, loading nothing, when the key is already loaded: the
    /// same key listed twice is one key, and must not start a rotation.
    ///
    /// # Errors
    ///
    /// Returns an error if the suite is unsupported or the HMAC key
    /// derivation fails.
    pub(crate) fn add_secondary_key(
        &mut self,
        suite_id: HpkeSuiteId,
        public_key: HpkePublicKey,
        private_key: HpkePrivateKey,
    ) -> Result<bool> {
        let key = LoadedKey::new(suite_id, public_key, private_key)?;
        if self.loaded().any(|loaded| loaded.id == key.id) {
            return Ok(false);
        }
        self.secondary.push(key);
        // The re-seal pass finds its work by the primary key's ID in each
        // row, so rows must name their key while a secondary key is loaded.
        self.names_key = true;
        Ok(true)
    }

    /// ID of the key new rows are sealed under.
    pub(crate) fn primary_key_id(&self) -> &DocumentKeyId {
        &self.primary.id
    }

    /// IDs of the secondary keys.
    pub(crate) fn secondary_key_ids(&self) -> impl Iterator<Item = &DocumentKeyId> {
        self.secondary.iter().map(|key| &key.id)
    }

    /// Every loaded key, the primary key first.
    fn loaded(&self) -> impl Iterator<Item = &LoadedKey> {
        std::iter::once(&self.primary).chain(&self.secondary)
    }

    /// Make every written row name the key that sealed it.
    ///
    /// Startup calls this when the keys come from the `document_keys`
    /// configuration list. A server that predates key IDs reads neither that
    /// list nor a row that names its key, so a deployment still on the single
    /// `document_key` block keeps writing rows such a server can read.
    pub(crate) fn name_key_on_write(&mut self) {
        self.names_key = true;
    }

    /// Build an instance with a freshly generated key, for tests needing real
    /// at-rest encryption (`is_encrypted() == true`).
    #[cfg(any(test, feature = "test-utils"))]
    #[expect(clippy::expect_used, reason = "test-only key generation")]
    #[must_use]
    pub(crate) fn generate_for_test() -> Self {
        let (public_key, private_key) = suite_for(SUITE_DHKEM_P384_SHA384_AES256)
            .expect("default HPKE suite is always supported")
            .generate_key_pair()
            .expect("generate HPKE test key pair");
        Self::new(
            SUITE_DHKEM_P384_SHA384_AES256,
            public_key,
            private_key.secret_bytes().to_vec().into(),
        )
        .expect("build HPKE test crypto")
    }

    /// An instance holding the same keys as `self`, for tests that stand up a
    /// second store over one database.
    #[cfg(test)]
    #[expect(clippy::expect_used, reason = "test-only key handling")]
    #[must_use]
    pub(crate) fn clone_for_test(&self) -> Self {
        let copy = |key: &LoadedKey| {
            LoadedKey::new(
                key.suite_id,
                HpkePublicKey(key.public_key.0.clone()),
                key.private_key.secret_bytes().to_vec().into(),
            )
            .expect("copy HPKE test key")
        };
        Self {
            primary: copy(&self.primary),
            secondary: self.secondary.iter().map(copy).collect(),
            names_key: self.names_key,
        }
    }

    /// The instance an operator gets by rotating `self` to a freshly
    /// generated primary key: every key of `self` becomes a secondary key.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn rotated_for_test(&self) -> Self {
        let old = self.clone_for_test();
        let mut rotated = Self::generate_for_test();
        rotated.names_key = true;
        rotated.secondary.push(old.primary);
        rotated.secondary.extend(old.secondary);
        rotated
    }

    /// The instance an operator gets by adding a freshly generated secondary
    /// key, before that key becomes the primary key.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_new_secondary_key_for_test(&self) -> Self {
        let mut staged = self.clone_for_test();
        staged.names_key = true;
        staged.secondary.push(Self::generate_for_test().primary);
        staged
    }

    /// The instance an operator gets by removing every secondary key.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn without_secondary_keys_for_test(&self) -> Self {
        let mut only = self.clone_for_test();
        only.secondary.clear();
        only
    }
}

impl DocumentCrypto for HpkeDocumentCrypto {
    fn seal(&self, info: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<EncryptedDocument> {
        let (enc, ciphertext) = self
            .primary
            .suite
            .seal(info, aad, plaintext, &self.primary.public_key)
            .map_err(|e| anyhow::anyhow!("HPKE seal failed: {e}"))?;

        let key_id = self.names_key.then_some(&self.primary.id);
        Ok(EncryptedDocument {
            encapped_key: Some(self.primary.suite_id.encode_encapped_key(key_id, &enc.0)),
            data: BASE64.encode(&ciphertext),
        })
    }

    fn open(&self, info: &[u8], aad: &[u8], doc: &EncryptedDocument) -> Result<Vec<u8>> {
        let enc_value = doc
            .encapped_key
            .as_ref()
            .context("encrypted document missing encapped_key")?;
        let decoded = decode_encapped_key(enc_value)?;
        // Resolve the suite before anything else, so a row from a newer
        // server reports its unsupported suite rather than a missing key.
        suite_for(decoded.suite)?;
        let enc = rustls::crypto::hpke::EncapsulatedSecret(decoded.enc);

        let ciphertext = BASE64
            .decode(&doc.data)
            .context("invalid base64 in ciphertext")?;

        if let Some(key_id) = &decoded.key_id {
            let key = self
                .loaded()
                .find(|key| key.id == *key_id)
                .with_context(|| {
                    format!("document was sealed with document key {key_id}, which is not loaded")
                })?;
            if key.suite_id != decoded.suite {
                bail!(
                    "document names document key {key_id} under a suite ({}) the key does not \
                     belong to",
                    decoded.suite
                );
            }
            return key
                .suite
                .open(&enc, info, aad, &ciphertext, &key.private_key)
                .map_err(|e| anyhow::anyhow!("HPKE open failed: {e}"));
        }

        // The row names no key: it predates key IDs, or was written while
        // one key was loaded. Try each loaded key of its suite, the primary key
        // first. A wrong key fails AEAD authentication, so the first success
        // is the key that sealed it.
        let mut last_error = None;
        for key in self.loaded().filter(|key| key.suite_id == decoded.suite) {
            match key
                .suite
                .open(&enc, info, aad, &ciphertext, &key.private_key)
            {
                Ok(plaintext) => return Ok(plaintext),
                Err(e) => last_error = Some(e),
            }
        }
        match last_error {
            Some(e) => Err(anyhow::anyhow!("HPKE open failed: {e}")),
            None => bail!(
                "no loaded document key belongs to suite ({})",
                decoded.suite
            ),
        }
    }

    fn hmac_index(&self, value: &str) -> String {
        self.primary.hmac_index(value)
    }

    fn hmac_index_candidates(&self, value: &str) -> Vec<String> {
        let mut candidates = Vec::with_capacity(self.secondary.len().saturating_add(1));
        for key in self.loaded() {
            let candidate = key.hmac_index(value);
            if !candidates.contains(&candidate) {
                candidates.push(candidate);
            }
        }
        candidates
    }

    fn keys(&self) -> Option<DocumentKeys> {
        Some(DocumentKeys {
            primary: self.primary.tag(),
            secondary: self.secondary.iter().map(LoadedKey::tag).collect(),
        })
    }

    fn is_encrypted(&self) -> bool {
        true
    }
}

// ============================================================================
// HMAC Key Derivation
// ============================================================================

/// Derive a 32-byte HMAC key from the public key using HKDF-SHA384.
///
/// `HKDF-SHA384(salt=SHA384(public_key), ikm=public_key, info="vouch-index-hmac")` → 32 bytes.
///
/// The public key is used as IKM intentionally: the HMAC key enables
/// deterministic blind indexing (equality lookups without decryption),
/// not confidentiality. Anyone with the public key can compute index
/// values — this is by design, so that writers can index documents
/// without access to the private key.
fn derive_hmac_key(public_key: &[u8]) -> Result<Vec<u8>> {
    use aws_lc_rs::digest;
    use aws_lc_rs::hkdf;

    let pk_hash = digest::digest(&digest::SHA384, public_key);
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA384, pk_hash.as_ref());
    let prk = salt.extract(public_key);

    let mut hmac_key = Zeroizing::new([0u8; 32]);
    prk.expand(&[b"vouch-index-hmac"], HkdfLen(32))
        .map_err(|_| anyhow::anyhow!("HKDF expand failed"))?
        .fill(&mut *hmac_key)
        .map_err(|_| anyhow::anyhow!("HKDF fill failed"))?;

    Ok(hmac_key.to_vec())
}

/// Helper type that implements `KeyType` for a fixed-length output.
struct HkdfLen(usize);

impl aws_lc_rs::hkdf::KeyType for HkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

// ============================================================================
// DER-to-HPKE Key Conversion
// ============================================================================

/// Extract an HPKE key pair from a DER-encoded ECPrivateKey (SEC1/RFC 5915).
///
/// Uses `aws_lc_rs::agreement::PrivateKey` to parse the DER and extract
/// the raw P-384 scalar and uncompressed public point, then wraps them
/// in rustls HPKE types.
///
/// # Errors
///
/// Returns an error if the DER is malformed, the key is not P-384,
/// or the extracted key sizes are unexpected.
pub(crate) fn p384_hpke_keys_from_private_key_der(
    der: &[u8],
) -> Result<(HpkePublicKey, HpkePrivateKey)> {
    use aws_lc_rs::agreement;
    use aws_lc_rs::encoding::AsBigEndian;

    let private_key = agreement::PrivateKey::from_private_key_der(&agreement::ECDH_P384, der)
        .map_err(|e| anyhow::anyhow!("failed to parse DER as P-384 ECPrivateKey: {e}"))?;

    let scalar: aws_lc_rs::encoding::EcPrivateKeyBin = private_key
        .as_be_bytes()
        .map_err(|e| anyhow::anyhow!("failed to extract P-384 private key scalar: {e}"))?;
    if scalar.as_ref().len() != 48 {
        bail!(
            "unexpected P-384 private key length: {} (expected 48)",
            scalar.as_ref().len()
        );
    }

    let public_point = private_key
        .compute_public_key()
        .map_err(|e| anyhow::anyhow!("failed to compute P-384 public key: {e}"))?;
    if public_point.as_ref().len() != 97 {
        bail!(
            "unexpected P-384 public key length: {} (expected 97)",
            public_point.as_ref().len()
        );
    }
    if public_point.as_ref().first().copied() != Some(0x04) {
        bail!("P-384 public key is not in uncompressed point format");
    }

    let hpke_private = HpkePrivateKey::from(scalar.as_ref().to_vec());
    let hpke_public = HpkePublicKey(public_point.as_ref().to_vec());

    Ok((hpke_public, hpke_private))
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    reason = "test code: panic on assertion failure is acceptable"
)]
mod tests {
    use super::*;

    #[test]
    fn plaintext_roundtrip() {
        let crypto = PlaintextDocumentCrypto;
        let plaintext = b"hello, world";

        let sealed = crypto.seal(b"user", b"doc-123", plaintext).unwrap();
        assert!(sealed.encapped_key.is_none());
        assert_eq!(sealed.data, "hello, world");

        let opened = crypto.open(b"user", b"doc-123", &sealed).unwrap();
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn plaintext_hmac_index_is_identity() {
        let crypto = PlaintextDocumentCrypto;
        assert_eq!(crypto.hmac_index("test@example.com"), "test@example.com");
    }

    #[test]
    fn hpke_roundtrip() {
        let crypto = make_test_crypto();

        let plaintext = b"{\"email\":\"test@example.com\"}";
        let sealed = crypto.seal(b"user", b"doc-123", plaintext).unwrap();

        assert!(sealed.encapped_key.is_some());
        assert_ne!(sealed.data, String::from_utf8_lossy(plaintext));

        let opened = crypto.open(b"user", b"doc-123", &sealed).unwrap();
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn hpke_aad_binding() {
        let crypto = make_test_crypto();

        let plaintext = b"secret data";
        let sealed = crypto.seal(b"user", b"doc-123", plaintext).unwrap();

        // Opening with different AAD (different doc ID) should fail
        let result = crypto.open(b"user", b"doc-456", &sealed);
        assert!(result.is_err());
    }

    #[test]
    fn hpke_info_binding() {
        let crypto = make_test_crypto();

        let plaintext = b"secret data";
        let sealed = crypto.seal(b"user", b"doc-123", plaintext).unwrap();

        // Opening with different info (different doc type) should fail
        let result = crypto.open(b"session", b"doc-123", &sealed);
        assert!(result.is_err());
    }

    #[test]
    fn hpke_hmac_index_deterministic() {
        let crypto = make_test_crypto();

        let a = crypto.hmac_index("test@example.com");
        let b = crypto.hmac_index("test@example.com");
        assert_eq!(a, b);

        let c = crypto.hmac_index("other@example.com");
        assert_ne!(a, c);
    }

    #[test]
    fn hpke_hmac_index_differs_across_keys() {
        let crypto1 = make_test_crypto();
        let crypto2 = make_test_crypto();

        let a = crypto1.hmac_index("test@example.com");
        let b = crypto2.hmac_index("test@example.com");
        assert_ne!(a, b);
    }

    #[test]
    fn hpke_each_seal_produces_different_ciphertext() {
        let crypto = make_test_crypto();

        let plaintext = b"same data";
        let sealed1 = crypto.seal(b"user", b"doc-123", plaintext).unwrap();
        let sealed2 = crypto.seal(b"user", b"doc-123", plaintext).unwrap();

        // Ephemeral keys differ per seal
        assert_ne!(sealed1.encapped_key, sealed2.encapped_key);
        assert_ne!(sealed1.data, sealed2.data);

        // Both still decrypt to the same plaintext
        let opened1 = crypto.open(b"user", b"doc-123", &sealed1).unwrap();
        let opened2 = crypto.open(b"user", b"doc-123", &sealed2).unwrap();
        assert_eq!(opened1, plaintext);
        assert_eq!(opened2, plaintext);
    }

    #[test]
    fn p384_key_sizes() {
        use rustls::crypto::hpke::Hpke;

        let suite = &rustls::crypto::aws_lc_rs::hpke::DH_KEM_P384_HKDF_SHA384_AES_256;
        let (pub_key, priv_key) = suite.generate_key_pair().unwrap();

        assert_eq!(pub_key.0.len(), 97); // uncompressed P-384
        assert_eq!(priv_key.secret_bytes().len(), 48); // P-384 scalar
    }

    // RFC 5915 Section 3: "EC private key information SHALL have ASN.1 type ECPrivateKey:"
    #[test]
    fn p384_der_roundtrip() {
        // Generate a P-384 key pair via agreement API, export as DER,
        // then parse it back with our function
        use aws_lc_rs::agreement;
        use aws_lc_rs::encoding::AsDer;

        let private_key = agreement::PrivateKey::generate(&agreement::ECDH_P384).unwrap();
        let der: aws_lc_rs::encoding::EcPrivateKeyRfc5915Der = private_key.as_der().unwrap();
        let (pub_key, priv_key) = p384_hpke_keys_from_private_key_der(der.as_ref()).unwrap();

        assert_eq!(pub_key.0.len(), 97);
        assert_eq!(priv_key.secret_bytes().len(), 48);

        // Verify the extracted keys work for HPKE
        let crypto =
            HpkeDocumentCrypto::new(SUITE_DHKEM_P384_SHA384_AES256, pub_key, priv_key).unwrap();
        let sealed = crypto.seal(b"test", b"aad", b"hello").unwrap();
        let opened = crypto.open(b"test", b"aad", &sealed).unwrap();
        assert_eq!(opened, b"hello");
    }

    #[test]
    fn hpke_open_rejects_null_encapped_key() {
        let crypto = make_test_crypto();
        let doc = EncryptedDocument {
            encapped_key: None,
            data: "hello".to_string(),
        };
        let err = crypto.open(b"user", b"doc-1", &doc).unwrap_err();
        assert!(
            format!("{err:#}").contains("encapped_key"),
            "expected encapped_key error, got: {err:#}"
        );
    }

    #[test]
    fn hpke_open_rejects_null_encapped_key_with_injected_payload() {
        // Guards against the privilege-escalation scenario from issue #387: an attacker
        // with DB write access sets encapped_key=NULL and injects an admin payload.
        // The error must not echo the injected data (defense against future log
        // regressions that include doc.data in error context).
        let crypto = make_test_crypto();
        let doc = EncryptedDocument {
            encapped_key: None,
            data: r#"{"is_org_admin":true}"#.to_string(),
        };
        let err = crypto.open(b"user", b"doc-123", &doc).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("encapped_key"));
        assert!(
            !msg.contains("is_org_admin"),
            "error must not echo injected payload: {msg}"
        );
    }

    #[test]
    fn hpke_open_invalid_base64_in_encapped_key() {
        let crypto = make_test_crypto();
        let doc = EncryptedDocument {
            encapped_key: Some("not-valid-base64!!!".to_string()),
            data: BASE64.encode(b"ciphertext"),
        };
        let err = crypto.open(b"user", b"doc-1", &doc).unwrap_err();
        assert!(
            format!("{err:#}").contains("base64"),
            "expected base64 error, got: {err:#}"
        );
    }

    #[test]
    fn hpke_open_invalid_base64_in_data() {
        let crypto = make_test_crypto();
        // Valid base64 for encapped_key but garbage for data
        let doc = EncryptedDocument {
            encapped_key: Some(BASE64.encode(b"fake-encapped-key")),
            data: "not-valid-base64!!!".to_string(),
        };
        let err = crypto.open(b"user", b"doc-1", &doc).unwrap_err();
        assert!(
            format!("{err:#}").contains("base64"),
            "expected base64 error, got: {err:#}"
        );
    }

    // RFC 9180 Section 9.3: "The KDF SHOULD at least have the security level of the KEM and
    // SHOULD at least have the security level provided by the PSK."
    #[test]
    fn seal_emits_suite_tagged_encapped_key() {
        let crypto = make_test_crypto();
        let sealed = crypto.seal(b"user", b"doc-123", b"payload").unwrap();
        let encapped = sealed.encapped_key.unwrap();
        assert!(
            encapped.starts_with("hpke:0011:0002:0002:"),
            "expected suite-tagged encapped_key, got: {encapped}"
        );
    }

    #[test]
    fn open_accepts_legacy_untagged_encapped_key() {
        // Rows written before suite tagging stored the encapped key as plain
        // base64. Stripping the tag from a fresh seal reproduces that format
        // exactly; it must decrypt via the LEGACY_SUITE fallback.
        let crypto = make_test_crypto();
        let plaintext = b"legacy row";
        let sealed = crypto.seal(b"user", b"doc-123", plaintext).unwrap();

        let tagged = sealed.encapped_key.unwrap();
        let bare_base64 = tagged.rsplit(':').next().unwrap().to_string();
        assert!(!bare_base64.contains(':'));
        let legacy = EncryptedDocument {
            encapped_key: Some(bare_base64),
            data: sealed.data,
        };

        let opened = crypto.open(b"user", b"doc-123", &legacy).unwrap();
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn open_rejects_unknown_suite_tag() {
        let crypto = make_test_crypto();
        let sealed = crypto.seal(b"user", b"doc-123", b"payload").unwrap();
        let tagged = sealed.encapped_key.unwrap();

        // Re-tag with ML-KEM-768 (0x0041, draft-ietf-hpke-pq), which this
        // build does not support.
        let bare_base64 = tagged.rsplit(':').next().unwrap();
        let foreign = EncryptedDocument {
            encapped_key: Some(format!("hpke:0041:0002:0002:{bare_base64}")),
            data: sealed.data.clone(),
        };

        let err = crypto.open(b"user", b"doc-123", &foreign).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("unsupported HPKE suite") && msg.contains("0x0041"),
            "expected unsupported-suite error naming the codepoint, got: {msg}"
        );
    }

    #[test]
    fn open_rejects_malformed_suite_tag() {
        let crypto = make_test_crypto();
        let sealed = crypto.seal(b"user", b"doc-123", b"payload").unwrap();

        for bad in [
            "hpke:11:0002:0002:AAAA",   // codepoint not 4 digits
            "hpke:zzzz:0002:0002:AAAA", // codepoint not hex
            "hpke:0011:0002:0002",      // key material missing
            "hpke:0011:0002",           // fields missing
        ] {
            let doc = EncryptedDocument {
                encapped_key: Some(bad.to_string()),
                data: sealed.data.clone(),
            };
            let err = crypto.open(b"user", b"doc-123", &doc).unwrap_err();
            let msg = format!("{err:#}");
            assert!(
                msg.contains("suite tag"),
                "expected suite-tag error for {bad:?}, got: {msg}"
            );
        }
    }

    #[test]
    fn encode_decode_encapped_key_roundtrip() {
        let suite = HpkeSuiteId {
            kem_id: 0x0051, // MLKEM1024-P384 (draft-ietf-hpke-pq)
            kdf_id: 0x0011, // SHAKE256
            aead_id: 0x0002,
        };
        let bytes = vec![0u8, 1, 2, 255];
        let encoded = suite.encode_encapped_key(None, &bytes);
        let decoded = decode_encapped_key(&encoded).unwrap();
        assert_eq!(decoded.suite, suite);
        assert_eq!(decoded.key_id, None);
        assert_eq!(decoded.enc, bytes);

        let key_id = DocumentKeyId::derive(b"some public key");
        let encoded = suite.encode_encapped_key(Some(&key_id), &bytes);
        let decoded = decode_encapped_key(&encoded).unwrap();
        assert_eq!(decoded.suite, suite);
        assert_eq!(decoded.key_id, Some(key_id));
        assert_eq!(decoded.enc, bytes);
    }

    #[test]
    fn single_key_seal_names_no_key() {
        // A server that predates key IDs must be able to read what a
        // deployment with one key writes.
        let crypto = make_test_crypto();
        let sealed = crypto.seal(b"user", b"doc-123", b"payload").unwrap();
        assert_eq!(DocumentKeyId::named_in(&sealed.encapped_key.unwrap()), None);
    }

    #[test]
    fn seal_names_the_primary_key_while_a_secondary_is_loaded() {
        let old = make_test_crypto();
        let rotated = old.rotated_for_test();
        let sealed = rotated.seal(b"user", b"doc-123", b"payload").unwrap();
        let encapped = sealed.encapped_key.clone().unwrap();

        assert_eq!(
            DocumentKeyId::named_in(&encapped).as_ref(),
            Some(rotated.primary_key_id())
        );
        assert!(encapped.starts_with(&rotated.keys().unwrap().primary.tag_prefix));
        assert_eq!(
            rotated.open(b"user", b"doc-123", &sealed).unwrap(),
            b"payload"
        );
    }

    #[test]
    fn name_key_on_write_applies_with_one_key_loaded() {
        let mut crypto = make_test_crypto();
        crypto.name_key_on_write();
        let sealed = crypto.seal(b"user", b"doc-123", b"payload").unwrap();
        assert_eq!(
            DocumentKeyId::named_in(&sealed.encapped_key.clone().unwrap()).as_ref(),
            Some(crypto.primary_key_id())
        );
        assert_eq!(
            crypto.open(b"user", b"doc-123", &sealed).unwrap(),
            b"payload"
        );
    }

    #[test]
    fn secondary_key_opens_rows_it_sealed_as_primary() {
        let old = make_test_crypto();
        // One row naming no key, one naming the old key.
        let unnamed = old.seal(b"user", b"doc-1", b"before").unwrap();
        let named = old
            .with_new_secondary_key_for_test()
            .seal(b"user", b"doc-2", b"staged")
            .unwrap();

        let rotated = old.rotated_for_test();
        assert_eq!(
            rotated.open(b"user", b"doc-1", &unnamed).unwrap(),
            b"before"
        );
        assert_eq!(rotated.open(b"user", b"doc-2", &named).unwrap(), b"staged");
    }

    #[test]
    fn a_secondary_key_never_seals() {
        let old = make_test_crypto();
        let rotated = old.rotated_for_test();
        let sealed = rotated.seal(b"user", b"doc-1", b"payload").unwrap();
        assert!(
            old.open(b"user", b"doc-1", &sealed).is_err(),
            "a row written after the rotation must not be readable by the old key alone"
        );
    }

    #[test]
    fn open_names_the_missing_key() {
        let old = make_test_crypto();
        let sealed = old
            .with_new_secondary_key_for_test()
            .seal(b"user", b"doc-1", b"payload")
            .unwrap();

        let other = make_test_crypto();
        let msg = format!("{:#}", other.open(b"user", b"doc-1", &sealed).unwrap_err());
        assert!(
            msg.contains(old.primary_key_id().as_str()) && msg.contains("not loaded"),
            "error must name the key the row needs, got: {msg}"
        );
    }

    #[test]
    fn index_candidates_cover_every_loaded_key_primary_first() {
        let old = make_test_crypto();
        let rotated = old.rotated_for_test();

        let candidates = rotated.hmac_index_candidates("a@example.com");
        assert_eq!(
            candidates,
            vec![
                rotated.hmac_index("a@example.com"),
                old.hmac_index("a@example.com")
            ]
        );
        assert_eq!(
            old.hmac_index_candidates("a@example.com"),
            vec![old.hmac_index("a@example.com")]
        );
    }

    #[test]
    fn loading_a_key_twice_loads_it_once() {
        let crypto = make_test_crypto();
        let mut again = crypto.clone_for_test();
        let copy = crypto.clone_for_test();
        let added = again
            .add_secondary_key(
                copy.primary.suite_id,
                HpkePublicKey(copy.primary.public_key.0.clone()),
                copy.primary.private_key.secret_bytes().to_vec().into(),
            )
            .unwrap();
        assert!(!added);
        assert!(again.keys().unwrap().secondary.is_empty());
        // One key loaded, so no rotation starts and no key is named.
        let sealed = again.seal(b"user", b"doc-1", b"payload").unwrap();
        assert_eq!(DocumentKeyId::named_in(&sealed.encapped_key.unwrap()), None);
    }

    #[test]
    fn key_id_is_stable_and_distinct() {
        let a = DocumentKeyId::derive(b"public key a");
        assert_eq!(a, DocumentKeyId::derive(b"public key a"));
        assert_ne!(a, DocumentKeyId::derive(b"public key b"));
        assert_eq!(a.as_str().len(), 16);
        // Pinned: the derivation is stored in every row that names a key.
        assert_eq!(DocumentKeyId::derive(b"").as_str(), KEY_ID_OF_EMPTY_INPUT);
    }

    #[test]
    fn named_key_pattern_matches_named_tags_only() {
        // The store uses this as a SQL LIKE pattern: `_` is one character,
        // `%` any run. Check the shape against both tag forms.
        let like = |value: &str| {
            let (fixed, _) = NAMED_KEY_LIKE_PATTERN.split_once('%').unwrap();
            value.len() >= fixed.len()
                && fixed
                    .chars()
                    .zip(value.chars())
                    .all(|(p, v)| p == '_' || p == v)
        };
        let old = make_test_crypto();
        let unnamed = old.seal(b"user", b"d", b"x").unwrap().encapped_key.unwrap();
        let named = old
            .rotated_for_test()
            .seal(b"user", b"d", b"x")
            .unwrap()
            .encapped_key
            .unwrap();
        assert!(like(&named));
        assert!(!like(&unnamed));
    }

    #[test]
    fn open_rejects_malformed_key_id() {
        let crypto = make_test_crypto();
        let sealed = crypto.seal(b"user", b"doc-123", b"payload").unwrap();
        for bad in [
            "hpke:0011:0002:0002:abc:AAAA",                   // key ID too short
            "hpke:0011:0002:0002:ABCDEF0123456789:AAAA",      // key ID not lowercase
            "hpke:0011:0002:0002:0123456789abcdef:AAAA:AAAA", // too many fields
        ] {
            let doc = EncryptedDocument {
                encapped_key: Some(bad.to_string()),
                data: sealed.data.clone(),
            };
            let msg = format!("{:#}", crypto.open(b"user", b"doc-123", &doc).unwrap_err());
            assert!(
                msg.contains("suite tag"),
                "expected suite-tag error for {bad:?}, got: {msg}"
            );
        }
    }

    // RFC 5480 Section 2: "The subjectPublicKey from SubjectPublicKeyInfo is
    // the ECC public key."
    #[test]
    fn spki_key_id_matches_the_loaded_key_id() {
        use aws_lc_rs::agreement;
        use aws_lc_rs::encoding::{AsDer, EcPrivateKeyRfc5915Der, PublicKeyX509Der};

        let private_key = agreement::PrivateKey::generate(&agreement::ECDH_P384).unwrap();
        let spki: PublicKeyX509Der = private_key.compute_public_key().unwrap().as_der().unwrap();
        let der: EcPrivateKeyRfc5915Der = private_key.as_der().unwrap();
        let (public_key, private_key) = p384_hpke_keys_from_private_key_der(der.as_ref()).unwrap();
        let loaded =
            HpkeDocumentCrypto::new(SUITE_DHKEM_P384_SHA384_AES256, public_key, private_key)
                .unwrap();

        assert_eq!(
            &DocumentKeyId::from_p384_spki_der(spki.as_ref()).unwrap(),
            loaded.primary_key_id()
        );
        assert!(DocumentKeyId::from_p384_spki_der(b"not a key").is_err());
    }

    const KEY_ID_OF_EMPTY_INPUT: &str = "3d94042f58415151";

    fn make_test_crypto() -> HpkeDocumentCrypto {
        HpkeDocumentCrypto::generate_for_test()
    }
}
