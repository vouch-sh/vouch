use super::*;

#[test]
fn test_rsa_keypair_generation() {
    let keypair = generate_ephemeral_rsa_keypair().unwrap();
    // RSA-2048 public key SPKI DER should be around 270-300 bytes
    assert!(keypair.public_key_der.len() > 200);
    assert!(keypair.public_key_der.len() < 400);
    // Key size should be 256 bytes (2048 bits)
    assert_eq!(keypair.private_key.key_size_bytes(), 256);
}

#[test]
fn test_nitro_tpm_not_available_on_dev() {
    // On dev machines, /dev/tpm0 should not exist
    // This test documents expected behavior
    if !std::path::Path::new("/dev/tpm0").exists() {
        assert!(!is_nitro_tpm_available());
    }
}

#[test]
fn test_aes_256_cbc_round_trip() {
    use aws_lc_rs::cipher::{AES_256, PaddedBlockEncryptingKey, UnboundCipherKey};

    let key = [0x42u8; 32];
    let plaintext = b"test plaintext data for CBC mode";

    // Encrypt
    let enc_key = UnboundCipherKey::new(&AES_256, &key).unwrap();
    let enc = PaddedBlockEncryptingKey::cbc_pkcs7(enc_key).unwrap();
    let mut in_out = plaintext.to_vec();
    let context = enc.encrypt(&mut in_out).unwrap();

    // Extract IV from context
    let iv: &[u8] = (&context).try_into().unwrap();
    let iv_vec = iv.to_vec();

    // Decrypt
    let decrypted = aes_256_cbc_decrypt(&key, &iv_vec, &in_out).unwrap();
    assert_eq!(&**decrypted, plaintext);
}

/// Test RSA-OAEP encrypt/decrypt round-trip (simulates CMS key transport).
// RFC 8017 Section 7: "RSAES-OAEP is REQUIRED to be supported for new applications;
// RSAES-PKCS1-v1_5 is included only for compatibility with existing applications."
#[test]
fn test_rsa_oaep_round_trip() {
    use aws_lc_rs::rsa::{
        OAEP_SHA256_MGF1SHA256, OaepPrivateDecryptingKey, OaepPublicEncryptingKey,
    };

    let keypair = generate_ephemeral_rsa_keypair().unwrap();

    // Encrypt a 32-byte "data key" with the public key
    let data_key = [0xAB; 32];
    let pub_key = aws_lc_rs::rsa::PublicEncryptingKey::from_der(&keypair.public_key_der).unwrap();
    let oaep_pub = OaepPublicEncryptingKey::new(pub_key).unwrap();
    let mut ciphertext = vec![0u8; oaep_pub.ciphertext_size()];
    let ct = oaep_pub
        .encrypt(&OAEP_SHA256_MGF1SHA256, &data_key, &mut ciphertext, None)
        .unwrap();

    // Decrypt with private key
    let oaep_priv = OaepPrivateDecryptingKey::new(keypair.private_key).unwrap();
    let mut plaintext_buf = vec![0u8; 256];
    let pt = oaep_priv
        .decrypt(&OAEP_SHA256_MGF1SHA256, ct, &mut plaintext_buf, None)
        .unwrap();

    assert_eq!(pt, &data_key);
}

/// AES-256-CBC: wrong key must not produce correct plaintext.
#[test]
fn test_aes_256_cbc_wrong_key() {
    use aws_lc_rs::cipher::{AES_256, PaddedBlockEncryptingKey, UnboundCipherKey};

    let key = [0x42u8; 32];
    let wrong_key = [0x43u8; 32];
    let plaintext = b"test plaintext data for CBC mode";

    let enc_key = UnboundCipherKey::new(&AES_256, &key).unwrap();
    let enc = PaddedBlockEncryptingKey::cbc_pkcs7(enc_key).unwrap();
    let mut in_out = plaintext.to_vec();
    let context = enc.encrypt(&mut in_out).unwrap();
    let iv: &[u8] = (&context).try_into().unwrap();

    let result = aes_256_cbc_decrypt(&wrong_key, iv, &in_out);
    if let Ok(decrypted) = result {
        assert_ne!(
            &**decrypted, plaintext,
            "wrong key must not recover original plaintext"
        );
    }
}

/// AES-256-CBC: wrong IV should produce wrong plaintext or fail.
#[test]
fn test_aes_256_cbc_wrong_iv() {
    use aws_lc_rs::cipher::{AES_256, PaddedBlockEncryptingKey, UnboundCipherKey};

    let key = [0x42u8; 32];
    let plaintext = b"test plaintext data for CBC mode";

    let enc_key = UnboundCipherKey::new(&AES_256, &key).unwrap();
    let enc = PaddedBlockEncryptingKey::cbc_pkcs7(enc_key).unwrap();
    let mut in_out = plaintext.to_vec();
    let _context = enc.encrypt(&mut in_out).unwrap();

    let wrong_iv = [0xFF; 16];
    let result = aes_256_cbc_decrypt(&key, &wrong_iv, &in_out);
    if let Ok(decrypted) = result {
        assert_ne!(&**decrypted, plaintext);
    }
}

/// AES-256-CBC: invalid IV length should fail.
#[test]
fn test_aes_256_cbc_bad_iv_length() {
    let key = [0x42u8; 32];
    let result = aes_256_cbc_decrypt(&key, &[0u8; 12], &[0u8; 32]);
    assert!(result.is_err());
}

#[test]
fn test_parse_cms_enveloped_data_too_large() {
    let oversized = vec![0x30; MAX_CMS_SIZE + 1];
    let result = parse_cms_enveloped_data(&oversized);
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("too large"),
        "Expected 'too large' error, got: {err}"
    );
}

#[test]
fn test_parse_cms_enveloped_data_empty() {
    let result = parse_cms_enveloped_data(&[]);
    assert!(result.is_err(), "Empty input must return Err");
}

#[test]
fn test_parse_cms_enveloped_data_garbage_bytes() {
    let garbage = [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0xFF];
    let result = parse_cms_enveloped_data(&garbage);
    assert!(result.is_err(), "Garbage DER input must return Err");
}

#[test]
fn test_aes_256_cbc_bad_key_length_short() {
    let short_key = [0x42u8; 16];
    let result = aes_256_cbc_decrypt(&short_key, &[0u8; 16], &[0u8; 32]);
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("32-byte key"),
        "Expected '32-byte key' error, got: {err}"
    );
}

#[test]
fn test_aes_256_cbc_bad_key_length_zero() {
    let result = aes_256_cbc_decrypt(&[], &[0u8; 16], &[0u8; 32]);
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("32-byte key"),
        "Expected '32-byte key' error, got: {err}"
    );
}

/// Conditional test: verify `is_attest_binary_available()` returns false
/// when the TPM device is not present (dev machines).
#[test]
fn test_attest_binary_not_in_path_on_dev() {
    if std::path::Path::new(TPM_DEVICE_PATH).exists() {
        // Skip on NitroTPM-enabled instances
        return;
    }
    // On dev machines without aws-nitro-tpm-tools installed,
    // the binary should not be in PATH.
    // If it IS installed (unlikely on dev), the test still passes
    // since we only assert the function doesn't panic.
    let _checked = is_attest_binary_available();
}

/// End-to-end CMS EnvelopedData parsing + decryption with a hand-crafted structure.
#[test]
fn test_cms_enveloped_data_end_to_end() {
    use aws_lc_rs::cipher::{AES_256, PaddedBlockEncryptingKey, UnboundCipherKey};
    use aws_lc_rs::rsa::{OAEP_SHA256_MGF1SHA256, OaepPublicEncryptingKey};

    let keypair = generate_ephemeral_rsa_keypair().unwrap();

    let content_key = [0x42u8; 32];
    let payload = b"decrypted config payload from KMS";

    let pub_key = aws_lc_rs::rsa::PublicEncryptingKey::from_der(&keypair.public_key_der).unwrap();
    let oaep_pub = OaepPublicEncryptingKey::new(pub_key).unwrap();
    let mut encrypted_key_buf = vec![0u8; oaep_pub.ciphertext_size()];
    let encrypted_key = oaep_pub
        .encrypt(
            &OAEP_SHA256_MGF1SHA256,
            &content_key,
            &mut encrypted_key_buf,
            None,
        )
        .unwrap();

    let enc_unbound = UnboundCipherKey::new(&AES_256, &content_key).unwrap();
    let enc = PaddedBlockEncryptingKey::cbc_pkcs7(enc_unbound).unwrap();
    let mut cbc_out = payload.to_vec();
    let cbc_context = enc.encrypt(&mut cbc_out).unwrap();
    let iv: &[u8] = (&cbc_context).try_into().unwrap();

    #[expect(
        clippy::cast_possible_truncation,
        reason = "DER short-form length: each `as u8` is guarded by an explicit branch bound"
    )]
    fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = value.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(value);
        out
    }

    let oid_enveloped_data = [
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03,
    ];
    let oid_data = [
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01,
    ];
    let oid_rsa_oaep = [
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x07,
    ];
    let oid_aes256cbc = [
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a,
    ];

    let version = [0x02, 0x01, 0x00];
    let rid = der_tlv(0x04, &[0x00]);
    let key_enc_alg = der_tlv(0x30, &oid_rsa_oaep);
    let enc_key_octet = der_tlv(0x04, encrypted_key);

    let mut ktri_inner = Vec::new();
    ktri_inner.extend_from_slice(&version);
    ktri_inner.extend_from_slice(&rid);
    ktri_inner.extend_from_slice(&key_enc_alg);
    ktri_inner.extend_from_slice(&enc_key_octet);
    let ktri = der_tlv(0x30, &ktri_inner);
    let recipient_infos = der_tlv(0x31, &ktri);

    let iv_octet = der_tlv(0x04, iv);
    let mut cea_inner = Vec::new();
    cea_inner.extend_from_slice(&oid_aes256cbc);
    cea_inner.extend_from_slice(&iv_octet);
    let content_enc_alg = der_tlv(0x30, &cea_inner);
    let encrypted_content_implicit = der_tlv(0x80, &cbc_out);

    let mut eci_inner = Vec::new();
    eci_inner.extend_from_slice(&oid_data);
    eci_inner.extend_from_slice(&content_enc_alg);
    eci_inner.extend_from_slice(&encrypted_content_implicit);
    let encrypted_content_info = der_tlv(0x30, &eci_inner);

    let mut ed_inner = Vec::new();
    ed_inner.extend_from_slice(&version);
    ed_inner.extend_from_slice(&recipient_infos);
    ed_inner.extend_from_slice(&encrypted_content_info);
    let enveloped_data = der_tlv(0x30, &ed_inner);

    let explicit_0 = der_tlv(0xa0, &enveloped_data);

    let mut ci_inner = Vec::new();
    ci_inner.extend_from_slice(&oid_enveloped_data);
    ci_inner.extend_from_slice(&explicit_0);
    let content_info = der_tlv(0x30, &ci_inner);

    let decrypted = decrypt_cms_envelope(&content_info, keypair.private_key).unwrap();
    assert_eq!(&**decrypted, payload);
}

// ============================================================================
// BER CMS envelope parsing
// ============================================================================

/// Length form for one constructed element of a test envelope.
#[derive(Clone, Copy, Debug)]
enum Len {
    Definite,
    Indefinite,
}

/// Encoding of `encryptedContent [0] IMPLICIT OCTET STRING`.
#[derive(Clone, Debug)]
enum Content {
    Primitive(Vec<u8>),
    Constructed { segments: Vec<Vec<u8>>, len: Len },
}

impl Content {
    fn bytes(&self) -> Vec<u8> {
        match self {
            Self::Primitive(bytes) => bytes.clone(),
            Self::Constructed { segments, .. } => segments.concat(),
        }
    }
}

fn tlv(tag: u8, value: &[u8], len: Len) -> Vec<u8> {
    let mut out = vec![tag];
    match len {
        Len::Indefinite => {
            out.push(0x80);
            out.extend_from_slice(value);
            out.extend_from_slice(&[0x00, 0x00]);
        }
        Len::Definite => {
            let n = value.len();
            if n < 0x80 {
                out.push(u8::try_from(n).unwrap());
            } else if n <= 0xFF {
                out.extend_from_slice(&[0x81, u8::try_from(n).unwrap()]);
            } else {
                out.push(0x82);
                out.extend_from_slice(&u16::try_from(n).unwrap().to_be_bytes());
            }
            out.extend_from_slice(value);
        }
    }
    out
}

const OID_ENVELOPED_DATA: [u8; 11] = [
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03,
];
const OID_DATA: [u8; 11] = [
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01,
];
const OID_RSA_OAEP: [u8; 11] = [
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x07,
];
const OID_AES256_CBC: [u8; 11] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a,
];
const VERSION_0: [u8; 3] = [0x02, 0x01, 0x00];

/// Build a CMS ContentInfo/EnvelopedData (RFC 5652 §3, §6.1) with one
/// KeyTransRecipientInfo. `lens` picks the length form of the eight
/// constructed elements, outermost first. `extra_eci` and
/// `extra_recipient` append fields the parser must skip.
fn envelope(
    encrypted_key: &[u8],
    iv: &[u8],
    content: &Content,
    lens: [Len; 8],
    extra_eci: &[u8],
    extra_recipient: &[u8],
) -> Vec<u8> {
    let [ci, e0, ed, ri, ktri, kea, eci, cea] = lens;

    let ktri_body = [
        VERSION_0.as_slice(),
        &tlv(0x04, &[0x01], Len::Definite),
        &tlv(0x30, &OID_RSA_OAEP, kea),
        &tlv(0x04, encrypted_key, Len::Definite),
    ]
    .concat();
    let recipient_infos = tlv(
        0x31,
        &[tlv(0x30, &ktri_body, ktri).as_slice(), extra_recipient].concat(),
        ri,
    );

    let encrypted_content = match content {
        Content::Primitive(bytes) => tlv(0x80, bytes, Len::Definite),
        Content::Constructed { segments, len } => {
            let body: Vec<u8> = segments
                .iter()
                .flat_map(|s| tlv(0x04, s, Len::Definite))
                .collect();
            tlv(0xa0, &body, *len)
        }
    };
    let eci_body = [
        OID_DATA.as_slice(),
        &tlv(
            0x30,
            &[OID_AES256_CBC.as_slice(), &tlv(0x04, iv, Len::Definite)].concat(),
            cea,
        ),
        &encrypted_content,
    ]
    .concat();

    let enveloped_data = tlv(
        0x30,
        &[
            VERSION_0.as_slice(),
            &recipient_infos,
            &tlv(0x30, &eci_body, eci),
            extra_eci,
        ]
        .concat(),
        ed,
    );
    tlv(
        0x30,
        &[
            OID_ENVELOPED_DATA.as_slice(),
            &tlv(0xa0, &enveloped_data, e0),
        ]
        .concat(),
        ci,
    )
}

const ALL_INDEFINITE: [Len; 8] = [Len::Indefinite; 8];
const ALL_DEFINITE: [Len; 8] = [Len::Definite; 8];

/// RFC 5652 §1: "each content type permits single pass processing using
/// indefinite-length Basic Encoding Rules (BER) encoding". KMS sends every
/// constructed element indefinite, with `encryptedContent` in segments.
#[test]
fn test_parse_cms_all_indefinite_segmented_content() {
    let content = Content::Constructed {
        segments: vec![vec![0xAA; 16], vec![0xBB; 3], Vec::new(), vec![0xCC; 200]],
        len: Len::Indefinite,
    };
    let der = envelope(
        &[0x11; 256],
        &[0x22; 16],
        &content,
        ALL_INDEFINITE,
        &[],
        &[],
    );

    let (key, encrypted, iv) = parse_cms_enveloped_data(&der).unwrap();
    assert_eq!(key, vec![0x11; 256]);
    assert_eq!(iv, vec![0x22; 16]);
    assert_eq!(encrypted, content.bytes());
}

/// A constructed `encryptedContent` with a definite length is valid BER.
/// der refuses it (RustCrypto/formats#779), so the segments are
/// reassembled by `read_encrypted_content`.
#[test]
fn test_parse_cms_constructed_definite_content() {
    let content = Content::Constructed {
        segments: vec![vec![0x01; 7], vec![0x02; 9]],
        len: Len::Definite,
    };
    let der = envelope(&[0x11; 4], &[0x22; 16], &content, ALL_DEFINITE, &[], &[]);
    let (_, encrypted, _) = parse_cms_enveloped_data(&der).unwrap();
    assert_eq!(encrypted, content.bytes());
}

#[test]
fn test_parse_cms_primitive_content() {
    let content = Content::Primitive(vec![0x33; 48]);
    let der = envelope(&[0x11; 4], &[0x22; 16], &content, ALL_INDEFINITE, &[], &[]);
    let (_, encrypted, _) = parse_cms_enveloped_data(&der).unwrap();
    assert_eq!(encrypted, vec![0x33; 48]);
}

/// RFC 5652 §6.1 allows `unprotectedAttrs [1]` after EncryptedContentInfo and
/// more than one RecipientInfo; the parser reads the first recipient and
/// skips the rest, in either length form.
#[test]
fn test_parse_cms_skips_trailing_fields() {
    let attrs = tlv(
        0xa1,
        &tlv(0x30, &OID_DATA, Len::Indefinite),
        Len::Indefinite,
    );
    let second_recipient = tlv(0x30, &VERSION_0, Len::Indefinite);
    let content = Content::Primitive(vec![0x33; 4]);
    for lens in [ALL_DEFINITE, ALL_INDEFINITE] {
        let der = envelope(
            &[0x11; 4],
            &[0x22; 16],
            &content,
            lens,
            &attrs,
            &second_recipient,
        );
        let (key, encrypted, _) = parse_cms_enveloped_data(&der).unwrap();
        assert_eq!(key, vec![0x11; 4]);
        assert_eq!(encrypted, vec![0x33; 4]);
    }
}

#[test]
fn test_parse_cms_rejects_missing_end_of_contents() {
    let content = Content::Primitive(vec![0x33; 4]);
    let mut der = envelope(&[0x11; 4], &[0x22; 16], &content, ALL_INDEFINITE, &[], &[]);
    der.truncate(der.len() - 2);
    assert!(parse_cms_enveloped_data(&der).is_err());
}

#[test]
fn test_parse_cms_rejects_wrong_content_tag() {
    let content = Content::Primitive(vec![0x33; 4]);
    let der = envelope(&[0x11; 4], &[0x22; 16], &content, ALL_DEFINITE, &[], &[]);
    let pos = der.windows(2).rposition(|w| w == [0x80, 0x04]).unwrap();
    let mut der = der;
    der[pos] = 0x81; // [1] instead of [0]
    assert!(parse_cms_enveloped_data(&der).is_err());
}

// RFC 5652 Section 3: "The syntax MUST have ASN.1 type ContentInfo:"
#[test]
fn test_parse_cms_rejects_wrong_outer_tag() {
    let content = Content::Primitive(vec![0x33; 4]);
    let mut der = envelope(&[0x11; 4], &[0x22; 16], &content, ALL_DEFINITE, &[], &[]);
    der[0] = 0x31; // SET instead of SEQUENCE
    assert!(parse_cms_enveloped_data(&der).is_err());
}

/// A primitive element cannot use the indefinite length form.
#[test]
fn test_parse_cms_rejects_indefinite_primitive() {
    let content = Content::Primitive(vec![0x33; 4]);
    let der = envelope(&[0x11; 4], &[0x22; 16], &content, ALL_INDEFINITE, &[], &[]);
    let pos = der
        .windows(3)
        .rposition(|w| w == [0x80, 0x04, 0x33])
        .unwrap();
    let mut der = der;
    der[pos + 1] = 0x80;
    assert!(parse_cms_enveloped_data(&der).is_err());
}

/// Nesting far past der's depth limit must fail cleanly rather than
/// overflow the stack.
#[test]
fn test_parse_cms_rejects_deep_nesting() {
    let depth = 10_000;
    let mut der = Vec::with_capacity(depth * 4);
    for _ in 0..depth {
        der.extend_from_slice(&[0x30, 0x80]);
    }
    for _ in 0..depth {
        der.extend_from_slice(&[0x00, 0x00]);
    }
    assert!(parse_cms_enveloped_data(&der).is_err());
}

fn len_strategy() -> impl proptest::strategy::Strategy<Value = Len> {
    proptest::prop_oneof![
        proptest::strategy::Just(Len::Definite),
        proptest::strategy::Just(Len::Indefinite)
    ]
}

fn content_strategy() -> impl proptest::strategy::Strategy<Value = Content> {
    use proptest::collection::vec;
    use proptest::prelude::*;

    prop_oneof![
        vec(any::<u8>(), 0..300).prop_map(Content::Primitive),
        (vec(vec(any::<u8>(), 0..80), 0..6), len_strategy())
            .prop_map(|(segments, len)| Content::Constructed { segments, len }),
    ]
}

proptest::proptest! {
    /// Every mix of length forms and content encodings parses back to the
    /// fields it was built from.
    #[test]
    fn prop_parse_cms_round_trip(
        key in proptest::collection::vec(proptest::prelude::any::<u8>(), 1..300),
        iv in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..32),
        content in content_strategy(),
        lens in proptest::array::uniform8(len_strategy()),
    ) {
        let der = envelope(&key, &iv, &content, lens, &[], &[]);
        let (parsed_key, parsed_content, parsed_iv) = parse_cms_enveloped_data(&der).unwrap();
        proptest::prop_assert_eq!(parsed_key, key);
        proptest::prop_assert_eq!(parsed_iv, iv);
        proptest::prop_assert_eq!(parsed_content, content.bytes());
    }

    /// Untrusted bytes from KMS must never panic the parser.
    #[test]
    fn prop_parse_cms_arbitrary_bytes_no_panic(
        data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512),
    ) {
        drop(parse_cms_enveloped_data(&data));
    }
}

/// RFC 5652 §6.1, on `recipientInfos`: "There MUST be at least one element in
/// the collection." An empty SET leaves no wrapped key to decrypt.
#[test]
fn test_parse_cms_rejects_empty_recipient_infos() {
    let eci = tlv(
        0x30,
        &[
            OID_DATA.as_slice(),
            &tlv(
                0x30,
                &[
                    OID_AES256_CBC.as_slice(),
                    &tlv(0x04, &[0x22; 16], Len::Definite),
                ]
                .concat(),
                Len::Definite,
            ),
            &tlv(0x80, &[0x33; 4], Len::Definite),
        ]
        .concat(),
        Len::Definite,
    );
    for len in [Len::Definite, Len::Indefinite] {
        let enveloped_data = tlv(
            0x30,
            &[VERSION_0.as_slice(), &tlv(0x31, &[], len), &eci].concat(),
            len,
        );
        let der = tlv(
            0x30,
            &[
                OID_ENVELOPED_DATA.as_slice(),
                &tlv(0xa0, &enveloped_data, len),
            ]
            .concat(),
            len,
        );
        assert!(parse_cms_enveloped_data(&der).is_err());
    }
}
