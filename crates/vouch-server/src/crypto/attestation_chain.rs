// SPDX-License-Identifier: Apache-2.0 OR MIT
//! x5c attestation certificate chain validation.
//!
//! Validates the certificate chain in WebAuthn packed attestation statements
//! against pinned Yubico root CA certificates. Extracts the FIDO AAGUID
//! from the leaf attestation certificate.

use std::sync::LazyLock;

use super::oid;
use aws_lc_rs::signature;
use const_oid::AssociatedOid;
use const_oid::ObjectIdentifier;
use der::{Decode, DecodePem};
use jiff::Timestamp;
use thiserror::Error;
use x509_cert::{
    Certificate,
    certificate::Version,
    ext::pkix::{BasicConstraints, KeyUsage},
};

// ============================================================================
// Pinned Root CA Certificates (PEM, embedded at compile time)
// ============================================================================

/// Yubico U2F Root CA Serial 457200631.
/// Source: <https://developers.yubico.com/PKI/yubico-fido-ca-1.pem>
/// SHA-256: 0F:A1:38:6F:80:EB:87:13:26:3A:E5:C1:D8:4D:EB:45:
///          5B:DF:08:AE:A5:0A:B0:55:03:CE:FE:E8:2B:09:2D:42
const YUBICO_FIDO_CA_1_PEM: &str = include_str!("../../root_certs/yubico-fido-ca-1.pem");

/// Yubico FIDO Root CA Serial 450203556.
/// Source: <https://developers.yubico.com/PKI/yubico-fido-ca-2.pem>
/// SHA-256: 35:F1:A5:4B:35:3B:FB:71:1E:6D:42:AD:BE:B7:6C:0E:
///          9D:EA:D0:95:01:8E:6A:94:78:3B:A2:19:2F:D6:FA:AD
const YUBICO_FIDO_CA_2_PEM: &str = include_str!("../../root_certs/yubico-fido-ca-2.pem");

/// Yubico Attestation Root 1 (firmware 5.7.4+).
/// Source: <https://developers.yubico.com/PKI/yubico-ca-1.pem>
/// SHA-256: 62:76:0C:6A:6E:F9:16:79:F4:54:C8:90:2B:80:FD:00:
///          98:25:B3:F2:5D:A9:0F:1F:BA:CE:2E:C6:58:6C:D5:A8
const YUBICO_CA_1_PEM: &str = include_str!("../../root_certs/yubico-ca-1.pem");

// ============================================================================
// OID Constants
// ============================================================================

/// FIDO2 AAGUID extension OID (WebAuthn Level 2 Section 8.2.1).
const OID_FIDO_AAGUID: ObjectIdentifier = oid::extension::FIDO_GEN_CE_AAGUID;

// ============================================================================
// Error & Result Types
// ============================================================================

/// Errors during attestation certificate chain validation.
#[derive(Debug, Error)]
pub enum AttestationChainError {
    #[error("No certificates in x5c chain")]
    EmptyChain,
    #[error("Certificate parsing failed: {0}")]
    CertParse(String),
    #[error("Chain does not terminate at a trusted root")]
    UntrustedRoot,
    #[error("Certificate signature verification failed: {0}")]
    SignatureInvalid(String),
    #[error("AAGUID mismatch: cert={cert}, authData={auth_data}")]
    AaguidMismatch { cert: String, auth_data: String },
    #[error("Unsupported signature algorithm: {0}")]
    UnsupportedAlgorithm(String),
    #[error("Attestation certificate does not meet WebAuthn Section 8.2.1: {0}")]
    CertRequirements(String),
    #[error("Certificate is outside its validity period: {0}")]
    NotValidAt(String),
    #[error("Certificate issuer name does not match its issuer's subject name: {0}")]
    IssuerMismatch(String),
    #[error("Issuing certificate is not a CA certificate: {0}")]
    NotCa(String),
    #[error("Certification path is longer than a path length constraint allows: {0}")]
    PathLengthExceeded(String),
    #[error("Unrecognized critical extension: {0}")]
    UnrecognizedCriticalExtension(String),
    #[error("Certificate signatureAlgorithm differs from tbsCertificate.signature: {0}")]
    SignatureAlgorithmMismatch(String),
}

/// Evidence that an attestation certificate chain was validated.
///
/// Returned only by [`validate_attestation_chain`], and its field is private,
/// so a value of this type cannot be produced without having run the
/// validation. Callers therefore record attestation status as
/// `Option<AttestationProof>` and derive the stored boolean with `is_some`,
/// rather than carrying a boolean anyone can set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationProof {
    /// AAGUID extracted from the leaf certificate's FIDO extension.
    cert_aaguid: Option<String>,
}

impl AttestationProof {
    /// The AAGUID from the leaf certificate's FIDO extension, if present.
    #[must_use]
    pub fn cert_aaguid(&self) -> Option<&str> {
        self.cert_aaguid.as_deref()
    }

    /// Consume the proof, yielding the certificate AAGUID.
    #[must_use]
    pub fn into_cert_aaguid(self) -> Option<String> {
        self.cert_aaguid
    }
}

// ============================================================================
// Core Validation
// ============================================================================

/// Validate an x5c attestation certificate chain against pinned root CAs.
///
/// Runs RFC 5280 certification path validation over the chain (see
/// [`validate_path`] for exactly which steps), checks the leaf against
/// WebAuthn Level 2 Section 8.2.1, and extracts the AAGUID from the leaf,
/// optionally cross-checking it against the authData AAGUID.
///
/// `now` is the instant every certificate's validity period is judged
/// against. The crypto layer takes the instant rather than
/// [`crate::arrival::ArrivalTime`], which lives above it; callers on the
/// request path pass the request's arrival instant.
///
/// A certificate outside its validity period is rejected, the attestation
/// certificate included. WebAuthn Level 2 is silent on this: Section 8.2.1
/// lists no validity requirement, and Section 7.1 step 21 asks only that the
/// attestation public key "correctly chains up to an acceptable root
/// certificate". RFC 5280 Section 6.1.3 is not silent — "The certificate
/// validity period includes the current time" — and a chain that fails RFC
/// 5280 validation does not correctly chain up. Attestation certificates are
/// minted with the device and never renewed, so this refuses to *register* a
/// key once its batch certificate lapses; Yubico's run to 2050 or carry no
/// expiry. Credentials already registered are unaffected, because the chain
/// is only examined at registration.
///
/// # Errors
///
/// Returns an error if the chain is empty, a certificate cannot be parsed,
/// the path does not validate up to a trusted root, the leaf does not meet
/// the attestation certificate requirements, or the AAGUID cross-check fails.
pub fn validate_attestation_chain(
    x5c_certs: &[Vec<u8>],
    auth_data_aaguid: Option<&str>,
    now: Timestamp,
) -> Result<AttestationProof, AttestationChainError> {
    validate_chain_with_roots(x5c_certs, auth_data_aaguid, now, &PINNED_ROOTS)
}

/// [`validate_attestation_chain`] with the trust anchors as a parameter, so
/// tests can validate chains minted under a root they hold the key for.
fn validate_chain_with_roots(
    x5c_certs: &[Vec<u8>],
    auth_data_aaguid: Option<&str>,
    now: Timestamp,
    roots: &[Certificate],
) -> Result<AttestationProof, AttestationChainError> {
    if x5c_certs.is_empty() {
        return Err(AttestationChainError::EmptyChain);
    }

    // Parse all certificates
    let mut certs = Vec::with_capacity(x5c_certs.len());
    for (i, der_bytes) in x5c_certs.iter().enumerate() {
        let cert = Certificate::from_der(der_bytes)
            .map_err(|e| AttestationChainError::CertParse(format!("cert[{i}]: {e}")))?;
        certs.push(cert);
    }

    let trusted_root = validate_path(&certs, roots, now)?;

    // WebAuthn Level 2 Section 8.2: "Verify that attestnCert meets the
    // requirements in Section 8.2.1 Packed Attestation Statement Certificate
    // Requirements." The leaf is attestnCert -- Section 8.2 fixes its position:
    // "The attestation certificate attestnCert MUST be the first element in
    // the array."
    let leaf = certs.first().ok_or(AttestationChainError::EmptyChain)?;
    check_attestation_cert_requirements(leaf)?;

    // Extract AAGUID from the leaf certificate
    let cert_aaguid = extract_aaguid_from_cert(leaf)?;

    tracing::trace!(
        leaf = %leaf.tbs_certificate().subject(),
        root = %trusted_root.tbs_certificate().subject(),
        cert_aaguid = ?cert_aaguid,
        chain_length = x5c_certs.len(),
        "x5c chain verified"
    );

    // Cross-check cert AAGUID against authData AAGUID
    if let (Some(c_aaguid), Some(ad_aaguid)) = (&cert_aaguid, auth_data_aaguid)
        && !c_aaguid.eq_ignore_ascii_case(ad_aaguid)
    {
        tracing::warn!(
            cert_aaguid = %c_aaguid,
            auth_data_aaguid = %ad_aaguid,
            "AAGUID mismatch between certificate and authData"
        );
        return Err(AttestationChainError::AaguidMismatch {
            cert: c_aaguid.clone(),
            auth_data: ad_aaguid.to_string(),
        });
    }

    Ok(AttestationProof { cert_aaguid })
}

// ============================================================================
// Helpers
// ============================================================================

/// Validate the certification path `certs` (leaf first) up to one of `roots`,
/// returning the root it terminates at.
///
/// Implements the parts of RFC 5280 Section 6.1 that apply to a chain with no
/// policy, name-constraint, or revocation inputs. Quotes are from
/// `specs/rfc/rfc5280.txt`.
///
/// Section 6.1.3, for every certificate in the path:
///
/// * "(1) The signature on the certificate can be verified using
///   working_public_key_algorithm, the working_public_key, and the
///   working_public_key_parameters."
/// * "(2) The certificate validity period includes the current time."
/// * "(4) The certificate issuer name is the working_issuer_name."
///
/// Section 6.1.4, for every certificate that issues another:
///
/// * "(k) If certificate i is a version 3 certificate, verify that the
///   basicConstraints extension is present and that cA is set to TRUE." Version
///   1 and 2 issuers are rejected, which the same step permits: "Conforming
///   implementations may choose to reject all version 1 and version 2
///   intermediate certificates."
/// * "(l) If the certificate was not self-issued, verify that max_path_length
///   is greater than zero and decrement max_path_length by 1."
/// * "(m) If pathLenConstraint is present in the certificate and is less than
///   max_path_length, set max_path_length to the value of pathLenConstraint."
/// * "(n) If a key usage extension is present, verify that the keyCertSign bit
///   is set."
///
/// Plus Section 4.1.1.2 (the two signature algorithm fields agree) and Section
/// 4.2 (no unrecognized critical extension), on every certificate.
///
/// Not implemented, and why:
///
/// * Section 6.1.3 "(3) At the current time, the certificate is not revoked."
///   No CRL or OCSP source is consulted; WebAuthn Level 2 Section 8.2.1 makes
///   the AIA and CRL Distribution Point extensions "both OPTIONAL as the status
///   of many attestation certificates is available through authenticator
///   metadata services".
/// * Name constraints and certificate policies. A certificate that marks
///   either critical is rejected by the Section 4.2 rule rather than accepted
///   unprocessed.
///
/// Two deliberate departures, both stricter than the RFC:
///
/// * Names are compared by their DER structure, not by the case- and
///   whitespace-folding rules of Section 7.1, so two encodings that section
///   would call equal can be refused here. Yubico's certificates chain
///   byte-for-byte.
/// * A pinned root is a trust anchor, which Section 6.1 takes as a name and a
///   key. Its certificate's `pathLenConstraint` is applied anyway: two of the
///   three pinned roots set it to 0, and honoring that means no intermediate
///   is accepted under them at all.
pub(super) fn validate_path<'r>(
    certs: &[Certificate],
    roots: &'r [Certificate],
    now: Timestamp,
) -> Result<&'r Certificate, AttestationChainError> {
    // Signature links first: each certificate is signed by the next one
    // (leaf at index 0, closest-to-root at the last index). Nothing below
    // interprets a certificate whose signature has not been checked against
    // the key that is supposed to have issued it.
    for (subject, issuer) in certs.iter().zip(certs.iter().skip(1)) {
        let issuer_pk_bytes = extract_spki_bytes(issuer)?;
        verify_cert_signature(subject, &issuer_pk_bytes)?;
    }

    // The last certificate must be issued by a pinned root: named by it and
    // signed by it.
    let last_cert = certs.last().ok_or(AttestationChainError::EmptyChain)?;
    let mut trusted_root = None;
    for root in roots {
        if last_cert.tbs_certificate().issuer() != root.tbs_certificate().subject() {
            continue;
        }
        let root_pk_bytes = extract_spki_bytes(root)?;
        if verify_cert_signature(last_cert, &root_pk_bytes).is_ok() {
            trusted_root = Some(root);
            break;
        }
    }
    let Some(trusted_root) = trusted_root else {
        tracing::warn!(
            issuer = %last_cert.tbs_certificate().issuer(),
            "x5c chain: untrusted root CA"
        );
        return Err(AttestationChainError::UntrustedRoot);
    };

    // RFC 5280 Section 6.1.2: "(k) max_path_length: this integer is
    // initialized to n", then narrowed by the trust anchor's own constraint.
    let mut max_path_length = u32::try_from(certs.len()).unwrap_or(u32::MAX);
    if let Some(limit) = path_len_constraint(trusted_root)? {
        max_path_length = max_path_length.min(limit);
    }

    // Walk from the trust anchor down to the leaf, as Section 6.1.3 does.
    let mut working_issuer_name = trusted_root.tbs_certificate().subject();
    for (index, cert) in certs.iter().enumerate().rev() {
        let tbs = cert.tbs_certificate();
        let label = || format!("cert[{index}] ({})", tbs.subject());

        if tbs.issuer() != working_issuer_name {
            return Err(AttestationChainError::IssuerMismatch(format!(
                "{} names issuer {}, expected {working_issuer_name}",
                label(),
                tbs.issuer()
            )));
        }
        check_validity_period(cert, now)
            .map_err(|reason| AttestationChainError::NotValidAt(format!("{} {reason}", label())))?;
        check_critical_extensions(cert).map_err(|oid| {
            AttestationChainError::UnrecognizedCriticalExtension(format!("{} {oid}", label()))
        })?;

        // Everything from here on is Section 6.1.4, "Preparation for
        // Certificate i+1", which the leaf — the last certificate — skips.
        if index == 0 {
            break;
        }

        let constraints = issuer_basic_constraints(cert)
            .map_err(|reason| AttestationChainError::NotCa(format!("{} {reason}", label())))?;
        if tbs.issuer() != tbs.subject() {
            max_path_length = max_path_length.checked_sub(1).ok_or_else(|| {
                AttestationChainError::PathLengthExceeded(format!(
                    "{} is one CA certificate too many",
                    label()
                ))
            })?;
        }
        if let Some(limit) = constraints.path_len_constraint {
            max_path_length = max_path_length.min(u32::from(limit));
        }
        check_key_cert_sign(cert)
            .map_err(|reason| AttestationChainError::NotCa(format!("{} {reason}", label())))?;

        working_issuer_name = tbs.subject();
    }

    Ok(trusted_root)
}

/// RFC 5280 Section 6.1.3 (a)(2): "The certificate validity period includes
/// the current time." Section 4.1.2.5: "The validity period for a certificate
/// is the period of time from notBefore through notAfter, inclusive."
///
/// Certificate times carry whole seconds, so `now` is compared at whole-second
/// resolution. No clock-skew leeway is applied: the RFC grants none.
fn check_validity_period(cert: &Certificate, now: Timestamp) -> Result<(), String> {
    let validity = cert.tbs_certificate().validity();
    let unix_seconds =
        |time: x509_cert::time::Time| i64::try_from(time.to_unix_duration().as_secs());
    let now = now.as_second();

    // A time too large for i64 seconds cannot be before `now`, and cannot have
    // been passed by it.
    if unix_seconds(validity.not_before).is_ok_and(|not_before| now >= not_before)
        && unix_seconds(validity.not_after).is_ok_and(|not_after| now <= not_after)
    {
        return Ok(());
    }
    Err(format!(
        "is valid from {} through {}",
        validity.not_before, validity.not_after
    ))
}

/// RFC 5280 Section 4.2: "A certificate-using system MUST reject the
/// certificate if it encounters a critical extension it does not recognize or
/// a critical extension that contains information that it cannot process."
///
/// The recognized extensions are exactly the ones this module processes:
/// Basic Constraints and Key Usage. `id-fido-gen-ce-aaguid` is processed too,
/// but WebAuthn forbids marking it critical, and [`extract_aaguid_from_cert`]
/// reports that case with its own error. Returns the offending OID.
fn check_critical_extensions(cert: &Certificate) -> Result<(), ObjectIdentifier> {
    let Some(extensions) = cert.tbs_certificate().extensions() else {
        return Ok(());
    };
    for ext in extensions.iter() {
        if ext.critical
            && ext.extn_id != BasicConstraints::OID
            && ext.extn_id != KeyUsage::OID
            && ext.extn_id != OID_FIDO_AAGUID
        {
            return Err(ext.extn_id);
        }
    }
    Ok(())
}

/// RFC 5280 Section 6.1.4 (k): the Basic Constraints of a certificate that
/// issues another, which must be version 3, carry the extension, and have
/// `cA` TRUE.
fn issuer_basic_constraints(cert: &Certificate) -> Result<BasicConstraints, String> {
    if cert.tbs_certificate().version() != Version::V3 {
        return Err("is not a version 3 certificate, so cannot be shown to be a CA".to_string());
    }
    let constraints = cert
        .tbs_certificate()
        .get_extension::<BasicConstraints>()
        .map_err(|e| format!("has an unparseable or repeated Basic Constraints extension: {e}"))?;
    match constraints {
        Some((_critical, constraints)) if constraints.ca => Ok(constraints),
        Some(_) => Err("has Basic Constraints with cA FALSE".to_string()),
        None => Err("has no Basic Constraints extension".to_string()),
    }
}

/// The `pathLenConstraint` of a trust anchor's certificate, if it has one.
fn path_len_constraint(cert: &Certificate) -> Result<Option<u32>, AttestationChainError> {
    let constraints = cert
        .tbs_certificate()
        .get_extension::<BasicConstraints>()
        .map_err(|e| {
            AttestationChainError::CertParse(format!(
                "trust anchor Basic Constraints extension is not parseable or is repeated: {e}"
            ))
        })?;
    Ok(constraints
        .and_then(|(_critical, constraints)| constraints.path_len_constraint)
        .map(u32::from))
}

/// RFC 5280 Section 4.2.1.3: "If the keyUsage extension is present, then the
/// subject public key MUST NOT be used to verify signatures on certificates or
/// CRLs unless the corresponding keyCertSign or cRLSign bit is set."
fn check_key_cert_sign(cert: &Certificate) -> Result<(), String> {
    let key_usage = cert
        .tbs_certificate()
        .get_extension::<KeyUsage>()
        .map_err(|e| format!("has an unparseable or repeated Key Usage extension: {e}"))?;
    match key_usage {
        Some((_critical, usage)) if !usage.key_cert_sign() => {
            Err("has a Key Usage extension without keyCertSign".to_string())
        }
        _ => Ok(()),
    }
}

// Pinned root CAs parsed once at first use. These are compile-time-embedded
// PEM constants — a parse failure means the binary is broken, so expect is
// the correct response (fail loudly on startup, not silently at runtime).
#[expect(
    clippy::expect_used,
    reason = "embedded PEM is a build-time constant; .expect surfaces invalid build"
)]
static PINNED_ROOTS: LazyLock<Vec<Certificate>> = LazyLock::new(|| {
    vec![
        Certificate::from_pem(YUBICO_FIDO_CA_1_PEM)
            .expect("embedded yubico-fido-ca-1.pem is invalid"),
        Certificate::from_pem(YUBICO_FIDO_CA_2_PEM)
            .expect("embedded yubico-fido-ca-2.pem is invalid"),
        Certificate::from_pem(YUBICO_CA_1_PEM).expect("embedded yubico-ca-1.pem is invalid"),
    ]
});

/// Extract the raw SubjectPublicKeyInfo bytes from a certificate.
fn extract_spki_bytes(cert: &Certificate) -> Result<Vec<u8>, AttestationChainError> {
    der::Encode::to_der(cert.tbs_certificate().subject_public_key_info())
        .map_err(|e| AttestationChainError::CertParse(format!("Failed to encode SPKI: {e}")))
}

/// Verify that `subject` was signed by the owner of `issuer_spki_der`.
fn verify_cert_signature(
    subject: &Certificate,
    issuer_spki_der: &[u8],
) -> Result<(), AttestationChainError> {
    // Get the TBS (to-be-signed) bytes
    let tbs_bytes = der::Encode::to_der(subject.tbs_certificate())
        .map_err(|e| AttestationChainError::CertParse(format!("Failed to encode TBS: {e}")))?;

    // Get the signature bytes
    let sig_bytes = subject.signature().raw_bytes();

    // Parse the SPKI to get the raw public key
    let spki = spki::SubjectPublicKeyInfoRef::from_der(issuer_spki_der)
        .map_err(|e| AttestationChainError::CertParse(format!("Failed to parse SPKI: {e}")))?;
    let pk_bytes = spki.subject_public_key.raw_bytes();

    // RFC 5280 Section 4.1.1.2, of the outer signatureAlgorithm: "This field
    // MUST contain the same algorithm identifier as the signature field in
    // the sequence tbsCertificate (Section 4.1.2.3)." The outer field is not
    // covered by the signature, so it is only trusted once it is known to
    // equal the inner one, parameters included.
    if subject.signature_algorithm() != subject.tbs_certificate().signature() {
        return Err(AttestationChainError::SignatureAlgorithmMismatch(format!(
            "signatureAlgorithm {} vs tbsCertificate.signature {}",
            subject.signature_algorithm().oid,
            subject.tbs_certificate().signature().oid
        )));
    }
    let alg_oid = subject.signature_algorithm().oid;

    if alg_oid == oid::signature::ECDSA_SHA256 || alg_oid == oid::signature::ECDSA_SHA384 {
        // The signature algorithm names the digest; the curve is the issuer
        // key's (RFC 5480 Section 2.1.1).
        let curve = spki
            .algorithm
            .parameters_oid()
            .map_err(|e| AttestationChainError::CertParse(format!("EC key has no curve: {e}")))?;
        let algorithm =
            if alg_oid == oid::signature::ECDSA_SHA256 && curve == oid::curve::PRIME256V1 {
                &signature::ECDSA_P256_SHA256_ASN1
            } else if alg_oid == oid::signature::ECDSA_SHA256 && curve == oid::curve::SECP384R1 {
                &signature::ECDSA_P384_SHA256_ASN1
            } else if alg_oid == oid::signature::ECDSA_SHA384 && curve == oid::curve::SECP384R1 {
                &signature::ECDSA_P384_SHA384_ASN1
            } else {
                return Err(AttestationChainError::UnsupportedAlgorithm(format!(
                    "{alg_oid} with curve {curve}"
                )));
            };
        signature::UnparsedPublicKey::new(algorithm, pk_bytes)
            .verify(&tbs_bytes, sig_bytes)
            .map_err(|e| AttestationChainError::SignatureInvalid(format!("ECDSA: {e}")))
    } else if alg_oid == oid::signature::RSA_SHA256 {
        verify_rsa_signature(
            &signature::RSA_PKCS1_2048_8192_SHA256,
            pk_bytes,
            &tbs_bytes,
            sig_bytes,
        )
    } else if alg_oid == oid::signature::RSA_SHA384 {
        verify_rsa_signature(
            &signature::RSA_PKCS1_2048_8192_SHA384,
            pk_bytes,
            &tbs_bytes,
            sig_bytes,
        )
    } else if alg_oid == oid::signature::RSA_SHA512 {
        verify_rsa_signature(
            &signature::RSA_PKCS1_2048_8192_SHA512,
            pk_bytes,
            &tbs_bytes,
            sig_bytes,
        )
    } else {
        Err(AttestationChainError::UnsupportedAlgorithm(
            alg_oid.to_string(),
        ))
    }
}

/// Verify an RSA PKCS#1 v1.5 signature using raw SPKI public key bytes.
///
/// RSA public keys in SPKI are DER-encoded `RSAPublicKey` (SEQUENCE of
/// modulus INTEGER + exponent INTEGER). `aws-lc-rs` accepts the full
/// SPKI-wrapped bytes via `UnparsedPublicKey`.
fn verify_rsa_signature(
    alg: &'static signature::RsaParameters,
    spki_pk_bytes: &[u8],
    message: &[u8],
    sig: &[u8],
) -> Result<(), AttestationChainError> {
    // The pk_bytes from SPKI raw_bytes() is the BIT STRING content
    // which is the DER-encoded RSAPublicKey. aws-lc-rs can parse this
    // via RsaSubjectPublicKey.
    signature::UnparsedPublicKey::new(alg, spki_pk_bytes)
        .verify(message, sig)
        .map_err(|e| AttestationChainError::SignatureInvalid(format!("RSA: {e}")))
}

/// Check the leaf against WebAuthn Level 2 Section 8.2.1.
///
/// Section 8.2.1 lists what an attestation certificate "MUST have"; the
/// packed verification procedure in Section 8.2 makes checking them the
/// Relying Party's job. Three of those requirements are checked here:
///
/// * "Version MUST be set to 3 (which is indicated by an ASN.1 INTEGER with
///   value 2)."
/// * "The Basic Constraints extension MUST have the CA component set to
///   false." An absent extension is accepted: RFC 5280 Section 4.2.1.9
///   defines `cA` as `BOOLEAN DEFAULT FALSE`, so absence already means false,
///   and Yubico's older U2F end-entity certificates omit the extension.
/// * "The extension MUST NOT be marked as critical", of the
///   `id-fido-gen-ce-aaguid` extension — checked in
///   [`extract_aaguid_from_cert`], which is where that extension is read.
///
/// The Subject requirement (`Subject-C` / `-O` / `-OU` / `-CN`) is not
/// checked. Yubico's U2F end-entity certificates, which chain to two of the
/// three pinned roots, carry a `CN` alone, so enforcing it would reject
/// hardware Vouch is built around. The chain must still terminate at a pinned
/// Yubico root, which is the stronger constraint.
fn check_attestation_cert_requirements(leaf: &Certificate) -> Result<(), AttestationChainError> {
    if leaf.tbs_certificate().version() != Version::V3 {
        return Err(AttestationChainError::CertRequirements(format!(
            "attestation certificate version is {:?}, must be V3",
            leaf.tbs_certificate().version()
        )));
    }

    // RFC 5280 §4.2: "A certificate MUST NOT include more than one instance
    // of a particular extension." `get_extension` refuses a duplicate.
    let constraints = leaf
        .tbs_certificate()
        .get_extension::<BasicConstraints>()
        .map_err(|e| {
            AttestationChainError::CertRequirements(format!(
                "Basic Constraints extension is not parseable or is repeated: {e}"
            ))
        })?;
    if let Some((_critical, constraints)) = constraints
        && constraints.ca
    {
        return Err(AttestationChainError::CertRequirements(
            "Basic Constraints has the CA component set to true".to_string(),
        ));
    }

    Ok(())
}

/// Extract AAGUID from a certificate's FIDO extension.
///
/// WebAuthn Level 2 Section 8.2.1: "Note that an X.509 Extension encodes the
/// DER-encoding of the value in an OCTET STRING. Thus, the AAGUID MUST be
/// wrapped in two OCTET STRINGS to be valid." `extn_value` is the outer OCTET
/// STRING, so its contents must be `04 10` followed by the 16 AAGUID bytes.
///
/// Returns `Ok(None)` when the certificate carries no such extension, which is
/// permitted: the extension is required only "if the related attestation root
/// certificate is used for multiple authenticator models". A present but
/// malformed extension is an error rather than a silent `None`, because a
/// `None` would skip the AAGUID cross-check in
/// [`validate_attestation_chain`] instead of failing it.
fn extract_aaguid_from_cert(cert: &Certificate) -> Result<Option<String>, AttestationChainError> {
    let Some(extensions) = cert.tbs_certificate().extensions() else {
        return Ok(None);
    };
    for ext in extensions.iter() {
        if ext.extn_id != OID_FIDO_AAGUID {
            continue;
        }

        // WebAuthn Level 2 Section 8.2.1: "The extension MUST NOT be marked
        // as critical."
        if ext.critical {
            return Err(AttestationChainError::CertRequirements(
                "id-fido-gen-ce-aaguid extension is marked critical".to_string(),
            ));
        }

        let value = ext.extn_value.as_bytes();
        let inner = value
            .strip_prefix(&[0x04, 0x10])
            .filter(|rest| rest.len() == 16)
            .ok_or_else(|| {
                AttestationChainError::CertRequirements(format!(
                    "id-fido-gen-ce-aaguid value is not an OCTET STRING wrapping \
                     16 bytes ({} bytes)",
                    value.len()
                ))
            })?;
        return Ok(Some(format_aaguid(inner)));
    }
    Ok(None)
}

/// Format 16 raw bytes as a UUID string.
fn format_aaguid(bytes: &[u8]) -> String {
    let arr: [u8; 16] = match bytes.try_into() {
        Ok(a) => a,
        Err(_) => return String::new(),
    };
    uuid::Uuid::from_bytes(arr).as_hyphenated().to_string()
}

#[cfg(test)]
mod tests;
