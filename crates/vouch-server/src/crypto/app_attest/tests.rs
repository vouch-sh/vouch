// SPDX-License-Identifier: Apache-2.0 OR MIT
use super::*;
use crate::test_utils::{TestAppAttestSpec, test_app_attest_ca};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

const HASH: [u8; 32] = [7; 32];

fn verify(spec: TestAppAttestSpec) -> Result<(), AppAttestError> {
    let ca = test_app_attest_ca();
    ca.trust()
        .verify(&ca.attest(&HASH, spec), &HASH, Timestamp::now())
}

/// A real attestation; see `fixtures/README.md`.
fn apple_attestation() -> Vec<u8> {
    URL_SAFE_NO_PAD
        .decode(include_str!("fixtures/macos-developer-id.attestation.b64").trim())
        .unwrap()
}

/// What [`apple_attestation`] attests to.
fn apple_hash() -> [u8; 32] {
    let mut hash = [0; 32];
    hash.copy_from_slice(digest(&SHA256, b"vouch-1960-spike").as_ref());
    hash
}

fn at(time: &str) -> Timestamp {
    time.parse().unwrap()
}

#[test]
fn accepts_an_attestation_from_apple() {
    AppAttestTrust::default()
        .verify(
            &apple_attestation(),
            &apple_hash(),
            at("2026-12-28T00:00:00Z"),
        )
        .unwrap();
}

#[test]
fn refuses_an_expired_certificate() {
    let result = AppAttestTrust::default().verify(
        &apple_attestation(),
        &apple_hash(),
        at("2027-01-01T00:00:00Z"),
    );
    assert!(
        matches!(result, Err(AppAttestError::Chain(_))),
        "{result:?}"
    );
}

#[test]
fn refuses_another_challenge_or_key() {
    let result =
        AppAttestTrust::default().verify(&apple_attestation(), &HASH, at("2026-12-28T00:00:00Z"));
    assert!(matches!(result, Err(AppAttestError::Nonce)), "{result:?}");
}

#[test]
fn refuses_a_chain_from_another_authority() {
    let result = AppAttestTrust::default().verify(
        &test_app_attest_ca().attest(&HASH, TestAppAttestSpec::default()),
        &HASH,
        Timestamp::now(),
    );
    assert!(
        matches!(result, Err(AppAttestError::Chain(_))),
        "{result:?}"
    );
}

#[test]
fn accepts_a_developer_id_build() {
    verify(TestAppAttestSpec::default()).unwrap();
}

#[test]
fn refuses_another_app() {
    let result = verify(TestAppAttestSpec {
        app_id: "V62ZX68ELA.sh.vouch.other".to_string(),
        ..Default::default()
    });
    assert!(matches!(result, Err(AppAttestError::AppId)), "{result:?}");
}

#[test]
fn refuses_a_used_key() {
    let result = verify(TestAppAttestSpec {
        counter: 1,
        ..Default::default()
    });
    assert!(matches!(result, Err(AppAttestError::Counter)), "{result:?}");
}

#[test]
fn refuses_the_development_environment() {
    let result = verify(TestAppAttestSpec {
        aaguid: *b"appattestdevelop",
        ..Default::default()
    });
    assert!(
        matches!(result, Err(AppAttestError::Environment)),
        "{result:?}"
    );
}

#[test]
fn refuses_a_credential_that_is_not_the_attested_key() {
    let result = verify(TestAppAttestSpec {
        credential_id: Some([0; 32]),
        ..Default::default()
    });
    assert!(
        matches!(result, Err(AppAttestError::CredentialId)),
        "{result:?}"
    );
}

#[test]
fn refuses_builds_not_signed_with_a_developer_id() {
    let ad_hoc = 8_u32.to_le_bytes();
    let app_store = 4_u32.to_le_bytes();
    let big_endian = 6_u32.to_be_bytes();
    for category in [None, Some(ad_hoc), Some(app_store), Some(big_endian)] {
        let result = verify(TestAppAttestSpec {
            category,
            ..Default::default()
        });
        assert!(
            matches!(result, Err(AppAttestError::ValidationCategory)),
            "{category:?}: {result:?}"
        );
    }
}

#[test]
fn refuses_a_mac_with_reduced_security() {
    // The same policy with one constraint relaxed: `ok` is FALSE.
    let mut relaxed = MACOS_KEY_POLICY.to_vec();
    let end_of_ok = relaxed.iter().position(|byte| *byte == 0xff).unwrap();
    relaxed[end_of_ok] = 0;
    for key_policy in [None, Some(vec![]), Some(relaxed)] {
        let result = verify(TestAppAttestSpec {
            key_policy,
            ..Default::default()
        });
        assert!(
            matches!(result, Err(AppAttestError::KeyPolicy)),
            "{result:?}"
        );
    }
}

#[test]
fn refuses_malformed_objects() {
    let object = apple_attestation();
    let trust = AppAttestTrust::default();
    let now = at("2026-12-28T00:00:00Z");
    for length in 0..object.len() {
        let truncated = &object[..length];
        assert!(trust.verify(truncated, &apple_hash(), now).is_err());
    }
    assert!(trust.verify(b"\xa0", &apple_hash(), now).is_err());
}

#[test]
fn refuses_truncated_authenticator_data() {
    let mut auth_data = digest(&SHA256, APP_ID.as_bytes()).as_ref().to_vec();
    auth_data.extend([0; 5]);
    auth_data.extend(AAGUID);
    auth_data.extend([0, 32]);
    auth_data.extend([0; 31]);
    for length in 0..=auth_data.len() {
        let result = check_auth_data(&auth_data[..length], b"key");
        assert!(
            matches!(result, Err(AppAttestError::Malformed(_))),
            "{length}: {result:?}"
        );
    }
}
