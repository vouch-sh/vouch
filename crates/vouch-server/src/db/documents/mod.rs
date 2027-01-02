// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Document type definitions for the encrypted document store.
//!
//! Each module defines serializable document types that implement
//! [`DocumentType`] for storage in the 3-table document store.

pub(crate) mod audit;
pub(crate) mod authenticator;
pub(crate) mod authorization_code;
pub(crate) mod challenge_state;
pub(crate) mod credential;
pub(crate) mod device_auth;
pub(crate) mod dpop;
pub(crate) mod github;
pub(crate) mod jwks_cache;
pub(crate) mod jwt_assertion_jti;
pub(crate) mod oauth;
pub(crate) mod organization;
pub(crate) mod par;
pub(crate) mod pending_oauth;
pub(crate) mod posture_policy;
pub(crate) mod scim;
pub(crate) mod session;
pub(crate) mod user;

use super::document_type::{DocumentType, IndexEntry};

/// The index entries of a stored document, computed from its decrypted JSON
/// alone.
///
/// Index entries are a function of the typed document
/// ([`DocumentType::index_entries`]), but the re-seal pass
/// (`DocumentStore::reseal_pass`) walks rows of every type and knows each
/// only by its `doc_type` column. This is the one place that maps that
/// string back to the type. Returns `None` for a `doc_type` this build does
/// not define — a row written by a newer server.
///
/// `every_document_type_is_registered` fails when a [`DocumentType`] is
/// added to this module tree without being listed here.
///
/// # Errors
///
/// Returns an error if the JSON does not deserialize as the named type.
pub(crate) fn index_entries_of(
    doc_type: &str,
    schema_version: i32,
    json: &[u8],
) -> anyhow::Result<Option<Vec<IndexEntry>>> {
    macro_rules! dispatch {
        ($($ty:ty),+ $(,)?) => {
            $(
                if doc_type == <$ty as DocumentType>::DOC_TYPE {
                    let doc =
                        super::store::deserialize_versioned::<$ty>(schema_version, json)?;
                    return Ok(Some(doc.index_entries()));
                }
            )+
        };
    }
    dispatch!(
        authenticator::AuthenticatorDoc,
        authorization_code::AuthorizationCodeDoc,
        challenge_state::ChallengeStateDoc,
        credential::EnrollmentSessionDoc,
        credential::SshIssuedCertDoc,
        credential::SshRevokedCertDoc,
        device_auth::DeviceAuthRequestDoc,
        device_auth::OidcStateDoc,
        dpop::DpopJtiDoc,
        dpop::DpopNonceDoc,
        dpop::SignatureNonceDoc,
        github::GitHubInstallationDoc,
        jwks_cache::JwksCacheDoc,
        jwt_assertion_jti::JwtAssertionJtiDoc,
        oauth::OAuthClientDoc,
        oauth::OAuthClientSecretDoc,
        oauth::TokenExchangeDoc,
        organization::DomainClaimDoc,
        organization::OrgSigningKeyDoc,
        organization::OrganizationDoc,
        organization::SubdomainClaimDoc,
        par::PushedAuthorizationRequestDoc,
        pending_oauth::PendingOAuthAuthDoc,
        posture_policy::CustomPosturePolicyDoc,
        posture_policy::PostureConfigDoc,
        scim::ScimGroupDoc,
        scim::ScimGroupMemberDoc,
        scim::ScimTokenDoc,
        session::SessionDoc,
        user::UserDoc,
    );
    Ok(None)
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    reason = "test code: panic on assertion failure is acceptable"
)]
mod tests {
    use super::index_entries_of;

    /// Every `impl DocumentType for X` under `db/documents/` must be listed
    /// in `index_entries_of`: a type left out is skipped by the re-seal pass,
    /// so its rows would stay on a secondary key and become unreadable when
    /// that key is removed.
    #[test]
    fn every_document_type_is_registered() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/db/documents");
        let registry = std::fs::read_to_string(dir.join("mod.rs")).unwrap();
        let mut checked = 0_usize;
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.file_name().unwrap() == "mod.rs" {
                continue;
            }
            let module = path.file_stem().unwrap().to_str().unwrap().to_string();
            let source = std::fs::read_to_string(&path).unwrap();
            // Everything below a file's `mod tests` is fixture types.
            let production = source.split("\nmod tests").next().unwrap();
            for line in production.lines() {
                let Some(rest) = line.strip_prefix("impl DocumentType for ") else {
                    continue;
                };
                let name = rest.split(' ').next().unwrap();
                assert!(
                    registry.contains(&format!("        {module}::{name},\n")),
                    "{module}::{name} implements DocumentType but is not listed in \
                     index_entries_of"
                );
                checked = checked.saturating_add(1);
            }
        }
        assert!(checked >= 30, "scan found only {checked} document types");
    }

    #[test]
    fn unknown_doc_type_has_no_entries() {
        assert!(
            index_entries_of("from_a_newer_server", 1, b"{}")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn known_doc_type_yields_its_index_entries() {
        let json = br#"{"jti":"abc","expires_at":"2030-01-01T00:00:00Z"}"#;
        // A type with no index entries still resolves to `Some`.
        let entries = index_entries_of("dpop_jti", 1, json);
        assert!(entries.is_ok_and(|entries| entries.is_some()));
    }
}
