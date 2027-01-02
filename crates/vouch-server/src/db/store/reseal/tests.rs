// SPDX-License-Identifier: Apache-2.0 OR MIT
#![expect(
    clippy::unwrap_used,
    clippy::unreachable,
    reason = "test code: panic on assertion failure is acceptable"
)]

use std::sync::Arc;

use super::*;
use crate::crypto::document_crypto::{DocumentKeyId, HpkeDocumentCrypto};
use crate::db::documents::scim::ScimTokenDoc;
use crate::db::pool::Pool;
use crate::db::store::tests::{test_pool, unregistered_doc};

pub(crate) fn token(hash: &str) -> ScimTokenDoc {
    ScimTokenDoc {
        token_hash: hash.to_string(),
        org_id: Some("org-1".to_string()),
        description: None,
        expires_at: None,
        scope: "scim".to_string(),
    }
}

pub(crate) fn store_with(pool: &Pool, crypto: &HpkeDocumentCrypto) -> DocumentStore {
    DocumentStore::new(pool.clone(), Arc::new(crypto.clone_for_test()))
}

/// `(encapped_key, version, updated_at)` of a row, read past the store.
async fn raw_row(pool: &Pool, id: &str) -> (String, i32, String) {
    let Pool::Sqlite(p) = pool else {
        unreachable!()
    };
    sqlx::query_as("SELECT encapped_key, version, updated_at FROM documents WHERE id = ?")
        .bind(id)
        .fetch_one(p)
        .await
        .unwrap()
}

async fn index_values(pool: &Pool, id: &str) -> Vec<String> {
    let Pool::Sqlite(p) = pool else {
        unreachable!()
    };
    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT index_value FROM document_indexes WHERE document_id = ?")
            .bind(id)
            .fetch_all(p)
            .await
            .unwrap();
    rows.into_iter().map(|(value,)| value).collect()
}

#[tokio::test]
async fn no_pass_without_a_secondary_key() {
    let pool = test_pool().await;
    let only = HpkeDocumentCrypto::generate_for_test();
    let store = store_with(&pool, &only);
    store.insert(&token("a")).await.unwrap();

    assert_eq!(store.reseal_pass(100).await.unwrap(), None);
}

/// The whole rotation an operator performs: add the new key as a secondary,
/// make it the primary, wait for the pass, remove the old key. Every document
/// stays readable and findable at every step.
#[tokio::test]
async fn rotation_moves_every_document_to_the_primary_key() {
    let pool = test_pool().await;
    let old = HpkeDocumentCrypto::generate_for_test();
    let before = store_with(&pool, &old);
    let first = before.insert(&token("first")).await.unwrap();
    let second = before.insert(&token("second")).await.unwrap();

    // The new key becomes the primary; the old one stays as a secondary.
    let rotated = old.rotated_for_test();
    let during = store_with(&pool, &rotated);
    let found = during
        .find_one::<ScimTokenDoc>("token_hash", "first")
        .await
        .unwrap();
    assert_eq!(
        found.map(|doc| doc.id),
        Some(first.id.clone()),
        "a document indexed under the secondary key must still be found"
    );
    let third = during.insert(&token("third")).await.unwrap();

    let report = during.reseal_pass(100).await.unwrap().unwrap();
    assert_eq!((report.resealed, report.raced, report.failed), (2, 0, 0));
    let rows = report.rows.unwrap();
    assert_eq!(rows.primary, 3);
    assert_eq!(rows.unnamed, 0);
    assert_eq!(rows.remaining(), 0);
    assert_eq!(
        rows.secondary,
        vec![(old.primary_key_id().to_string(), 0)],
        "the old key is reported by its ID"
    );

    // Nothing left: the next pass finds no work and does not count the table.
    let done = during.reseal_pass(100).await.unwrap().unwrap();
    assert_eq!((done.resealed, done.rows), (0, None));

    // The old key is removed. Everything is still readable and findable.
    let after = store_with(&pool, &rotated.without_secondary_keys_for_test());
    for (id, hash) in [
        (&first.id, "first"),
        (&second.id, "second"),
        (&third.id, "third"),
    ] {
        let doc = after.get::<ScimTokenDoc>(id).await.unwrap().unwrap();
        assert_eq!(doc.data.token_hash, hash);
        let found = after
            .find_one::<ScimTokenDoc>("token_hash", hash)
            .await
            .unwrap();
        assert_eq!(found.map(|doc| doc.id), Some(id.clone()));
    }
    let by_org = after
        .find_all::<ScimTokenDoc>("org_id", "org-1")
        .await
        .unwrap();
    assert_eq!(by_org.len(), 3);
}

#[tokio::test]
async fn reseal_replaces_the_index_entries_and_keeps_the_version() {
    let pool = test_pool().await;
    let old = HpkeDocumentCrypto::generate_for_test();
    let doc = store_with(&pool, &old).insert(&token("t")).await.unwrap();
    let (encapped_before, version_before, updated_before) = raw_row(&pool, &doc.id).await;
    let indexes_before = index_values(&pool, &doc.id).await;

    let rotated = old.rotated_for_test();
    let store = store_with(&pool, &rotated);
    store.reseal_pass(100).await.unwrap();

    let (encapped_after, version_after, updated_after) = raw_row(&pool, &doc.id).await;
    let primary_prefix = rotated.keys().unwrap().primary.tag_prefix;
    assert!(
        encapped_after.starts_with(&primary_prefix),
        "re-sealed row must name the primary key, got {encapped_after}"
    );
    assert_ne!(encapped_before, encapped_after);
    // The document did not change, so a concurrent compare_and_update that
    // read it before the pass must still succeed.
    assert_eq!(version_before, version_after);
    assert_eq!(updated_before, updated_after);

    let mut indexes_after = index_values(&pool, &doc.id).await;
    let mut expected = vec![rotated.hmac_index("t"), rotated.hmac_index("org-1")];
    indexes_after.sort();
    expected.sort();
    assert_eq!(indexes_after, expected);
    assert!(
        indexes_before
            .iter()
            .all(|old| !indexes_after.contains(old)),
        "entries under the secondary key must be gone"
    );
}

#[tokio::test]
async fn pass_stops_at_its_row_budget_and_resumes() {
    let pool = test_pool().await;
    let old = HpkeDocumentCrypto::generate_for_test();
    let before = store_with(&pool, &old);
    for hash in ["a", "b", "c"] {
        before.insert(&token(hash)).await.unwrap();
    }
    let store = store_with(&pool, &old.rotated_for_test());

    let first = store.reseal_pass(2).await.unwrap().unwrap();
    assert_eq!(first.resealed, 2);
    assert_eq!(first.rows.unwrap().remaining(), 1);

    let second = store.reseal_pass(2).await.unwrap().unwrap();
    assert_eq!(second.resealed, 1);
    assert_eq!(second.rows.unwrap().remaining(), 0);
}

/// Adding the new key as a secondary, before it is the primary, already
/// starts the pass: rows are re-sealed under the unchanged primary key so
/// that each names its key.
#[tokio::test]
async fn staging_a_secondary_key_makes_rows_name_the_primary_key() {
    let pool = test_pool().await;
    let old = HpkeDocumentCrypto::generate_for_test();
    let doc = store_with(&pool, &old).insert(&token("t")).await.unwrap();
    assert!(
        DocumentKeyId::named_in(&raw_row(&pool, &doc.id).await.0).is_none(),
        "a deployment with one key writes the tag older servers can read"
    );

    let staged = old.with_new_secondary_key_for_test();
    let store = store_with(&pool, &staged);
    let report = store.reseal_pass(100).await.unwrap().unwrap();
    assert_eq!(report.resealed, 1);

    let named = DocumentKeyId::named_in(&raw_row(&pool, &doc.id).await.0);
    assert_eq!(named.as_ref(), Some(old.primary_key_id()));
}

#[tokio::test]
async fn a_row_that_cannot_be_moved_is_reported_and_does_not_stop_the_pass() {
    let pool = test_pool().await;
    let old = HpkeDocumentCrypto::generate_for_test();
    let before = store_with(&pool, &old);
    // `TestDoc` is a fixture type the registry does not know, as a row
    // written by a newer server would be.
    let unknown = before.insert(&unregistered_doc()).await.unwrap();
    before.insert(&token("good")).await.unwrap();

    let rotated = old.rotated_for_test();
    let store = store_with(&pool, &rotated);
    let report = store.reseal_pass(100).await.unwrap().unwrap();
    assert_eq!((report.resealed, report.failed), (1, 1));
    let failure = report.first_failure.unwrap();
    assert!(
        failure.contains(&unknown.id) && failure.contains("unknown document type"),
        "failure must name the row and the reason, got: {failure}"
    );
    assert_eq!(
        report.rows.unwrap().remaining(),
        1,
        "the unmoved row must keep the rotation from reporting completion"
    );

    // It is retried, and reported again, by the next pass.
    let again = store.reseal_pass(100).await.unwrap().unwrap();
    assert_eq!((again.resealed, again.failed), (0, 1));
}

#[tokio::test]
async fn a_row_rewritten_since_it_was_read_is_left_to_its_writer() {
    let pool = test_pool().await;
    let old = HpkeDocumentCrypto::generate_for_test();
    let before = store_with(&pool, &old);
    let doc = before.insert(&token("t")).await.unwrap();

    // A second, valid seal of the same document stands in for what the pass
    // read before a writer replaced the row: it opens, but it is no longer
    // the encapsulated key the row holds.
    let json = serde_json::to_vec(&token("t")).unwrap();
    let sealed = before
        .crypto()
        .seal(b"scim_token", doc.id.as_bytes(), &json)
        .unwrap();
    let stale_row = ResealRow {
        id: doc.id.clone(),
        doc_type: "scim_token".to_string(),
        schema_version: 1,
        encapped_key: sealed.encapped_key.unwrap(),
        data: sealed.data,
    };
    let store = store_with(&pool, &old.rotated_for_test());
    let (encapped_before, ..) = raw_row(&pool, &doc.id).await;

    assert!(matches!(
        store.reseal_row(&stale_row).await.unwrap(),
        RowOutcome::Raced
    ));
    let (encapped_after, ..) = raw_row(&pool, &doc.id).await;
    assert_eq!(encapped_before, encapped_after, "the row must be untouched");
}
