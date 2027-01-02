// SPDX-License-Identifier: Apache-2.0 OR MIT
#![expect(
    clippy::unwrap_used,
    clippy::unreachable,
    reason = "test code: panic on assertion failure is acceptable"
)]

use super::*;
use crate::crypto::document_crypto::{HpkeDocumentCrypto, PlaintextDocumentCrypto};
use crate::db::documents::scim::ScimTokenDoc;
use crate::db::store::DocumentStore;
use crate::db::store::reseal::tests::{store_with, token};
use crate::db::store::tests::test_pool;

async fn refusal(pool: &Pool, crypto: &dyn DocumentCrypto) -> DocumentKeyCheckError {
    check_document_keys(pool, crypto)
        .await
        .unwrap_err()
        .downcast::<DocumentKeyCheckError>()
        .unwrap()
}

#[tokio::test]
async fn an_empty_database_accepts_any_configuration() {
    let pool = test_pool().await;
    let key = HpkeDocumentCrypto::generate_for_test();
    check_document_keys(&pool, &key).await.unwrap();
    check_document_keys(&pool, &PlaintextDocumentCrypto)
        .await
        .unwrap();
}

#[tokio::test]
async fn the_key_that_wrote_the_rows_is_accepted() {
    let pool = test_pool().await;
    let key = HpkeDocumentCrypto::generate_for_test();
    store_with(&pool, &key).insert(&token("t")).await.unwrap();

    check_document_keys(&pool, &key).await.unwrap();
}

/// The `document_key` block is swapped for a new one and the old one is not
/// kept as a secondary.
#[tokio::test]
async fn replacing_the_key_outright_is_refused() {
    let pool = test_pool().await;
    let old = HpkeDocumentCrypto::generate_for_test();
    store_with(&pool, &old).insert(&token("t")).await.unwrap();

    let new = HpkeDocumentCrypto::generate_for_test();
    assert_eq!(
        refusal(&pool, &new).await,
        DocumentKeyCheckError::Replaced { tried: 1 }
    );

    // Putting the old block back as a secondary is the whole repair.
    let repaired = old.rotated_for_test();
    check_document_keys(&pool, &repaired).await.unwrap();
}

/// A secondary key is removed while rows still name it.
#[tokio::test]
async fn removing_a_secondary_key_that_rows_still_name_is_refused() {
    let pool = test_pool().await;
    let old = HpkeDocumentCrypto::generate_for_test();
    let staged = old.with_new_secondary_key_for_test();
    // Written while two keys were loaded, so the row names the old key.
    store_with(&pool, &staged)
        .insert(&token("t"))
        .await
        .unwrap();

    let new_alone = HpkeDocumentCrypto::generate_for_test();
    assert_eq!(
        refusal(&pool, &new_alone).await,
        DocumentKeyCheckError::Missing {
            key_id: old.primary_key_id().to_string()
        }
    );
}

/// A secondary key is removed before the pass has moved the rows that
/// predate key IDs.
#[tokio::test]
async fn removing_a_secondary_key_before_the_pass_finishes_is_refused() {
    let pool = test_pool().await;
    let old = HpkeDocumentCrypto::generate_for_test();
    store_with(&pool, &old).insert(&token("old")).await.unwrap();
    let rotated = old.rotated_for_test();
    store_with(&pool, &rotated)
        .insert(&token("new"))
        .await
        .unwrap();

    let removed_early = rotated.without_secondary_keys_for_test();
    assert_eq!(
        refusal(&pool, &removed_early).await,
        DocumentKeyCheckError::Replaced { tried: 1 }
    );

    // Once the pass has run, the same removal is accepted.
    store_with(&pool, &rotated).reseal_pass(100).await.unwrap();
    check_document_keys(&pool, &removed_early).await.unwrap();
}

/// The `document_key` block is deleted from the configuration.
#[tokio::test]
async fn removing_the_key_altogether_is_refused() {
    let pool = test_pool().await;
    let key = HpkeDocumentCrypto::generate_for_test();
    store_with(&pool, &key).insert(&token("t")).await.unwrap();

    assert_eq!(
        refusal(&pool, &PlaintextDocumentCrypto).await,
        DocumentKeyCheckError::Removed
    );
}

/// A `document_key` block is added to a deployment that has been running
/// unencrypted.
#[tokio::test]
async fn adding_a_key_to_a_plaintext_database_is_refused() {
    let pool = test_pool().await;
    DocumentStore::new(pool.clone(), std::sync::Arc::new(PlaintextDocumentCrypto))
        .insert(&token("t"))
        .await
        .unwrap();

    let key = HpkeDocumentCrypto::generate_for_test();
    assert_eq!(
        refusal(&pool, &key).await,
        DocumentKeyCheckError::AddedToPlaintextDatabase
    );
    // Because it was refused, no encrypted row was written beside the
    // plaintext ones, so taking the block out again still starts.
    check_document_keys(&pool, &PlaintextDocumentCrypto)
        .await
        .unwrap();
}

/// One row that no key opens must not keep a correctly configured server
/// down.
#[tokio::test]
async fn one_damaged_row_does_not_block_startup() {
    let pool = test_pool().await;
    let key = HpkeDocumentCrypto::generate_for_test();
    let store = store_with(&pool, &key);
    store.insert(&token("good")).await.unwrap();
    let damaged = store.insert(&token("damaged")).await.unwrap();
    // Sealed by a key nobody holds, and naming no key.
    let stray = HpkeDocumentCrypto::generate_for_test()
        .seal(b"scim_token", damaged.id.as_bytes(), b"{}")
        .unwrap();
    let Pool::Sqlite(p) = &pool else {
        unreachable!()
    };
    sqlx::query("UPDATE documents SET encapped_key = ?, data = ? WHERE id = ?")
        .bind(stray.encapped_key.unwrap())
        .bind(stray.data)
        .bind(&damaged.id)
        .execute(p)
        .await
        .unwrap();

    check_document_keys(&pool, &key).await.unwrap();
}

/// Rows keep naming their key once the secondary key is removed, so the
/// check stays exact after the rotation ends.
#[tokio::test]
async fn rows_keep_naming_their_key_after_the_rotation() {
    let pool = test_pool().await;
    let old = HpkeDocumentCrypto::generate_for_test();
    let rotated = old.rotated_for_test();
    store_with(&pool, &rotated)
        .insert(&token("t"))
        .await
        .unwrap();

    let alone = rotated.without_secondary_keys_for_test();
    check_document_keys(&pool, &alone).await.unwrap();
    let doc = store_with(&pool, &alone)
        .insert(&token("later"))
        .await
        .unwrap();

    // The next rotation away from this key, with the key then dropped too
    // early, is caught by name.
    let next = HpkeDocumentCrypto::generate_for_test();
    assert_eq!(
        refusal(&pool, &next).await,
        DocumentKeyCheckError::Missing {
            key_id: alone.primary_key_id().to_string()
        }
    );
    let found = store_with(&pool, &alone)
        .get::<ScimTokenDoc>(&doc.id)
        .await
        .unwrap();
    assert!(found.is_some());
}
