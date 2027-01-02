// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Startup check that the configured document keys can read the stored rows.
//!
//! A document key is configuration, and a configuration edit is the one way
//! an operator can strand data: replace the key outright, remove a secondary
//! key that rows still need, or drop the key block altogether. A server that
//! started anyway would fail to read those rows, miss them in every lookup,
//! and write new rows beside them under a different key (or unencrypted),
//! making the state harder to repair with every request. So the server
//! refuses to start instead; each refusal names what to put back, and putting
//! it back is always enough.
//!
//! The check is exact for rows that name their key. Rows that name none are
//! all sealed with one key (the deployment's only key until it first loaded
//! a secondary key, because a server that cannot open them never starts and
//! so never writes beside them), so opening a handful of them decides for
//! all.

use anyhow::Result;
use sea_query::{Expr, ExprTrait, Query};

use super::Documents;
use crate::crypto::document_crypto::{
    DocumentCrypto, DocumentKeyId, DocumentKeys, EncryptedDocument, NAMED_KEY_LIKE_PATTERN,
};
use crate::db::pool::Pool;

/// Rows naming no key that the check tries to open.
///
/// More than one so that a single damaged row cannot keep the server down:
/// the check fails only when none of them opens.
const UNNAMED_SAMPLE: u64 = 8;

/// Why the configured document keys cannot serve the stored rows.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum DocumentKeyCheckError {
    /// Encrypted rows exist and no document key is configured.
    #[error(
        "the database holds encrypted documents, but no document key is configured. Starting \
         would write new documents unencrypted and read none of the existing ones. Restore the \
         document key in the S3 configuration"
    )]
    Removed,
    /// A row names a key that is not loaded.
    #[error(
        "stored documents are sealed with document key {key_id}, which is not configured. Put \
         that key's entry back in `document_keys` in the S3 configuration, without \
         `is_primary`. A key can be removed only after the server logs that no documents remain \
         on it"
    )]
    Missing {
        /// ID of the key the row names.
        key_id: String,
    },
    /// A document key is configured for a database that holds only
    /// unencrypted rows.
    #[error(
        "a document key is configured, but the database holds only unencrypted documents. \
         Encrypting an existing database is not supported: the server would read none of them. \
         Remove the document key from the S3 configuration, or start from an empty database"
    )]
    AddedToPlaintextDatabase,
    /// No loaded key opens the rows that name no key.
    #[error(
        "none of the configured document keys can open the stored documents (tried {tried}). \
         The document key was probably replaced. Put the previous key back as an entry in \
         `document_keys` in the S3 configuration, without `is_primary`; the server then moves \
         every document to the primary key and logs when the old one is no longer needed"
    )]
    Replaced {
        /// How many rows were tried.
        tried: usize,
    },
}

/// What [`check_document_keys`] learned about the stored rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DocumentKeyCheck {
    /// Whether unencrypted rows sit beside encrypted ones. The server cannot
    /// read them; startup warns rather than refuses, because a database in
    /// that state was already in it before this check existed.
    pub unreadable_plaintext_rows: bool,
}

#[derive(sqlx::FromRow)]
struct EncappedKeyRow {
    encapped_key: String,
}

#[derive(sqlx::FromRow)]
struct SampleRow {
    id: String,
    doc_type: String,
    encapped_key: String,
    data: String,
}

/// Verify that `crypto` can read the rows in `pool`.
///
/// # Errors
///
/// Returns a [`DocumentKeyCheckError`] when it cannot, or the database error
/// when a query fails.
pub(crate) async fn check_document_keys(
    pool: &Pool,
    crypto: &dyn DocumentCrypto,
) -> Result<DocumentKeyCheck> {
    let Some(keys) = crypto.keys() else {
        if crypto.is_encrypted() || first_encapped_key(pool, None, &[]).await?.is_none() {
            return Ok(DocumentKeyCheck {
                unreadable_plaintext_rows: false,
            });
        }
        return Err(DocumentKeyCheckError::Removed.into());
    };

    let unreadable_plaintext_rows = has_plaintext_row(pool).await?;
    if unreadable_plaintext_rows && first_encapped_key(pool, None, &[]).await?.is_none() {
        return Err(DocumentKeyCheckError::AddedToPlaintextDatabase.into());
    }

    if let Some(orphan) = first_encapped_key(pool, Some(true), &loaded_patterns(&keys)).await? {
        let key_id = DocumentKeyId::named_in(&orphan)
            .map_or_else(|| "(unreadable tag)".to_string(), |id| id.to_string());
        return Err(DocumentKeyCheckError::Missing { key_id }.into());
    }

    let sample = unnamed_sample(pool).await?;
    let opens = |row: &SampleRow| {
        let doc = EncryptedDocument {
            encapped_key: Some(row.encapped_key.clone()),
            data: row.data.clone(),
        };
        crypto
            .open(row.doc_type.as_bytes(), row.id.as_bytes(), &doc)
            .is_ok()
    };
    if !sample.is_empty() && !sample.iter().any(opens) {
        return Err(DocumentKeyCheckError::Replaced {
            tried: sample.len(),
        }
        .into());
    }

    Ok(DocumentKeyCheck {
        unreadable_plaintext_rows,
    })
}

/// Whether any row is stored unencrypted.
async fn has_plaintext_row(pool: &Pool) -> Result<bool> {
    #[derive(sqlx::FromRow)]
    struct IdRow {
        #[expect(dead_code, reason = "only the row's presence is read")]
        id: String,
    }

    let stmt = Query::select()
        .column(Documents::Id)
        .from(Documents::Table)
        .and_where(Expr::col(Documents::EncappedKey).is_null())
        .limit(1)
        .to_owned();
    let row: Option<IdRow> = crate::db_fetch_optional!(pool, stmt, IdRow)?;
    Ok(row.is_some())
}

/// `LIKE` patterns matching the rows that name each loaded key.
fn loaded_patterns(keys: &DocumentKeys) -> Vec<String> {
    keys.all()
        .map(|key| format!("{}%", key.tag_prefix))
        .collect()
}

/// The encapsulated key of one encrypted row: any (`names_key` is `None`),
/// or one that does or does not name its key, and that matches none of
/// `excluding`.
async fn first_encapped_key(
    pool: &Pool,
    names_key: Option<bool>,
    excluding: &[String],
) -> Result<Option<String>> {
    let mut stmt = Query::select();
    stmt.column(Documents::EncappedKey)
        .from(Documents::Table)
        .and_where(Expr::col(Documents::EncappedKey).is_not_null())
        .limit(1);
    match names_key {
        Some(true) => {
            stmt.and_where(Expr::col(Documents::EncappedKey).like(NAMED_KEY_LIKE_PATTERN));
        }
        Some(false) => {
            stmt.and_where(Expr::col(Documents::EncappedKey).not_like(NAMED_KEY_LIKE_PATTERN));
        }
        None => {}
    }
    for pattern in excluding {
        stmt.and_where(Expr::col(Documents::EncappedKey).not_like(pattern.as_str()));
    }
    let row: Option<EncappedKeyRow> = crate::db_fetch_optional!(pool, stmt, EncappedKeyRow)?;
    Ok(row.map(|row| row.encapped_key))
}

/// A few encrypted rows that name no key.
async fn unnamed_sample(pool: &Pool) -> Result<Vec<SampleRow>> {
    let stmt = Query::select()
        .columns([
            Documents::Id,
            Documents::DocType,
            Documents::EncappedKey,
            Documents::Data,
        ])
        .from(Documents::Table)
        .and_where(Expr::col(Documents::EncappedKey).is_not_null())
        .and_where(Expr::col(Documents::EncappedKey).not_like(NAMED_KEY_LIKE_PATTERN))
        .limit(UNNAMED_SAMPLE)
        .to_owned();
    Ok(crate::db_fetch_all!(pool, stmt, SampleRow)?)
}

#[cfg(test)]
mod tests;
