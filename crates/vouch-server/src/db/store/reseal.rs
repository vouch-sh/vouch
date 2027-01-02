// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Re-seal pass: move every row onto the primary document key.
//!
//! During a key rotation (a secondary key is loaded, [`DocumentCrypto::keys`]) rows
//! written before the rotation are still sealed, and indexed, under a
//! secondary key. Ordinary writes re-seal a row and rebuild its index entries
//! as a side effect, but a row nobody writes would stay where it is, and
//! become unreadable the day its key is removed. [`DocumentStore::reseal_pass`]
//! does to every such row what a write would: open it, seal it under the
//! primary key, and replace its index entries.
//!
//! The pass holds no state. Its work set is "encrypted rows whose
//! encapsulated key does not start with the primary key's tag prefix", read
//! fresh from the table each time, so it can stop anywhere and be run again,
//! by any number of servers at once.
//!
//! A row is rewritten only if its encapsulated key is still the one that was
//! read. Every seal draws a fresh encapsulated key, so any write that lands
//! in between changes it, and the pass then leaves the row to that writer.
//! The row's `version` and `updated_at` are not touched: the document did not
//! change, and bumping `version` would fail a concurrent `compare_and_update`
//! for no reason.

use anyhow::Result;
use sea_query::{Expr, ExprTrait, Order, Query};

use super::{DocumentIndexes, DocumentStore, Documents, build_index_insert};
use crate::crypto::document_crypto::{DocumentCrypto, DocumentKeys, EncryptedDocument};
use crate::db::documents::index_entries_of;

/// Rows read per query of the pass.
const RESEAL_BATCH: u64 = 200;

/// Row counts by the key each row's encapsulated key names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RowsByKey {
    /// Rows that name the primary key. These are done.
    pub primary: u64,
    /// Rows that name each secondary key, as `(key ID, rows)` in the order
    /// the keys are loaded.
    pub secondary: Vec<(String, u64)>,
    /// Rows that name no loaded key: written before key IDs, or while one
    /// key was loaded.
    pub unnamed: u64,
}

impl RowsByKey {
    /// Rows the pass still has to move to the primary key.
    pub(crate) fn remaining(&self) -> u64 {
        self.secondary
            .iter()
            .fold(self.unnamed, |sum, (_, rows)| sum.saturating_add(*rows))
    }
}

/// What one [`DocumentStore::reseal_pass`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResealReport {
    /// Rows moved to the primary key.
    pub resealed: u64,
    /// Rows left alone because a concurrent write replaced them first; that
    /// write sealed them under the primary key.
    pub raced: u64,
    /// Rows that could not be moved: they did not open under any loaded key,
    /// or their `doc_type` is not one this build defines. They stay in the
    /// work set and are retried by every pass.
    pub failed: u64,
    /// The error from the first row counted in `failed`.
    pub first_failure: Option<String>,
    /// Where every encrypted row stands after the pass. `None` when the pass
    /// found nothing to do, so the table was not counted.
    pub rows: Option<RowsByKey>,
}

/// A row of the pass's work set.
#[derive(sqlx::FromRow)]
struct ResealRow {
    id: String,
    doc_type: String,
    schema_version: i32,
    encapped_key: String,
    data: String,
}

#[derive(sqlx::FromRow)]
struct CountRow {
    #[sqlx(default)]
    count: i64,
}

/// What happened to one row.
enum RowOutcome {
    Resealed,
    Raced,
}

impl DocumentStore {
    /// Move up to `max_rows` rows onto the primary document key.
    ///
    /// Returns `None` when no rotation is in progress (no secondary key
    /// loaded, or plaintext mode): there is then nothing a row could be moved from.
    ///
    /// # Errors
    ///
    /// Returns an error if a database operation fails. A row that cannot be
    /// opened or re-indexed is not an error: it is counted in
    /// [`ResealReport::failed`] and the pass goes on.
    pub(crate) async fn reseal_pass(&self, max_rows: u64) -> Result<Option<ResealReport>> {
        let Some(rotation) = self.crypto.keys().filter(|keys| !keys.secondary.is_empty()) else {
            return Ok(None);
        };

        let mut report = ResealReport {
            resealed: 0,
            raced: 0,
            failed: 0,
            first_failure: None,
            rows: None,
        };
        let mut seen: u64 = 0;
        // Keyset cursor, so a row that fails is passed over rather than read
        // again by the next query of the same pass.
        let mut after_id: Option<String> = None;

        while seen < max_rows {
            let limit = std::cmp::min(RESEAL_BATCH, max_rows.saturating_sub(seen));
            let rows = self
                .rows_off_primary(&rotation, after_id.as_deref(), limit)
                .await?;
            let Some(last) = rows.last() else {
                break;
            };
            after_id = Some(last.id.clone());
            let fetched = rows.len() as u64;

            for row in rows {
                match self.reseal_row(&row).await {
                    Ok(RowOutcome::Resealed) => {
                        report.resealed = report.resealed.saturating_add(1);
                    }
                    Ok(RowOutcome::Raced) => report.raced = report.raced.saturating_add(1),
                    Err(e) => {
                        report.failed = report.failed.saturating_add(1);
                        if report.first_failure.is_none() {
                            report.first_failure =
                                Some(format!("{} document {}: {e:#}", row.doc_type, row.id));
                        }
                    }
                }
            }

            seen = seen.saturating_add(fetched);
            if fetched < limit {
                break;
            }
        }

        if seen > 0 {
            report.rows = Some(self.count_rows_by_key(&rotation).await?);
        }
        Ok(Some(report))
    }

    /// One query of the work set: encrypted rows that do not name the
    /// primary key, in `id` order after `after_id`.
    async fn rows_off_primary(
        &self,
        rotation: &DocumentKeys,
        after_id: Option<&str>,
        limit: u64,
    ) -> Result<Vec<ResealRow>> {
        let mut stmt = Query::select();
        stmt.columns([
            Documents::Id,
            Documents::DocType,
            Documents::SchemaVersion,
            Documents::EncappedKey,
            Documents::Data,
        ])
        .from(Documents::Table)
        .and_where(Expr::col(Documents::EncappedKey).is_not_null())
        .and_where(
            Expr::col(Documents::EncappedKey)
                .not_like(prefix_pattern(&rotation.primary.tag_prefix)),
        )
        .order_by(Documents::Id, Order::Asc)
        .limit(limit);
        if let Some(after_id) = after_id {
            stmt.and_where(Expr::col(Documents::Id).gt(after_id));
        }
        Ok(crate::db_fetch_all!(&self.pool, stmt, ResealRow)?)
    }

    /// Open one row, seal it under the primary key, and replace its index
    /// entries, unless a concurrent write got there first.
    async fn reseal_row(&self, row: &ResealRow) -> Result<RowOutcome> {
        let current = EncryptedDocument {
            encapped_key: Some(row.encapped_key.clone()),
            data: row.data.clone(),
        };
        let info = row.doc_type.as_bytes();
        let aad = row.id.as_bytes();
        let json = self.crypto.open(info, aad, &current)?;
        let Some(indexes) = index_entries_of(&row.doc_type, row.schema_version, &json)? else {
            anyhow::bail!("unknown document type; this server may be too old to re-seal it");
        };
        let sealed = self.crypto.seal(info, aad, &json)?;
        let crypto: &dyn DocumentCrypto = self.crypto.as_ref();

        crate::with_dsql_retry!(async {
            let mut tx = self.pool.begin().await?;

            let update_stmt = Query::update()
                .table(Documents::Table)
                .value(Documents::Data, Expr::val(sealed.data.as_str()))
                .value(
                    Documents::EncappedKey,
                    Expr::val(sealed.encapped_key.as_deref()),
                )
                .and_where(Expr::col(Documents::Id).eq(row.id.as_str()))
                .and_where(Expr::col(Documents::EncappedKey).eq(row.encapped_key.as_str()))
                .to_owned();
            if crate::tx_execute!(tx, update_stmt)?.rows_affected() == 0 {
                return Ok(RowOutcome::Raced);
            }

            let delete_idx_stmt = Query::delete()
                .from_table(DocumentIndexes::Table)
                .and_where(Expr::col(DocumentIndexes::DocumentId).eq(row.id.as_str()))
                .to_owned();
            crate::tx_execute!(tx, delete_idx_stmt)?;

            for entry in &indexes {
                let idx_stmt = build_index_insert(crypto, &row.id, entry)?;
                crate::tx_execute!(tx, idx_stmt)?;
            }

            tx.commit().await?;
            anyhow::Ok(RowOutcome::Resealed)
        })
    }

    /// Count every encrypted row by the key its encapsulated key names.
    ///
    /// # Errors
    ///
    /// Returns an error if a query fails.
    pub(crate) async fn count_rows_by_key(&self, rotation: &DocumentKeys) -> Result<RowsByKey> {
        let total = self.count_encrypted_rows(None).await?;
        let primary = self
            .count_encrypted_rows(Some(&rotation.primary.tag_prefix))
            .await?;
        let mut named = primary;
        let mut secondary = Vec::with_capacity(rotation.secondary.len());
        for key in &rotation.secondary {
            let rows = self.count_encrypted_rows(Some(&key.tag_prefix)).await?;
            named = named.saturating_add(rows);
            secondary.push((key.key_id.to_string(), rows));
        }
        Ok(RowsByKey {
            primary,
            secondary,
            // The counts are separate statements, so a write between them can
            // make the named rows briefly outnumber the total.
            unnamed: total.saturating_sub(named),
        })
    }

    /// Count encrypted rows, all of them or those whose encapsulated key
    /// starts with `tag_prefix`.
    async fn count_encrypted_rows(&self, tag_prefix: Option<&str>) -> Result<u64> {
        let mut stmt = Query::select();
        stmt.expr_as(
            Expr::col(Documents::Id).count(),
            sea_query::Alias::new("count"),
        )
        .from(Documents::Table)
        .and_where(Expr::col(Documents::EncappedKey).is_not_null());
        if let Some(tag_prefix) = tag_prefix {
            stmt.and_where(Expr::col(Documents::EncappedKey).like(prefix_pattern(tag_prefix)));
        }
        let row: CountRow = crate::db_fetch_one!(&self.pool, stmt, CountRow)?;
        Ok(u64::try_from(row.count).unwrap_or(0))
    }
}

/// The `LIKE` pattern matching values that start with `tag_prefix`.
///
/// A tag prefix is `hpke:`, hex digits and colons
/// ([`KeyTag::tag_prefix`](crate::crypto::document_crypto::KeyTag)),
/// so it holds no `%` or `_` to escape.
fn prefix_pattern(tag_prefix: &str) -> String {
    format!("{tag_prefix}%")
}

#[cfg(test)]
pub(crate) mod tests;
