//! The last entry the database knows, which the log must still hold.
//!
//! A log cut at the end of an entry verifies on its own, so only something kept
//! outside it can tell that entries are missing. After each append the entry's
//! number and hash are stored in `audit_head`, and every process that opens the log
//! or adds to it first checks that the log holds that entry.
//!
//! The log is written first, so a crash between the two writes leaves it ahead of
//! the database. That is accepted: the log must hold the stored entry, not end with
//! it. The stored entry only ever moves forward, except in
//! [`AuditLog::accept`](super::AuditLog::accept).

use std::fs::Metadata;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use sqlx::{PgPool, Row as _};

use super::{AuditError, GENESIS, Head};
use crate::store;

#[cfg(test)]
mod tests;

/// An entry of the audit log: its number and its hash. Number 0, with 64 zeros, is
/// the start of a log with no entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownEntry {
    /// Its sequence number.
    pub seq: u64,
    /// Its hash, which covers every entry before it too.
    pub hash: String,
}

impl From<&Head> for KnownEntry {
    fn from(head: &Head) -> Self {
        Self {
            seq: head.seq,
            hash: head.hash.clone(),
        }
    }
}

/// Watches for one entry while the log is read.
pub(super) struct Search<'a> {
    wanted: Option<&'a KnownEntry>,
    is_found: bool,
}

impl<'a> Search<'a> {
    /// Look for `wanted`. With `None`, there is nothing to miss.
    pub(super) fn new(wanted: Option<&'a KnownEntry>) -> Self {
        let is_found = wanted.is_none_or(|w| w.seq == 0 && w.hash == GENESIS);
        Self { wanted, is_found }
    }

    /// Note that the log holds the entry at `head`.
    pub(super) fn see(&mut self, head: &Head) {
        if let Some(wanted) = self.wanted
            && wanted.seq == head.seq
            && wanted.hash == head.hash
        {
            self.is_found = true;
        }
    }

    /// Check that the entry was seen in the log that ends at entry `last`.
    ///
    /// # Errors
    /// [`AuditError::KnownEntryMissing`].
    pub(super) fn finish(&self, last: u64) -> Result<(), AuditError> {
        match self.wanted {
            Some(wanted) if !self.is_found => Err(AuditError::KnownEntryMissing {
                known: wanted.clone(),
                last,
            }),
            _ => Ok(()),
        }
    }
}

/// A search of the whole log that did not find its entry, and the file it read. The
/// same search of the same file is not worth repeating: it holds up every entry for as
/// long as reading the log takes.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Missed {
    known: KnownEntry,
    len: u64,
    /// When the file was last modified, in seconds and nanoseconds.
    modified: (i64, i64),
}

impl Missed {
    /// A failed search for `known` in the file that `file` describes.
    pub(super) fn new(known: &KnownEntry, file: &Metadata) -> Self {
        Self {
            known: known.clone(),
            len: file.len(),
            modified: (file.mtime(), file.mtime_nsec()),
        }
    }
}

fn unreadable(e: impl std::fmt::Display) -> AuditError {
    AuditError::KnownEntryUnreadable(e.to_string())
}

/// The last entry the database knows, or `None` if it has never known one.
///
/// # Errors
/// [`AuditError::KnownEntryUnreadable`].
pub(super) async fn load(pool: &PgPool) -> Result<Option<KnownEntry>, AuditError> {
    let row = sqlx::query("SELECT seq, hash FROM audit_head WHERE id = 1")
        .fetch_optional(pool)
        .await
        .map_err(unreadable)?;
    row.map(|row| {
        let seq: i64 = row.try_get("seq").map_err(unreadable)?;
        Ok(KnownEntry {
            seq: u64::try_from(seq).map_err(unreadable)?,
            hash: row.try_get("hash").map_err(unreadable)?,
        })
    })
    .transpose()
}

/// The last entry known to the database file `db`, read without changing it, or
/// `None` if it has never known one. A database from
/// before this was stored knows no entry.
///
/// # Errors
/// Why the database could not be read.
pub async fn known_entry_read_only(db: &Path) -> Result<Option<KnownEntry>, String> {
    let pool = store::open_read_only(db).await.map_err(|e| e.to_string())?;
    let known = match store::has_table(&pool, "audit_head").await {
        Ok(true) => load(&pool).await.map_err(|e| e.to_string()),
        Ok(false) => Ok(None),
        Err(e) => Err(e.to_string()),
    };
    pool.close().await;
    known
}

/// `seq` as the database holds it.
fn stored_seq(seq: u64) -> Result<i64, AuditError> {
    i64::try_from(seq).map_err(|e| AuditError::KnownEntryNotStored(e.to_string()))
}

/// Store `entry` as the last one known, unless a later one is: another process may
/// have added to the log since, and stored its own first.
///
/// # Errors
/// [`AuditError::KnownEntryNotStored`].
pub(super) async fn advance(pool: &PgPool, entry: &KnownEntry) -> Result<(), AuditError> {
    sqlx::query(
        "INSERT INTO audit_head (id, seq, hash) VALUES (1, $1, $2) \
                 ON CONFLICT (id) DO UPDATE SET seq = excluded.seq, hash = excluded.hash \
                 WHERE excluded.seq > audit_head.seq",
    )
    .bind(stored_seq(entry.seq)?)
    .bind(&entry.hash)
    .execute(pool)
    .await
    .map_err(|e| AuditError::KnownEntryNotStored(e.to_string()))?;
    Ok(())
}

/// Store `new` in place of `old`, whichever is later, only if `old` is still the one
/// stored.
///
/// # Errors
/// [`AuditError::KnownEntryNotStored`], also when another entry was stored since.
pub(super) async fn replace(
    pool: &PgPool,
    old: &KnownEntry,
    new: &KnownEntry,
) -> Result<(), AuditError> {
    let replaced = sqlx::query(
        "UPDATE audit_head SET seq = $1, hash = $2 WHERE id = 1 AND seq = $3 AND hash = $4",
    )
    .bind(stored_seq(new.seq)?)
    .bind(&new.hash)
    .bind(stored_seq(old.seq)?)
    .bind(&old.hash)
    .execute(pool)
    .await
    .map_err(|e| AuditError::KnownEntryNotStored(e.to_string()))?;
    if replaced.rows_affected() == 1 {
        Ok(())
    } else {
        Err(AuditError::KnownEntryNotStored(
            "another process stored a different one meanwhile".to_owned(),
        ))
    }
}
