//! Moving a log from the file that earlier versions wrote into the database.

use std::fs::File;
use std::io::BufReader;
use std::path::Path;

use sqlx::{PgConnection, PgPool};
use tokio::sync::mpsc;

use super::file::read_entries;
use super::known::{self, KnownEntry, stored_seq};
use super::{AuditError, join_error};
use crate::requests::begin;
use crate::store;

/// Entries stored with one statement, unless their lines reach [`BATCH_BYTES`] first.
const BATCH_ENTRIES: usize = 1000;

/// Length of the lines after which a batch is stored.
const BATCH_BYTES: usize = 4 * 1024 * 1024;

/// Rows of `audit_entries`, by column.
#[derive(Default)]
struct Batch {
    seqs: Vec<i64>,
    hashes: Vec<String>,
    lines: Vec<String>,
    bytes: usize,
}

impl Batch {
    fn add(&mut self, entry: &KnownEntry, line: &[u8]) -> Result<(), AuditError> {
        let line = std::str::from_utf8(line).map_err(|e| AuditError::Malformed {
            line: entry.seq,
            reason: e.to_string(),
        })?;
        self.seqs.push(stored_seq(entry.seq)?);
        self.hashes.push(entry.hash.clone());
        self.bytes += line.len();
        self.lines.push(line.to_owned());
        Ok(())
    }

    const fn is_full(&self) -> bool {
        self.seqs.len() >= BATCH_ENTRIES || self.bytes >= BATCH_BYTES
    }

    async fn store(self, conn: &mut PgConnection) -> Result<(), AuditError> {
        sqlx::query(
            "INSERT INTO audit_entries (seq, hash, line) \
             SELECT * FROM UNNEST($1::bigint[], $2::text[], $3::text[])",
        )
        .bind(self.seqs)
        .bind(self.hashes)
        .bind(self.lines)
        .execute(conn)
        .await?;
        Ok(())
    }
}

/// Verify the log in the file at `path`, sending its entries in batches to `batches`,
/// and check that it holds `recorded`. Blocking.
fn read_file(
    path: &Path,
    recorded: Option<KnownEntry>,
    batches: &mpsc::Sender<Batch>,
) -> Result<KnownEntry, AuditError> {
    let mut is_found = recorded
        .as_ref()
        .is_none_or(|recorded| *recorded == KnownEntry::genesis());
    let mut batch = Batch::default();
    // A receiver that is gone has its own error to report.
    let send = |batch| batches.blocking_send(batch).map_err(|_| AuditError::Late);
    let end = read_entries(BufReader::new(File::open(path)?), |entry, line| {
        is_found |= recorded.as_ref() == Some(entry);
        batch.add(entry, line)?;
        if batch.is_full() {
            send(std::mem::take(&mut batch))?;
        }
        Ok(())
    })?;
    send(batch)?;
    match recorded {
        Some(known) if !is_found => Err(AuditError::KnownEntryMissing {
            known,
            last: end.seq,
        }),
        _ => Ok(end),
    }
}

/// Keep a broker from starting until the transaction on `conn` ends. Both commands hold the
/// write lock for as long as reading the whole log takes, and a running broker would go on
/// with what it knows of the old one. As nothing else then needs the lock, this lifts the
/// limits of [`begin`]: one statement can copy all of the log, and between two a file is read.
///
/// # Errors
/// [`AuditError::BrokerRunning`], or the database failed.
pub(super) async fn require_stopped(conn: &mut PgConnection) -> Result<(), AuditError> {
    if !store::claim_stopped(conn).await? {
        return Err(AuditError::BrokerRunning);
    }
    sqlx::raw_sql(
        "SET LOCAL statement_timeout = 0; SET LOCAL idle_in_transaction_session_timeout = 0",
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Have the database count what an import stored, so that it reads the log by its index: a
/// check gives up on one that is sorted first, once that takes over a minute. Whether it
/// did: it only warns a role that does not own the table.
///
/// # Errors
/// The database failed. The log is whole all the same.
pub async fn analyze(pool: &PgPool) -> Result<bool, AuditError> {
    sqlx::raw_sql("ANALYZE audit_entries").execute(pool).await?;
    let is_counted = sqlx::query_scalar(
        "SELECT reltuples >= 0 FROM pg_class WHERE oid = 'audit_entries'::regclass",
    )
    .fetch_one(pool)
    .await?;
    Ok(is_counted)
}

/// Store the log in the file at `path` as the log of the database `pool`, which must
/// have none, in one transaction. The file must hold the last entry that the database
/// recorded, and may go on after it, as a crash between the two could leave it. Returns
/// the last entry. The file is not changed. Entries that wait in the database stay there:
/// the server writes them after these.
///
/// # Errors
/// Nothing was imported: a broker is running, the database has a log, the file does not
/// verify or lacks the entry recorded, or either cannot be used.
pub async fn import(pool: &PgPool, path: &Path) -> Result<KnownEntry, AuditError> {
    let mut tx = begin(pool).await?;
    require_stopped(&mut tx).await?;
    let has_entries: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM audit_entries)")
        .fetch_one(&mut *tx)
        .await?;
    if has_entries {
        return Err(AuditError::NotEmpty);
    }
    let recorded = known::recorded(&mut tx, "").await?;
    let (sender, mut batches) = mpsc::channel::<Batch>(1);
    let path = path.to_owned();
    let reading = tokio::task::spawn_blocking(move || read_file(&path, recorded, &sender));
    while let Some(batch) = batches.recv().await {
        batch.store(&mut tx).await?;
    }
    let end = reading.await.map_err(join_error)??;
    known::record(&mut tx, &end).await?;
    tx.commit().await?;
    Ok(end)
}
