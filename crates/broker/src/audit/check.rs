//! Verifying the log: whole, when it is opened and once a day, or only its end.
//!
//! The whole log is read in one snapshot, without the write lock and one entry at a
//! time, so its size holds up no writer and does not grow memory.

use std::sync::PoisonError;
use std::time::Duration;

use futures_util::TryStreamExt as _;
use sqlx::{PgConnection, PgPool, Postgres, Row as _, Transaction};
use tokio::io::{AsyncWrite, AsyncWriteExt as _};

use super::known::{self, KnownEntry};
use super::limits::{STATEMENT_WAIT, limit_statements, within};
use super::{AuditError, AuditLog, next_entry};

/// Longest wait for the next entry: a database that no longer answers gives no error.
const ENTRY_WAIT: Duration = Duration::from_secs(60);

/// Verify the whole chain that the database `pool` holds, and that it ends with the last
/// entry recorded. Changes nothing. Returns its last entry.
///
/// # Errors
/// [`AuditError`] naming the entry at fault, or why the database could not be read.
pub async fn verify(pool: &PgPool) -> Result<KnownEntry, AuditError> {
    export(pool, &mut tokio::io::sink()).await
}

/// Write the chain to `out` as JSON lines, verifying it on the way, and return its last
/// entry. What was written before an error is not the whole log.
///
/// # Errors
/// As for [`verify`], or `out` cannot be written.
pub async fn export(
    pool: &PgPool,
    out: &mut (impl AsyncWrite + Unpin),
) -> Result<KnownEntry, AuditError> {
    export_within(pool, out, STATEMENT_WAIT).await
}

/// [`export`], each statement but the one that reads the chain taking `wait` at most.
async fn export_within(
    pool: &PgPool,
    out: &mut (impl AsyncWrite + Unpin),
    wait: Duration,
) -> Result<KnownEntry, AuditError> {
    let mut tx = snapshot(pool, wait).await?;
    read_chain(&mut tx, out, wait).await
}

/// A read-only transaction whose every statement sees the same moment. It is there within
/// `wait`.
async fn snapshot(
    pool: &PgPool,
    wait: Duration,
) -> Result<Transaction<'static, Postgres>, AuditError> {
    let begin = pool.begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
    within(wait, begin).await
}

/// [`export_within`] on `conn`, a transaction where nothing may change the log between two
/// statements. Later statements in it have no limit.
pub(super) async fn read_chain(
    conn: &mut PgConnection,
    out: &mut (impl AsyncWrite + Unpin),
    wait: Duration,
) -> Result<KnownEntry, AuditError> {
    limit_statements(&mut *conn, wait).await?;
    let recorded = known::recorded(&mut *conn).await?;
    limit_statements(&mut *conn, Duration::ZERO).await?;
    let mut end = KnownEntry::genesis();
    let mut rows =
        sqlx::query("SELECT seq, hash, line FROM audit_entries ORDER BY seq").fetch(&mut *conn);
    while let Some(row) = tokio::time::timeout(ENTRY_WAIT, rows.try_next())
        .await
        .map_err(|_| AuditError::Late)??
    {
        let line: &str = row.try_get("line")?;
        let next = next_entry(&end, line.as_bytes())?;
        let stored = KnownEntry::stored(row.try_get("seq")?, row.try_get("hash")?);
        if stored.seq != next.seq {
            return Err(AuditError::SeqGap {
                expected: next.seq,
                found: stored.seq,
            });
        }
        if stored.hash != next.hash {
            return Err(AuditError::BrokenChain { seq: next.seq });
        }
        out.write_all(line.as_bytes()).await?;
        out.write_all(b"\n").await?;
        end = next;
    }
    out.flush().await?;
    end.is_end(recorded.unwrap_or_else(KnownEntry::genesis))?;
    Ok(end)
}

/// Refuse a server whose `fsync` is `setting` and loses what it said it stored.
fn check_fsync(setting: &str) -> Result<(), AuditError> {
    if setting == "off" {
        return Err(AuditError::NoFsync);
    }
    Ok(())
}

impl AuditLog {
    /// Open the log that the database `pool` holds, verifying the whole chain. A chain
    /// that does not verify still opens, but takes no entry: whatever gives access writes
    /// its entry first, so it is refused, and what ends access goes on.
    ///
    /// # Errors
    /// The database cannot be read, [`AuditError::NoFsync`], or [`AuditError::NotImported`]:
    /// whoever goes on with such a log stores entries that wait for it, and an import is
    /// refused while any does.
    pub async fn open(pool: &PgPool) -> Result<Self, AuditError> {
        let fsync: String = sqlx::query_scalar("SELECT pg_catalog.current_setting('fsync')")
            .fetch_one(pool)
            .await?;
        check_fsync(&fsync)?;
        let log = Self::unverified(pool);
        match log.check().await {
            Err(AuditError::KnownEntryMissing { known, last: 0 }) => {
                Err(AuditError::NotImported(known))
            }
            Err(e) if !e.is_refusal() => Err(e),
            _ => Ok(log),
        }
    }

    /// Verify the whole chain again, without the write lock. While it does not verify,
    /// the log takes no entry.
    ///
    /// # Errors
    /// What is wrong with the chain, or why it could not be read. That says nothing of
    /// the chain, so a log that was refused stays refused, and another stays usable.
    pub(crate) async fn check(&self) -> Result<(), AuditError> {
        let mut nowhere = tokio::io::sink();
        // Boxed, as it is large and part of everything that opens the log.
        let checking = Box::pin(export_within(
            &self.pool,
            &mut nowhere,
            self.statement_wait(),
        ));
        let found = checking.await.map(drop);
        match &found {
            Ok(()) => self.set_refused(None),
            Err(e) if e.is_refusal() => {
                tracing::error!(target: "audit", error = %e, "the audit log is refused");
                self.set_refused(Some(e.to_string()));
            }
            Err(_) => {}
        }
        found
    }

    /// Check only that the log ends with the last entry recorded, as each append does,
    /// that it was not refused when it was last verified, and that the database took the
    /// last entry. This writes nothing, so a log that takes entries again is found only
    /// once one was written.
    ///
    /// It waits for the appends under way first, and the caller limits that: an append that
    /// hangs gives no error.
    ///
    /// # Errors
    /// What an append would be refused for, why the log could not be read, or
    /// [`AuditError::Unwritable`].
    pub(crate) async fn check_end(&self) -> Result<(), AuditError> {
        self.refuse_if_broken()?;
        self.settled().await;
        let wait = self.statement_wait();
        let mut tx = snapshot(&self.pool, wait).await?;
        limit_statements(&mut tx, wait).await?;
        known::last(&mut tx).await?;
        let unwritable = self
            .unwritable
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        unwritable
            .clone()
            .map_or(Ok(()), |why| Err(AuditError::Unwritable(why)))
    }
}

#[cfg(test)]
mod tests {
    use super::{AuditError, check_fsync};

    #[test]
    fn a_server_that_can_lose_what_it_stored_is_refused() {
        assert!(matches!(check_fsync("off"), Err(AuditError::NoFsync)));
        check_fsync("on").unwrap();
    }
}
