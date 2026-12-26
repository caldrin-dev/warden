//! Verifying the log: whole, when it is opened and once a day, or only its end.
//!
//! The whole log is read in one snapshot, without the write lock and one entry at a
//! time, so its size holds up no writer and does not grow memory.

use std::time::Duration;

use futures_util::TryStreamExt as _;
use sqlx::{PgConnection, PgPool, Postgres, Row as _, Transaction};
use tokio::io::{AsyncWrite, AsyncWriteExt as _};

use super::known::{self, KnownEntry};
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
    let mut tx = snapshot(pool).await?;
    read_chain(&mut tx, out).await
}

/// A read-only transaction whose every statement sees the same moment.
async fn snapshot(pool: &PgPool) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    pool.begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
}

/// [`export`] on `conn`, where nothing may change the log between two statements.
pub(super) async fn read_chain(
    conn: &mut PgConnection,
    out: &mut (impl AsyncWrite + Unpin),
) -> Result<KnownEntry, AuditError> {
    let recorded = known::recorded(&mut *conn).await?;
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
    /// The database cannot be read, or [`AuditError::NoFsync`].
    pub async fn open(pool: &PgPool) -> Result<Self, AuditError> {
        let fsync: String = sqlx::query_scalar("SELECT pg_catalog.current_setting('fsync')")
            .fetch_one(pool)
            .await?;
        check_fsync(&fsync)?;
        let log = Self::unverified(pool);
        match log.check().await {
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
        let found = verify(&self.pool).await.map(drop);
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
    /// and that it was not refused when it was last verified.
    ///
    /// # Errors
    /// What an append would be refused for, or why the log could not be read.
    pub(crate) async fn check_end(&self) -> Result<(), AuditError> {
        self.refuse_if_broken()?;
        known::last(&mut *self.pool.acquire().await?).await?;
        Ok(())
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
