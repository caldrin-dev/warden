//! Verifying the log: whole, when it is opened and once a day, or only its end.
//!
//! The whole log is read in one snapshot, without the write lock and one entry at a
//! time, so its size holds up no writer and does not grow memory.

use std::time::Duration;

use futures_util::TryStreamExt as _;
use sqlx::{Connection as _, PgConnection, PgPool, Row as _};
use tokio::io::{AsyncWrite, AsyncWriteExt as _};

use super::known::{self, KnownEntry};
use super::limits::{Checkout, STATEMENT_WAIT, limit_statements, within};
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
    let mut conn = Checkout::new(pool).await?;
    let mut tx = within(wait, conn.begin_with(SNAPSHOT)).await?;
    // The limits here are those of `read_chain`, not that of the server's connections.
    let unlimited = sqlx::raw_sql("SET LOCAL lock_timeout = 0").execute(&mut *tx);
    within(wait, unlimited).await?;
    let end = read_chain(&mut tx, "", out, wait).await?;
    if within(wait, tx.rollback()).await.is_ok() {
        conn.give_back();
    }
    Ok(end)
}

/// Starts a read-only transaction whose every statement sees the same moment.
const SNAPSHOT: &str = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY";

/// [`export_within`] on `conn`, a transaction where nothing may change the log between two
/// statements. Later statements in it have no limit. `prefix` is what the tables of the log are
/// named with: nothing if their schema is on the search path, and otherwise it and a dot.
pub(super) async fn read_chain(
    conn: &mut PgConnection,
    prefix: &str,
    out: &mut (impl AsyncWrite + Unpin),
    wait: Duration,
) -> Result<KnownEntry, AuditError> {
    within(wait, limit_statements(&mut *conn, wait)).await?;
    let recorded = within(wait, known::recorded(&mut *conn, prefix)).await?;
    within(wait, limit_statements(&mut *conn, Duration::ZERO)).await?;
    let mut end = KnownEntry::genesis();
    // The prefix holds only the name of a state schema, which needs no quoting.
    let mut rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT seq, hash, line FROM {prefix}audit_entries ORDER BY seq"
    )))
    .fetch(&mut *conn);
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
    /// last entry, or would take one now ([`AuditLog::try_again`]). No entry is written.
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
        self.read_end().await?;
        self.try_again().await
    }

    /// [`Self::check_end`], and that the database takes an entry now, also if it took the last one:
    /// for a server that can go without an entry for long, and so would not find out. This tries one
    /// that is always rolled back. What that finds counts for this call alone, so the next one that
    /// passes ends it. As dropping [`Self::try_again`], dropping this rolls back too.
    ///
    /// # Errors
    /// As for [`Self::check_end`], or what an append would fail with.
    pub(crate) async fn check_takes_entries(&self) -> Result<(), AuditError> {
        self.check_end().await?;
        let _turn = self.turn.lock().await;
        self.try_entry().await.map_err(|failed| failed.error)
    }

    /// Check that the log ends with the last entry recorded.
    async fn read_end(&self) -> Result<(), AuditError> {
        let wait = self.statement_wait();
        let mut conn = Checkout::new(&self.pool).await?;
        let mut tx = within(wait, conn.begin_with(SNAPSHOT)).await?;
        within(wait, limit_statements(&mut tx, wait)).await?;
        within(wait, known::last(&mut tx)).await?;
        if within(wait, tx.rollback()).await.is_ok() {
            conn.give_back();
        }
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
