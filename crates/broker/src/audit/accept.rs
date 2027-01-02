//! Starting a new log when the one there does not verify and no whole copy is left.
//!
//! Only `warden-server audit accept` comes here, on the owner's word and with warden
//! stopped. The damaged rows are kept in a table of their own, and the new log starts
//! with an entry naming the last one of the old, so that the break is on record.

use std::sync::Arc;

use sqlx::PgPool;

use super::check::read_chain;
use super::import::require_stopped;
use super::known::{self, KnownEntry};
use super::limits::STATEMENT_WAIT;
use super::{AuditError, AuditEvent, AuditLog, entry_time};
use crate::requests::{Clock, SystemClock, begin};

/// The last entry that the database `pool` recorded, number 0 if it never did.
///
/// # Errors
/// The database cannot be read.
pub async fn last_recorded(pool: &PgPool) -> Result<KnownEntry, AuditError> {
    let recorded = known::recorded(&mut *pool.acquire().await?, "").await?;
    Ok(recorded.unwrap_or_else(KnownEntry::genesis))
}

impl AuditLog {
    /// Start a new log in place of the one in the database `pool`, which does not
    /// verify. `last_entry` is the number of the last entry recorded, which shows that
    /// the owner knows what is given up. The old rows move to
    /// `audit_entries_archive_<unix time>`, and entry 1 of the new log is an
    /// [`AuditEvent::AuditLogAccepted`]. It takes the owner of the tables.
    ///
    /// # Errors
    /// Nothing changed: a broker is running, the log verifies, `last_entry` is another one,
    /// the clock cannot date the entry, or the database failed.
    pub async fn accept(pool: &PgPool, last_entry: u64) -> Result<(), AuditError> {
        Self::accept_at(pool, last_entry, Arc::new(SystemClock)).await
    }

    /// [`AuditLog::accept`], the entry dated by `clock`.
    async fn accept_at(
        pool: &PgPool,
        last_entry: u64,
        clock: Arc<dyn Clock>,
    ) -> Result<(), AuditError> {
        let now = entry_time(clock.as_ref())?;
        let mut tx = begin(pool).await?;
        require_stopped(&mut tx).await?;
        // The write lock keeps the log as it is between these statements.
        match read_chain(&mut tx, "", &mut tokio::io::sink(), STATEMENT_WAIT).await {
            Ok(_) => return Err(AuditError::NothingToAccept),
            Err(e) if e.is_refusal() => {}
            Err(e) => return Err(e),
        }
        let missing = known::recorded(&mut tx, "")
            .await?
            .unwrap_or_else(KnownEntry::genesis);
        if missing.seq != last_entry {
            return Err(AuditError::OtherLastEntry {
                recorded: missing.seq,
                named: last_entry,
            });
        }
        // `now` is a number, so nothing in this needs quoting.
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE TABLE audit_entries_archive_{now} AS TABLE audit_entries; \
             TRUNCATE audit_entries"
        )))
        .execute(&mut *tx)
        .await?;
        let start = KnownEntry::genesis();
        known::record(&mut tx, &start).await?;
        let log = Self::unverified(pool);
        log.set_clock(clock);
        let accepted = AuditEvent::AuditLogAccepted {
            missing_seq: missing.seq,
            missing_hash: missing.hash,
            after_seq: start.seq,
            after_hash: start.hash,
        };
        let appended = log.append_in(&mut tx, &accepted).await?;
        tx.commit().await?;
        appended.log();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use warden_broker_proto::Id;

    use super::{AuditError, AuditEvent, AuditLog, Clock, last_recorded};
    use crate::audit::verify;
    use crate::requests::FAR_FUTURE;
    use crate::store;

    struct At(i64);

    impl Clock for At {
        fn now(&self) -> i64 {
            self.0
        }
    }

    #[tokio::test]
    async fn an_unusable_clock_accepts_no_log_and_says_why() {
        let dir = tempfile::tempdir().unwrap();
        let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
        let log = AuditLog::open(&pool).await.unwrap();
        let entry = AuditEvent::Denied {
            id: Id::random(),
            app: None,
        };
        log.append(entry).await.unwrap();
        sqlx::query("DELETE FROM audit_entries")
            .execute(&pool)
            .await
            .unwrap();
        let known = last_recorded(&pool).await.unwrap();

        let why = AuditLog::accept_at(&pool, 1, Arc::new(At(FAR_FUTURE)))
            .await
            .unwrap_err();
        assert!(matches!(why, AuditError::Clock), "{why:?}");
        assert!(why.to_string().contains("the server's clock is wrong"));
        assert_eq!(last_recorded(&pool).await.unwrap(), known);

        AuditLog::accept_at(&pool, 1, Arc::new(At(5)))
            .await
            .unwrap();
        assert_eq!(verify(&pool).await.unwrap().seq, 1);
    }
}
