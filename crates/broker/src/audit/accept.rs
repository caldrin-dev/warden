//! Accepting a log that does not hold the last entry the database knows: a new one
//! after the old was archived, or what is left after a real loss.
//!
//! Only `warden-server audit accept` comes here, on the owner's word. The log then
//! starts, or goes on, with an entry naming the one that is missing, so that the
//! break is on record.

use std::path::Path;
use std::sync::Arc;

use sqlx::SqlitePool;

use super::{AuditError, AuditEvent, AuditLog, KnownEntry, entry_time, known, verify_holding};
use crate::requests::{Clock, SystemClock};

/// How the log at a path compares with the last entry the database knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    /// The database knows no entry yet: any log that verifies is taken as it is.
    NothingKnown,
    /// The log holds the entry, so there is nothing to accept.
    Holds(KnownEntry),
    /// It does not.
    Missing {
        /// The entry that is missing.
        known: KnownEntry,
        /// How many entries the log has, or `None` if there is no file.
        entries: Option<u64>,
    },
}

impl AuditLog {
    /// Compare the log at `path` with the last entry the database knows. Changes
    /// nothing.
    ///
    /// # Errors
    /// The database cannot be read, or the log does not verify on its own.
    pub async fn standing(path: &Path, pool: &SqlitePool) -> Result<Standing, AuditError> {
        let Some(known) = known::load(pool).await? else {
            return Ok(Standing::NothingKnown);
        };
        let (path, wanted) = (path.to_owned(), known.clone());
        let verified = tokio::task::spawn_blocking(move || verify_holding(&path, Some(&wanted)))
            .await
            .map_err(super::join_error)?;
        match verified {
            Ok(_) => Ok(Standing::Holds(known)),
            Err(AuditError::KnownEntryMissing { known, last }) => Ok(Standing::Missing {
                known,
                entries: Some(last),
            }),
            Err(AuditError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok(Standing::Missing {
                    known,
                    entries: None,
                })
            }
            Err(e) => Err(e),
        }
    }

    /// Take the log at `path`, created if there is none, although it does not hold
    /// `missing`, the last entry the database knows. The log gets an
    /// [`AuditEvent::AuditLogAccepted`] entry, which then becomes the last one known.
    /// If this fails halfway the log is still refused, and it can be run again.
    ///
    /// # Errors
    /// The clock cannot date the entry (nothing is then changed), the log does not
    /// verify on its own or cannot be written, or `missing` is no longer the last
    /// entry the database knows.
    pub async fn accept(
        path: &Path,
        pool: &SqlitePool,
        missing: &KnownEntry,
    ) -> Result<(), AuditError> {
        Self::accept_at(path, pool, missing, Arc::new(SystemClock)).await
    }

    /// [`AuditLog::accept`], the entry dated by `clock`.
    async fn accept_at(
        path: &Path,
        pool: &SqlitePool,
        missing: &KnownEntry,
        clock: Arc<dyn Clock>,
    ) -> Result<(), AuditError> {
        // Before a missing file is created.
        entry_time(clock.as_ref())?;
        // Not tied to the database yet, which would refuse it.
        let log = Self::open_any(path).await?;
        log.state.lock().await.clock = clock;
        let after = KnownEntry::from(&log.state.lock().await.head);
        log.append(AuditEvent::AuditLogAccepted {
            missing_seq: missing.seq,
            missing_hash: missing.hash.clone(),
            after_seq: after.seq,
            after_hash: after.hash,
        })
        .await?;
        let accepted = KnownEntry::from(&log.state.lock().await.head);
        known::replace(pool, missing, &accepted).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use warden_broker_proto::Id;

    use super::{AuditError, AuditEvent, AuditLog, Clock, Standing};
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
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::open_with_database(&path, &pool).await.unwrap();
        let entry = AuditEvent::Denied { id: Id::random() };
        log.append(entry).await.unwrap();
        drop(log);
        std::fs::remove_file(&path).unwrap();
        let before = AuditLog::standing(&path, &pool).await.unwrap();
        let Standing::Missing { known, .. } = &before else {
            panic!("the log is gone: {before:?}");
        };

        let refused = AuditLog::accept_at(&path, &pool, known, Arc::new(At(FAR_FUTURE))).await;
        let why = refused.unwrap_err();
        assert!(matches!(why, AuditError::Clock), "{why:?}");
        assert!(why.to_string().contains("the server's clock is wrong"));
        assert!(!path.exists());
        assert_eq!(AuditLog::standing(&path, &pool).await.unwrap(), before);

        AuditLog::accept_at(&path, &pool, known, Arc::new(At(5)))
            .await
            .unwrap();
        AuditLog::open_with_database(&path, &pool).await.unwrap();
    }
}
