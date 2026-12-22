//! Accepting a log that does not hold the last entry the database knows: a new one
//! after the old was archived, or what is left after a real loss.
//!
//! Only `warden-server audit accept` comes here, on the owner's word. The log then
//! starts, or goes on, with an entry naming the one that is missing, so that the
//! break is on record.

use std::path::Path;

use sqlx::SqlitePool;

use super::{AuditError, AuditEvent, AuditLog, KnownEntry, known, verify_holding};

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
    /// The log does not verify on its own or cannot be written, or `missing` is no
    /// longer the last entry the database knows.
    pub async fn accept(
        path: &Path,
        pool: &SqlitePool,
        missing: &KnownEntry,
    ) -> Result<(), AuditError> {
        // Not tied to the database yet, which would refuse it.
        let log = Self::open_any(path).await?;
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
