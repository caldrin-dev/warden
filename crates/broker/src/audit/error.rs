//! Why the audit log could not be read or written.

use super::KnownEntry;

/// `SQLSTATE` of a statement that waited for a lock longer than `lock_timeout`.
const LOCK_NOT_AVAILABLE: &str = "55P03";

/// Class of each `SQLSTATE` for a lack of resources: disk, memory, connections.
const INSUFFICIENT_RESOURCES: &str = "53";

/// Audit log failures.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    /// A file with the log could not be read or written.
    #[error("audit log I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The database could not be read or written.
    #[error("the audit log's database failed: {0}")]
    Database(#[source] sqlx::Error),
    /// The database did not send the next entry in time.
    #[error("the audit log's database did not answer in time")]
    Late,
    /// The database may lose what it said it stored, so no entry in it is on record.
    #[error("the database server runs with fsync off, so it can lose audit entries; turn it on")]
    NoFsync,
    /// An entry is not a valid audit record.
    #[error("audit log line {line} is malformed: {reason}")]
    Malformed {
        /// 1-based line number.
        line: u64,
        /// What is wrong.
        reason: String,
    },
    /// An entry's `prev` or `hash` does not match the chain.
    #[error("audit chain broken at seq {seq}")]
    BrokenChain {
        /// Sequence number of the offending entry.
        seq: u64,
    },
    /// Sequence numbers are not consecutive from 1.
    #[error("audit sequence gap: expected {expected}, found {found}")]
    SeqGap {
        /// The sequence number that should have appeared.
        expected: u64,
        /// The one that did.
        found: u64,
    },
    /// The chain was refused when it was last verified, for this reason, and takes no
    /// entry until it verifies.
    #[error("the audit log was refused and takes no entry: {0}")]
    Refused(String),
    /// The log does not end with the last entry warden recorded, even if what is there
    /// verifies on its own.
    #[error(
        "the audit log ends at entry {last}, not with entry {} (hash {}), the last one warden \
         recorded: entries were removed, added or restored from another copy. If this database \
         had its log in a file until now, stop warden and import it with `warden-server audit \
         import`. Otherwise run `warden-server audit accept` to see what is missing",
        .known.seq, .known.hash
    )]
    KnownEntryMissing {
        /// The entry it should end with.
        known: KnownEntry,
        /// Number of its last entry, 0 if it is empty.
        last: u64,
    },
    /// An event could not be serialised.
    #[error("audit event serialisation failed: {0}")]
    Serialize(#[from] serde_json::Error),
    /// A file ends with a partial line.
    #[error("the audit log's file ends with an unterminated line of {bytes} bytes")]
    UnterminatedTail {
        /// Length of the unterminated tail.
        bytes: usize,
    },
    /// An entry's line would be longer than any line the log reads back. It
    /// was not written, and the log stays usable.
    #[error(
        "audit entry of type {kind} is {bytes} bytes, more than the {limit} the log can read back; not written"
    )]
    EntryTooLarge {
        /// The event's type, as on its line.
        kind: String,
        /// Length of its line.
        bytes: usize,
        /// The longest line the log takes.
        limit: usize,
    },
    /// The last entry could not be written, for this reason, and none was since. The log can
    /// be read.
    #[error("the last audit entry could not be written, and none was since: {0}")]
    Unwritable(String),
    /// An import or an accepted log was refused because a broker uses the database.
    #[error("a broker is running on this database: stop warden first")]
    BrokerRunning,
    /// Another writer held a lock for too long.
    #[error("timed out waiting for the audit log lock")]
    LockTimeout,
    /// The system clock is before 1970 or out of range.
    #[error("the server's clock is wrong, so the audit log cannot date an entry")]
    Clock,
    /// A change that ends access was rolled back, for this reason. Nothing was changed.
    #[error("the change was rolled back: {0}")]
    RolledBack(String),
    /// The database did not confirm a commit, so it is not known whether a change was made.
    #[error(
        "the database did not confirm the change, so it may have been made: look before \
             repeating it"
    )]
    CommitUnknown,
    /// An import was refused because the database has a log.
    #[error("the database already has audit entries, so none was imported")]
    NotEmpty,
    /// The log verifies, so there is no other one to accept.
    #[error("the audit log verifies: nothing to accept")]
    NothingToAccept,
    /// Another last entry was named than the one warden recorded.
    #[error("the last entry warden recorded is {recorded}, not {named}")]
    OtherLastEntry {
        /// The one recorded.
        recorded: u64,
        /// The one named.
        named: u64,
    },
}

impl From<sqlx::Error> for AuditError {
    fn from(e: sqlx::Error) -> Self {
        let code = e
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code);
        if code.as_deref() == Some(LOCK_NOT_AVAILABLE) {
            Self::LockTimeout
        } else if matches!(&e, sqlx::Error::Io(io) if io.kind() == std::io::ErrorKind::TimedOut) {
            Self::Late
        } else {
            Self::Database(e)
        }
    }
}

impl AuditError {
    /// Whether the database lacked something it needs, such as room on its disk.
    pub(super) fn is_out_of_resources(&self) -> bool {
        let Self::Database(e) = self else {
            return false;
        };
        e.as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .is_some_and(|code| code.starts_with(INSUFFICIENT_RESOURCES))
    }

    /// Whether the database works, whatever it said: the connection can go on after this.
    /// Otherwise it can only be closed.
    pub(super) fn is_answer(&self) -> bool {
        match self {
            Self::Late => false,
            Self::Database(e) => e.as_database_error().is_some(),
            _ => true,
        }
    }

    /// Whether a change that failed with this may have been made all the same. Whoever sent
    /// the commit decided that: see [`CommitError`](crate::requests::CommitError). After any
    /// other error it was not made.
    pub(crate) const fn is_unconfirmed(&self) -> bool {
        matches!(self, Self::CommitUnknown)
    }

    /// Says what became of a change that failed with this in
    /// [`commit_recorded`](crate::requests::commit_recorded). `look` is the command that
    /// shows it.
    pub(crate) fn of_change(&self, look: &str) -> String {
        if self.is_unconfirmed() {
            format!("{self}. `{look}` shows whether it was")
        } else {
            format!("the change was not made, because it could not be put in the audit log: {self}")
        }
    }

    /// Whether the log is refused because it is not the one warden wrote: it was cut,
    /// replaced or changed. The others say that it could not be read or written, which
    /// says nothing of what it holds.
    #[must_use]
    pub const fn is_refusal(&self) -> bool {
        matches!(
            self,
            Self::Malformed { .. }
                | Self::BrokenChain { .. }
                | Self::SeqGap { .. }
                | Self::Refused(_)
                | Self::KnownEntryMissing { .. }
        )
    }
}
