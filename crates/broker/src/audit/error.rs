//! Why the audit log could not be read or written.

use super::KnownEntry;

/// Audit log failures.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    /// The file could not be read or written.
    #[error("audit log I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// A line is not a valid audit record.
    #[error("audit log line {line} is malformed: {reason}")]
    Malformed {
        /// 1-based line number.
        line: u64,
        /// What is wrong.
        reason: String,
    },
    /// A line's `prev` or `hash` does not match the chain.
    #[error("audit chain broken at seq {seq}")]
    BrokenChain {
        /// Sequence number of the offending line.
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
    /// An event could not be serialised.
    #[error("audit event serialisation failed: {0}")]
    Serialize(#[from] serde_json::Error),
    /// The log ends with a partial line (torn write); opening it repairs it.
    #[error("audit log ends with an unterminated line of {bytes} bytes")]
    UnterminatedTail {
        /// Length of the unterminated tail.
        bytes: usize,
    },
    /// An earlier append failed or was cancelled; restart to repair the log.
    #[error("audit log poisoned by an earlier failed append; restart to repair")]
    Poisoned,
    /// The log is shorter than the part this process already verified or wrote,
    /// or the last line of that part changed. Only a torn tail past the last
    /// complete line is ever cut, so something other than warden changed the log
    /// while it was open or being opened; it is refused, not repaired.
    #[error(
        "audit log's first {verified} bytes were cut or changed by something other than warden"
    )]
    PrefixChanged {
        /// Length of the part that was verified or written.
        verified: u64,
    },
    /// The open file is no longer the one at the log's path: it was moved,
    /// deleted or replaced, and entries written to it would go unseen.
    #[error("audit log was moved, deleted or replaced while it was open")]
    Replaced,
    /// An entry's line would be longer than any line the log reads back. It
    /// was not written, and the log stays usable.
    #[error(
        "audit entry of type {kind} is {bytes} bytes, more than the {limit} the log can read back; not written"
    )]
    EntryTooLarge {
        /// The event's type, as on its line.
        kind: String,
        /// Length of its line, newline excluded.
        bytes: usize,
        /// The longest line the log takes.
        limit: usize,
    },
    /// The log does not hold the last entry the database knows: it was cut, replaced
    /// or restored from an older copy, even if what is there verifies on its own.
    #[error(
        "the audit log ends at entry {last} and does not hold entry {} (hash {}), the last one \
         warden's database knows: it was cut, replaced or restored from an older copy. Put the \
         whole log back, or run `warden-server audit accept` to see what is missing",
        .known.seq, .known.hash
    )]
    KnownEntryMissing {
        /// The entry it should hold.
        known: KnownEntry,
        /// Number of its last entry, 0 if it is empty or there is no file.
        last: u64,
    },
    /// The database could not say which entry the log must hold.
    #[error("cannot read the last known audit entry from the database: {0}")]
    KnownEntryUnreadable(String),
    /// The entry is in the log, but the database does not know it, so a cut that
    /// removes it could go unnoticed until a later entry is stored.
    #[error("cannot store the last known audit entry in the database: {0}")]
    KnownEntryNotStored(String),
    /// Another writer held the file lock for too long.
    #[error("timed out waiting for the audit log lock")]
    LockTimeout,
    /// The last complete line, read to resume after another writer, is not
    /// a valid audit record.
    #[error("audit log's last line is unreadable: {reason}")]
    UnreadableLastLine {
        /// What is wrong.
        reason: String,
    },
    /// The system clock is before 1970 or out of range.
    #[error("the server's clock is wrong, so the audit log cannot date an entry")]
    Clock,
    /// The log could not be kept private to warden's user.
    #[error(transparent)]
    Private(#[from] crate::private_files::PrivateFileError),
}
