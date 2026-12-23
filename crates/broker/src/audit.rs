//! Append-only, hash-chained JSONL audit log.
//!
//! Each line is `{"seq","ts","prev","event","hash"}` where
//! `hash = hex(sha256(prev ‖ "\n" ‖ json({seq,ts,event})))` and the first
//! line's `prev` is 64 zeros. Every line must be byte-for-byte the canonical
//! serialization of the record it parses to (field order as written, no extra
//! whitespace, no unknown fields), so the bytes on disk are exactly what the
//! hash covers. Events carry only ids, names, fingerprints and free-text
//! summaries; they must never contain secrets.

use std::fs::{File, Metadata, TryLockError};
use std::io::Write as _;
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use tokio::sync::Mutex;

use self::known::{Missed, Search};
use crate::requests::{Clock, SystemClock};

mod accept;
mod check;
mod known;
mod open;
#[cfg(feature = "testkit")]
mod stall;

pub use self::accept::Standing;
pub use self::known::{KnownEntry, known_entry_read_only};
pub use self::open::{verify, verify_holding};
#[cfg(feature = "testkit")]
pub use self::stall::AppendStall;

mod bounded;
mod event;

pub(crate) use self::bounded::bounded_text;
pub use self::event::AuditEvent;

/// `prev` of the first line in a log.
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// The hashed portion of a line.
#[derive(Serialize)]
struct Body<'a> {
    seq: u64,
    ts: i64,
    event: &'a AuditEvent,
}

/// A full log line.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Line {
    seq: u64,
    ts: i64,
    prev: String,
    event: AuditEvent,
    hash: String,
}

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

fn compute_hash(prev: &str, body: &Body<'_>) -> Result<String, serde_json::Error> {
    let json = serde_json::to_string(body)?;
    let mut hasher = Sha256::new();
    hasher.update(prev.as_bytes());
    hasher.update(b"\n");
    hasher.update(json.as_bytes());
    Ok(hex::encode(hasher.finalize()))
}

/// Parse `raw` as a line, requiring it to be exactly the canonical
/// serialization of the parsed record. Errors describe what is wrong.
fn parse_canonical(raw: &[u8]) -> Result<Line, String> {
    let text = std::str::from_utf8(raw).map_err(|e| e.to_string())?;
    let line: Line = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let canonical = serde_json::to_vec(&line).map_err(|e| e.to_string())?;
    if canonical != raw {
        return Err("not in canonical form".to_owned());
    }
    Ok(line)
}

/// Longest line, newline excluded, that the log reads back, and so the
/// longest it writes. Reading refuses a complete line longer than this as
/// malformed, so that one line cannot make memory grow with the file; writing
/// refuses an entry whose line would be longer with
/// [`AuditError::EntryTooLarge`], before any byte reaches the file, so that
/// warden never writes a log it could not open again.
const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;

/// How long an append waits for another writer to release the file lock,
/// unless a test shortens it with [`AuditLog::set_lock_wait`].
const LOCK_WAIT: Duration = Duration::from_secs(5);

/// Longest pause between attempts to take the file lock.
const LOCK_BACKOFF_MAX: Duration = Duration::from_millis(50);

/// How long an append waits for the database, before and again after it writes. A
/// database that hangs must not hold up the log: refusals and the ends of sessions
/// are recorded while it does. Waiting for a connection alone could otherwise take
/// 30 s.
pub(crate) const DATABASE_WAIT: Duration = Duration::from_secs(2);

/// Why an entry could not be read or stored within [`DATABASE_WAIT`].
pub(crate) const DATABASE_LATE: &str = "the database did not answer in time";

/// Bytes read from the end of the file per step when looking for the last line.
const TAIL_WINDOW: u64 = 4096;

/// A chain position: the last line's seq and hash, and the file length up to
/// and including that line's newline.
#[derive(Debug, Clone)]
struct Head {
    seq: u64,
    hash: String,
    len: u64,
}

impl Head {
    fn genesis() -> Self {
        Self {
            seq: 0,
            hash: GENESIS.to_owned(),
            len: 0,
        }
    }
}

fn len_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// The time of a new entry. An unusable clock dates none, so whatever gives access,
/// and writes its entry first, does not happen.
fn entry_time(clock: &dyn Clock) -> Result<i64, AuditError> {
    clock.usable_now().ok_or(AuditError::Clock)
}

/// An exclusive advisory lock on the log file, shared by every process and
/// every handle that appends to it. Released on drop.
struct FileLock<'a>(&'a File);

impl<'a> FileLock<'a> {
    /// Take the lock, waiting at most [`LOCK_WAIT`] with a growing backoff.
    /// Blocking; call from a blocking thread.
    fn acquire(file: &'a File) -> Result<Self, AuditError> {
        Self::acquire_within(file, LOCK_WAIT)
    }

    /// Take the lock, waiting at most `wait` with a growing backoff. Blocking;
    /// call from a blocking thread.
    fn acquire_within(file: &'a File, wait: Duration) -> Result<Self, AuditError> {
        let deadline = Instant::now() + wait;
        let mut backoff = Duration::from_millis(1);
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self(file)),
                Err(TryLockError::WouldBlock) => {}
                Err(TryLockError::Error(e)) => return Err(e.into()),
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(AuditError::LockTimeout);
            }
            std::thread::sleep(backoff.min(deadline - now));
            backoff = (backoff * 2).min(LOCK_BACKOFF_MAX);
        }
    }
}

impl Drop for FileLock<'_> {
    fn drop(&mut self) {
        if let Err(e) = self.0.unlock() {
            tracing::error!(error = %e, "releasing the audit log lock failed");
        }
    }
}

/// Parse `raw` as a canonical line and check that its own hash matches its
/// content.
fn parse_link(raw: &[u8]) -> Result<Line, AuditError> {
    let line = parse_canonical(raw).map_err(|reason| AuditError::UnreadableLastLine { reason })?;
    let body = Body {
        seq: line.seq,
        ts: line.ts,
        event: &line.event,
    };
    if compute_hash(&line.prev, &body)? != line.hash {
        return Err(AuditError::BrokenChain { seq: line.seq });
    }
    Ok(line)
}

/// `tail` as the line following `head`, if it is exactly that.
fn next_link(tail: &[u8], head: &Head) -> Option<Line> {
    let line = parse_link(tail).ok()?;
    (line.seq == head.seq + 1 && line.prev == head.hash).then_some(line)
}

/// Repair an unterminated `tail` written after `head` by a writer that
/// crashed mid-append. A complete, valid next line is newline-terminated and
/// kept; anything else is truncated and an event describing it is returned
/// for the caller to record.
///
/// Works on raw bytes: a crash can cut a multi-byte UTF-8 character.
fn repair_tail(
    file: &File,
    head: Head,
    tail: &[u8],
) -> Result<(Head, Option<AuditEvent>), AuditError> {
    if tail.is_empty() {
        return Ok((head, None));
    }
    if let Some(line) = next_link(tail, &head) {
        let mut writer = file;
        writer.write_all(b"\n")?;
        file.sync_data()?;
        let len = head.len + len_u64(tail.len()) + 1;
        return Ok((
            Head {
                seq: line.seq,
                hash: line.hash,
                len,
            },
            None,
        ));
    }
    let record = discard_tail(file, &head, len_u64(tail.len()), &Sha256::digest(tail))?;
    Ok((head, Some(record)))
}

/// Cut the file back to `head`, dropping a torn tail of `len` bytes whose
/// SHA-256 is `digest`, and return an event describing it for the caller to
/// record.
fn discard_tail(
    file: &File,
    head: &Head,
    len: u64,
    digest: &[u8],
) -> Result<AuditEvent, AuditError> {
    file.set_len(head.len)?;
    file.sync_data()?;
    Ok(AuditEvent::Error {
        context: "audit".to_owned(),
        message: format!(
            "discarded torn tail of {len} bytes (sha256 {})",
            hex::encode(digest)
        ),
    })
}

/// Find the last newline-terminated line of a `len`-byte file by reading
/// backwards from the end, and return its chain position and the bytes after it.
fn read_last_link(file: &File, len: u64) -> Result<(Head, Vec<u8>), AuditError> {
    let mut window = TAIL_WINDOW;
    loop {
        let start = len.saturating_sub(window);
        let size = usize::try_from(len - start)
            .map_err(|_| std::io::Error::other("audit log tail window exceeds memory"))?;
        let mut buf = vec![0_u8; size];
        file.read_exact_at(&mut buf, start)?;
        let Some(end) = buf.iter().rposition(|b| *b == b'\n') else {
            if start == 0 {
                return Ok((Head::genesis(), buf));
            }
            window = window.saturating_mul(2);
            continue;
        };
        let line_start = match buf[..end].iter().rposition(|b| *b == b'\n') {
            Some(i) => i + 1,
            None if start == 0 => 0,
            None => {
                window = window.saturating_mul(2);
                continue;
            }
        };
        let line = parse_link(&buf[line_start..end])?;
        let head = Head {
            seq: line.seq,
            hash: line.hash,
            len: start + len_u64(end) + 1,
        };
        return Ok((head, buf[end + 1..].to_vec()));
    }
}

/// Serialize `event`, dated `ts`, as the line after `head`, newline included, and
/// return it with the head after it. Writes nothing.
///
/// # Errors
/// [`AuditError::EntryTooLarge`] if the line would be longer than `limit`
/// ([`MAX_LINE_BYTES`] outside tests), which the log could not read back; or if
/// serialization fails.
fn encode_line(
    head: &Head,
    event: &AuditEvent,
    ts: i64,
    limit: usize,
) -> Result<(Vec<u8>, Head), AuditError> {
    let seq = head.seq + 1;
    let hash = compute_hash(&head.hash, &Body { seq, ts, event })?;
    let line = Line {
        seq,
        ts,
        prev: head.hash.clone(),
        event: event.clone(),
        hash: hash.clone(),
    };
    let mut json = serde_json::to_vec(&line)?;
    if json.len() > limit {
        let kind = event_kind(&json);
        // The event's content may hold secrets or be huge: only its type and size.
        tracing::error!(
            target: "audit",
            kind,
            bytes = json.len(),
            "audit entry longer than the log can read back; not written"
        );
        return Err(AuditError::EntryTooLarge {
            kind: kind.to_owned(),
            bytes: json.len(),
            limit,
        });
    }
    json.push(b'\n');
    let next = Head {
        seq,
        hash,
        len: head.len + len_u64(json.len()),
    };
    Ok((json, next))
}

/// The event type named on the serialized line `json`, for reporting a line
/// that is not written.
fn event_kind(json: &[u8]) -> &str {
    #[derive(Deserialize)]
    struct Tagged<'a> {
        #[serde(borrow)]
        event: Tag<'a>,
    }
    #[derive(Deserialize)]
    struct Tag<'a> {
        #[serde(rename = "type")]
        kind: &'a str,
    }
    serde_json::from_slice::<Tagged<'_>>(json).map_or("unknown", |t| t.event.kind)
}

/// Write the encoded line `json` and fsync it.
fn write_line(file: &File, json: &[u8]) -> Result<(), AuditError> {
    let mut writer = file;
    writer.write_all(json)?;
    file.sync_data()?;
    tracing::info!(target: "audit", line = %String::from_utf8_lossy(json).trim_end());
    Ok(())
}

/// Write `event`, dated `ts`, as the line after `head` and fsync it.
fn write_event(file: &File, head: &Head, event: &AuditEvent, ts: i64) -> Result<Head, AuditError> {
    let (json, next) = encode_line(head, event, ts, MAX_LINE_BYTES)?;
    write_line(file, &json)?;
    Ok(next)
}

/// Why a blocking append failed.
enum Failure {
    /// Nothing was written: the lock could not be taken, the file could not
    /// be read to re-sync, the clock cannot date the entry, or it could not be
    /// encoded or is too long to read back. A later append simply tries again.
    NotWritten(AuditError),
    /// A write or fsync failed; the file tail is untrustworthy.
    Write(AuditError),
}

/// Append `event` under the file lock, first re-syncing from the file, and return
/// the position after it. Blocking.
fn append_blocking(
    state: &State,
    missed: &mut Option<Missed>,
    event: &AuditEvent,
) -> Result<Head, Failure> {
    let file = &state.file;
    let _lock = FileLock::acquire_within(file, state.lock_wait).map_err(Failure::NotWritten)?;
    let (head, rest) = read_since(state, missed).map_err(|e| {
        tracing::error!(
            target: "audit",
            last_entry = state.head.seq,
            error = %e,
            "the audit log does not follow the last entry known here; new entry refused"
        );
        Failure::NotWritten(e)
    })?;
    // Before a repair, which changes the file and must be able to record that.
    let ts = entry_time(state.clock.as_ref()).map_err(Failure::NotWritten)?;
    let head = open::repair(file, head, rest, ts).map_err(Failure::Write)?;
    let (json, next) =
        encode_line(&head, event, ts, state.max_line).map_err(Failure::NotWritten)?;
    write_line(file, &json).map_err(Failure::Write)?;
    Ok(next)
}

/// Whether the file open as `open` is the one at the log's path, `at_path`. A file
/// mounted on its own stays at its path after the host deleted or replaced it, but
/// then has no name left.
fn is_still_at_path(open: &Metadata, at_path: &Metadata) -> bool {
    open.nlink() > 0 && (at_path.dev(), at_path.ino()) == (open.dev(), open.ino())
}

/// Verify what other writers added since this process's last known entry, after
/// checking that the log is still the file at its path and still holds that entry,
/// and check that it holds the last entry the database knows. Changes nothing in the
/// file, and keeps in `missed` a search of all of it that failed. Blocking; call under
/// the file lock.
fn read_since(
    state: &State,
    missed: &mut Option<Missed>,
) -> Result<(Head, open::Rest), AuditError> {
    let open = state.file.metadata()?;
    // Not following a link, which is not the file warden opened wherever it leads.
    match std::fs::symlink_metadata(&state.path) {
        Ok(at_path) if is_still_at_path(&open, &at_path) => {}
        Ok(_) => return Err(AuditError::Replaced),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(AuditError::Replaced),
        Err(e) => return Err(e.into()),
    }
    if open.len() != state.head.len {
        // A last line that is no valid entry is reported as that.
        read_last_link(&state.file, open.len())?;
    }
    if state.holds_known {
        return open::read_on(&state.file, state.head.clone(), &mut Search::new(None));
    }
    let mut search = Search::new(state.known.as_ref());
    search.see(&state.head);
    let (head, rest) = open::read_on(&state.file, state.head.clone(), &mut search)?;
    if let Err(missing) = search.finish(head.seq)
        && let Some(known) = &state.known
    {
        // Neither the last entry known here nor a later one. An earlier one has an
        // earlier number.
        if known.seq >= state.head.seq {
            return Err(missing);
        }
        let this_search = Some(Missed::new(known, &open));
        if *missed == this_search {
            return Err(missing);
        }
        open::verify_prefix(&state.file, &mut search)?;
        if let Err(missing) = search.finish(head.seq) {
            *missed = this_search;
            return Err(missing);
        }
    }
    Ok((head, rest))
}

struct State {
    file: File,
    /// Where `file` was opened, and must still be.
    path: PathBuf,
    /// The last entry this process verified or wrote.
    head: Head,
    /// Set when a write or fsync failed; the file tail is untrustworthy until
    /// the log is reopened.
    poisoned: bool,
    /// How long an append waits for the file lock: [`LOCK_WAIT`], unless a
    /// test set another with [`AuditLog::set_lock_wait`].
    lock_wait: Duration,
    /// Longest line an append writes: [`MAX_LINE_BYTES`], unless a test set another
    /// with [`AuditLog::set_max_line`].
    max_line: usize,
    /// What dates the entries: the system clock, unless a test set another with
    /// [`AuditLog::set_clock`].
    clock: Arc<dyn Clock>,
    /// The database that keeps the last entry known, for every process. `None` in
    /// [`AuditLog::open_any`].
    database: Option<SqlitePool>,
    /// The last entry the database knew when last asked.
    known: Option<KnownEntry>,
    /// Whether the log was seen to hold `known`.
    holds_known: bool,
    /// The last search of the whole log for `known`, if it failed.
    missed: Option<Missed>,
}

impl State {
    /// The log open as `file`, verified up to `head`, with no database.
    fn new(file: File, path: PathBuf, head: Head) -> Self {
        Self {
            file,
            path,
            head,
            poisoned: false,
            lock_wait: LOCK_WAIT,
            max_line: MAX_LINE_BYTES,
            clock: Arc::new(SystemClock),
            database: None,
            known: None,
            holds_known: true,
            missed: None,
        }
    }

    /// Ask the database again which entry the log must hold: another process may
    /// have added entries, or accepted another log.
    ///
    /// If the database does not answer, the last answer and what this process wrote
    /// itself still stand. Refusing the entry would only lose it: whatever gives
    /// access needs the database too, and the next answer is checked in full.
    async fn ask_known(&mut self) {
        let Some(database) = &self.database else {
            return;
        };
        let known = tokio::time::timeout(DATABASE_WAIT, known::load(database))
            .await
            .unwrap_or_else(|_| Err(AuditError::KnownEntryUnreadable(DATABASE_LATE.to_owned())));
        match known {
            Ok(known) if known == self.known => {}
            Ok(known) => {
                self.known = known;
                self.holds_known = false;
            }
            Err(e) => tracing::error!(
                target: "audit",
                error = %e,
                "checking the log against the last entry read earlier instead"
            ),
        }
    }

    /// Store the last entry written as the last one known.
    async fn store_known(&mut self) -> Result<(), AuditError> {
        let Some(database) = &self.database else {
            return Ok(());
        };
        let written = KnownEntry::from(&self.head);
        tokio::time::timeout(DATABASE_WAIT, known::advance(database, &written))
            .await
            .map_err(|_| AuditError::KnownEntryNotStored(DATABASE_LATE.to_owned()))??;
        self.known = Some(written);
        self.holds_known = true;
        Ok(())
    }
}

/// Handle to the append-only audit log.
///
/// Several handles, in this process or others, may append to the same file:
/// each append holds an exclusive file lock and first re-syncs its chain
/// position from the file if someone else wrote since.
pub struct AuditLog {
    state: Arc<Mutex<State>>,
    #[cfg(feature = "testkit")]
    stall: Arc<stall::Gate>,
}

fn join_error(e: tokio::task::JoinError) -> AuditError {
    AuditError::Io(std::io::Error::other(e))
}

impl AuditLog {
    fn from_parts(file: File, path: PathBuf, head: Head) -> Self {
        Self::from_state(State::new(file, path, head))
    }

    fn from_state(state: State) -> Self {
        Self {
            state: Arc::new(Mutex::new(state)),
            #[cfg(feature = "testkit")]
            stall: Arc::default(),
        }
    }

    /// Open the log at `path` as every process of a deployment must: it has to hold
    /// the last entry that `database` knows, and each append is checked against that
    /// entry and moves it forward. The first time, `database` knows none, and takes
    /// the last entry of the log once the log is verified.
    ///
    /// A log that was cut, emptied, replaced or restored from an older copy is
    /// refused and not changed, and a missing one is not created, unless the database
    /// knows no entry. A log ahead of the database, as a crash or an older database
    /// leaves it, is fine. [`AuditLog::accept`] takes another log on purpose.
    ///
    /// A new log is created with mode 0600. An existing
    /// log is fully verified first, streaming: up to its last
    /// complete line without the file lock, so other writers keep appending
    /// meanwhile, then under the lock only what they appended since. A log
    /// with corruption in a complete line or a broken chain is refused, and so
    /// is one whose verified part changed before the lock was taken. A torn
    /// final line (crash mid-append) is repaired under the lock: a valid one is
    /// newline-terminated, a partial one is truncated and the repair is
    /// recorded on the chain.
    ///
    /// # Errors
    /// [`AuditError::KnownEntryMissing`]; as for a log that does not verify; or if
    /// the database cannot be read or written.
    pub async fn open_with_database(
        path: &Path,
        database: &SqlitePool,
    ) -> Result<Self, AuditError> {
        // Read before the log: an entry added in between is then in what is read.
        let known = known::load(database).await?;
        let opened = path.to_owned();
        let (file, head) =
            tokio::task::spawn_blocking(move || open::open_blocking(&opened, known.as_ref()))
                .await
                .map_err(join_error)??;
        let mut state = State::new(file, path.to_owned(), head);
        state.database = Some(database.clone());
        state.store_known().await?;
        Ok(Self::from_state(state))
    }

    /// Open the log at `path`, whatever a database knows of it. For tests of the log
    /// alone: only they can build this, and what ships uses
    /// [`AuditLog::open_with_database`].
    ///
    /// # Errors
    /// As for [`AuditLog::open_with_database`], without the database's.
    #[cfg(any(test, feature = "testkit"))]
    pub async fn open(path: &Path) -> Result<Self, AuditError> {
        Self::open_any(path).await
    }

    /// Open (creating with mode 0600 if absent) and resume the chain, without
    /// checking what the database knows.
    ///
    /// An existing log is fully verified first, streaming: up to its last
    /// complete line without the file lock, so other writers keep appending
    /// meanwhile, then under the lock only what they appended since. A log
    /// with corruption in a complete line or a broken chain is refused, and so
    /// is one whose verified part changed before the lock was taken. A torn
    /// final line (crash mid-append) is repaired under the lock: a valid one is
    /// newline-terminated, a partial one is truncated and the repair is
    /// recorded on the chain.
    ///
    /// # Errors
    /// Returns an [`AuditError`] on I/O failure, lock timeout, if the existing
    /// log is invalid, or [`AuditError::PrefixChanged`].
    async fn open_any(path: &Path) -> Result<Self, AuditError> {
        let opened = path.to_owned();
        let (file, head) = tokio::task::spawn_blocking(move || open::open_blocking(&opened, None))
            .await
            .map_err(join_error)??;
        Ok(Self::from_parts(file, path.to_owned(), head))
    }

    /// Hold every append whose entry `filter` picks, with no time limit, until the
    /// result is dropped. A later call replaces it: appends from then on wait on
    /// the new stall, and dropping this one lets go only those it holds.
    #[cfg(feature = "testkit")]
    #[must_use]
    pub fn stall_appends(&self, filter: fn(&AuditEvent) -> bool) -> AppendStall {
        self.stall.hold(filter)
    }

    /// Make each append from now on wait at most `wait` for another writer's
    /// file lock, instead of the 5 s it waits otherwise, so that a test of a
    /// held lock does not wait out the real limit. Only the `testkit` feature
    /// builds it, so no configuration reaches it.
    #[cfg(feature = "testkit")]
    pub async fn set_lock_wait(&self, wait: Duration) {
        self.state.lock().await.lock_wait = wait;
    }

    /// Append `event`, fsyncing before returning, and store it as the last entry
    /// known. If only that last step fails, the entry is on record: this succeeds
    /// and logs an error, and the next append stores a later one.
    ///
    /// Call this with no write transaction open on the database: it writes to it.
    ///
    /// Cancel-safe: the write runs on a task that owns this
    /// handle's state, so dropping the returned future neither interrupts the
    /// write nor loses its effect on the chain position.
    ///
    /// # Errors
    /// Returns an [`AuditError`] if the lock cannot be taken within 5 s
    /// ([`AuditError::LockTimeout`]), the entry is longer than the log can
    /// read back ([`AuditError::EntryTooLarge`], nothing written), the clock cannot
    /// date it ([`AuditError::Clock`], nothing written), the log no longer
    /// holds the last entry known here or in the database (nothing written), or the
    /// line cannot be written durably; after a failed write or fsync the log is
    /// poisoned.
    pub async fn append(&self, event: AuditEvent) -> Result<(), AuditError> {
        match self.append_known(event).await {
            Err(e @ AuditError::KnownEntryNotStored(_)) => {
                tracing::error!(target: "audit", error = %e, "the entry is in the log");
                Ok(())
            }
            result => result,
        }
    }

    /// [`AuditLog::append`], failing also if the entry is in the log but could not be
    /// stored as the last one known. For an entry whose only other copy is deleted
    /// once this succeeds: until then a cut that removes it could go unnoticed.
    ///
    /// # Errors
    /// As for [`AuditLog::append`], and [`AuditError::KnownEntryNotStored`].
    pub(crate) async fn append_known(&self, event: AuditEvent) -> Result<(), AuditError> {
        #[cfg(feature = "testkit")]
        self.stall.pass(&event).await;
        let mut state = Arc::clone(&self.state).lock_owned().await;
        if state.poisoned {
            return Err(AuditError::Poisoned);
        }
        tokio::spawn(async move {
            // Before the log is read, as when opening it.
            state.ask_known().await;
            let (mut state, written) = tokio::task::spawn_blocking(move || {
                let mut missed = state.missed.take();
                let written = append_blocking(&state, &mut missed, &event);
                state.missed = missed;
                (state, written)
            })
            .await
            .map_err(join_error)?;
            match written {
                Ok(head) => {
                    state.head = head;
                    state.holds_known = true;
                    state.store_known().await
                }
                Err(Failure::NotWritten(e)) => Err(e),
                Err(Failure::Write(e)) => {
                    state.poisoned = true;
                    Err(e)
                }
            }
        })
        .await
        .map_err(join_error)?
    }

    /// Wait for the appends under way, also those whose caller has given up on them.
    pub(crate) async fn settled(&self) {
        drop(self.state.lock().await);
    }
}

#[cfg(test)]
impl AuditLog {
    /// A log whose every append fails, on a read-only handle to the empty file at
    /// `path`, for tests of what a caller does when a write fails. Test only.
    pub(crate) fn unwritable(path: &Path) -> Self {
        std::fs::write(path, "").unwrap();
        let read_only = File::open(path).unwrap();
        Self::from_parts(read_only, path.to_owned(), Head::genesis())
    }

    /// Refuse each entry from now on whose line is over `bytes`, instead of the
    /// 16 MiB the log reads back, so that a test need not write that much.
    pub(crate) async fn set_max_line(&self, bytes: usize) {
        self.state.lock().await.max_line = bytes;
    }

    /// Date each entry from now on by `clock` instead of the system clock.
    pub(crate) async fn set_clock(&self, clock: Arc<dyn Clock>) {
        self.state.lock().await.clock = clock;
    }
}

#[cfg(test)]
mod tests {
    use warden_broker_proto::Id;

    use super::*;
    use crate::requests::FAR_FUTURE;

    /// Pins the exact on-disk format and hash of one line: changing either
    /// breaks verification of every existing log.
    #[test]
    fn canonical_line_golden() {
        let event = AuditEvent::Denied {
            id: Id::try_from("00112233445566778899aabbccddeeff".to_owned()).unwrap(),
        };
        let (seq, ts) = (1, 1_800_000_000);
        let hash = compute_hash(
            GENESIS,
            &Body {
                seq,
                ts,
                event: &event,
            },
        )
        .unwrap();
        let line = Line {
            seq,
            ts,
            prev: GENESIS.to_owned(),
            event,
            hash,
        };
        let json = serde_json::to_string(&line).unwrap();
        assert_eq!(
            json,
            r#"{"seq":1,"ts":1800000000,"prev":"0000000000000000000000000000000000000000000000000000000000000000","event":{"type":"denied","id":"00112233445566778899aabbccddeeff"},"hash":"c6eb8215a82f820edf38173bbbf9328156ba10a3caabedf2713f026a5a726c68"}"#
        );
        // Independently: printf '%s\n%s' <64 zeros> '{"seq":1,"ts":1800000000,"event":{…}}' | shasum -a 256
        assert_eq!(
            line.hash,
            "c6eb8215a82f820edf38173bbbf9328156ba10a3caabedf2713f026a5a726c68"
        );
        let mut head = Head::genesis();
        open::verify_lines(
            &mut format!("{json}\n").as_bytes(),
            &mut head,
            &mut Search::new(None),
        )
        .unwrap();
        assert_eq!((head.seq, head.hash), (1, line.hash));
    }

    /// A log written by 0.12.0 holds mints with no repository. It must still open,
    /// verify and re-serialise to the same bytes after the upgrade.
    #[test]
    fn a_v0_12_0_github_token_minted_line_still_verifies() {
        let event_json = r#"{"type":"github_token_minted","grant_id":"00112233445566778899aabbccddeeff","agent":"build-agent","installation_id":42,"permissions":["contents:write"],"expires_at":1800003600}"#;
        let event: AuditEvent = serde_json::from_str(event_json).unwrap();
        assert_eq!(serde_json::to_string(&event).unwrap(), event_json);
        let (seq, ts) = (1, 1_800_000_000);
        let hash = compute_hash(
            GENESIS,
            &Body {
                seq,
                ts,
                event: &event,
            },
        )
        .unwrap();
        let line = Line {
            seq,
            ts,
            prev: GENESIS.to_owned(),
            event,
            hash: hash.clone(),
        };
        let text = format!("{}\n", serde_json::to_string(&line).unwrap());
        let mut head = Head::genesis();
        open::verify_lines(&mut text.as_bytes(), &mut head, &mut Search::new(None)).unwrap();
        assert_eq!((head.seq, head.hash), (1, hash));
    }

    #[test]
    fn unknown_fields_are_rejected_on_parse() {
        let event = r#"{"type":"denied","id":"00112233445566778899aabbccddeeff","note":"x"}"#;
        assert!(serde_json::from_str::<AuditEvent>(event).is_err());
        let line = format!(
            r#"{{"seq":1,"ts":0,"prev":"{GENESIS}","event":{{"type":"denied","id":"00112233445566778899aabbccddeeff"}},"hash":"","note":"x"}}"#
        );
        assert!(serde_json::from_str::<Line>(&line).is_err());
    }

    #[tokio::test]
    async fn append_after_write_error_is_poisoned() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        std::fs::write(&path, "").unwrap();
        // A read-only handle makes every write fail without any test hook in production code.
        let read_only = std::fs::File::open(&path).unwrap();
        let log = AuditLog::from_parts(read_only, path.clone(), Head::genesis());
        let event = || AuditEvent::Denied { id: Id::random() };

        assert!(matches!(log.append(event()).await, Err(AuditError::Io(_))));
        assert!(matches!(
            log.append(event()).await,
            Err(AuditError::Poisoned)
        ));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
    }

    struct At(i64);

    impl Clock for At {
        fn now(&self) -> i64 {
            self.0
        }
    }

    /// Cutting a torn line and recording that go together: without a date for the
    /// record the file stays as it is, and the log works again with the clock.
    #[tokio::test]
    async fn an_unusable_clock_leaves_a_torn_line_for_later() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::open(&path).await.unwrap();
        let event = || AuditEvent::Denied { id: Id::random() };
        log.append(event()).await.unwrap();
        let mut torn = std::fs::read_to_string(&path).unwrap();
        torn.push_str("{\"seq\":2,");
        std::fs::write(&path, &torn).unwrap();

        log.set_clock(Arc::new(At(FAR_FUTURE))).await;
        for _ in 0..2 {
            let got = log.append(event()).await;
            assert!(matches!(got, Err(AuditError::Clock)), "{got:?}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), torn);
        }

        log.set_clock(Arc::new(At(5))).await;
        log.append(event()).await.unwrap();
        // The first entry, the record of the cut and the new entry.
        assert_eq!(open::verify(&path).unwrap(), 3);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("discarded torn tail"), "{text}");
    }

    #[test]
    fn an_unusable_clock_dates_no_entry() {
        assert_eq!(entry_time(&At(5)).unwrap(), 5);
        assert!(matches!(
            entry_time(&At(FAR_FUTURE)),
            Err(AuditError::Clock)
        ));
    }

    /// An `Error` event whose line after `head` is exactly `bytes` long,
    /// newline excluded, when written with the current clock.
    fn error_event_of_line_len(head: &Head, bytes: usize) -> AuditEvent {
        let event = |message: String| AuditEvent::Error {
            context: "test".to_owned(),
            message,
        };
        let line = Line {
            seq: head.seq + 1,
            ts: SystemClock.now(),
            prev: head.hash.clone(),
            event: event(String::new()),
            hash: GENESIS.to_owned(),
        };
        let empty = serde_json::to_vec(&line).unwrap().len();
        event("x".repeat(bytes - empty))
    }

    #[tokio::test]
    async fn an_entry_longer_than_the_log_can_read_back_is_refused_unwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::open(&path).await.unwrap();
        log.append(AuditEvent::Denied { id: Id::random() })
            .await
            .unwrap();
        let before = std::fs::read(&path).unwrap();
        let head = log.state.lock().await.head.clone();

        let too_long = error_event_of_line_len(&head, MAX_LINE_BYTES + 1);
        assert!(matches!(
            log.append(too_long).await,
            Err(AuditError::EntryTooLarge { ref kind, bytes, .. })
                if kind == "error" && bytes == MAX_LINE_BYTES + 1
        ));
        // Not a byte was written, and the log is not poisoned.
        assert_eq!(std::fs::read(&path).unwrap(), before);
        log.append(AuditEvent::Denied { id: Id::random() })
            .await
            .unwrap();
        assert_eq!(open::verify(&path).unwrap(), 2);
        drop(log);
        AuditLog::open(&path).await.unwrap();
    }

    /// A file mounted on its own is still found at its path after the host deleted
    /// it, as the one open: only its link count tells.
    #[test]
    fn a_deleted_file_is_not_the_log_even_if_its_path_still_leads_to_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        std::fs::write(&path, "").unwrap();
        let file = File::open(&path).unwrap();
        let at_path = file.metadata().unwrap();
        assert!(is_still_at_path(&file.metadata().unwrap(), &at_path));

        std::fs::remove_file(&path).unwrap();
        let at_path = file.metadata().unwrap();
        assert!(!is_still_at_path(&file.metadata().unwrap(), &at_path));
    }

    #[tokio::test]
    async fn an_entry_exactly_as_long_as_the_bound_is_written_and_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::open(&path).await.unwrap();

        let longest = error_event_of_line_len(&Head::genesis(), MAX_LINE_BYTES);
        log.append(longest).await.unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            len_u64(MAX_LINE_BYTES) + 1
        );
        assert_eq!(open::verify(&path).unwrap(), 1);

        // The bound is per line, not per file: the log is now over 16 MiB, and an
        // entry after it must still be read and verified. A reader capped at
        // `MAX_LINE_BYTES` for the whole file would stop after the first line and
        // succeed without ever seeing the second.
        log.append(AuditEvent::Denied { id: Id::random() })
            .await
            .unwrap();
        assert_eq!(open::verify(&path).unwrap(), 2);
        let expected = log.state.lock().await.head.clone();
        assert_eq!(expected.seq, 2);
        drop(log);
        let reopened = AuditLog::open(&path).await.unwrap();
        let head = reopened.state.lock().await.head.clone();
        assert_eq!(
            (head.seq, head.hash, head.len),
            (expected.seq, expected.hash, expected.len)
        );
    }
}
