//! Append-only, hash-chained JSONL audit log.
//!
//! Each line is `{"seq","ts","prev","event","hash"}` where
//! `hash = hex(sha256(prev ‖ "\n" ‖ json({seq,ts,event})))` and the first
//! line's `prev` is 64 zeros. Every line must be byte-for-byte the canonical
//! serialization of the record it parses to (field order as written, no extra
//! whitespace, no unknown fields), so the bytes on disk are exactly what the
//! hash covers. Events carry only ids, names, fingerprints and free-text
//! summaries; they must never contain secrets.

use std::fs::{File, Metadata};
use std::io::Write as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use tokio::sync::Mutex;

use self::known::{Missed, Search};
use self::tail::{FileLock, LOCK_WAIT, discard_tail, read_last_link, repair_tail};
use crate::requests::{Clock, SystemClock};

mod accept;
mod check;
mod error;
mod known;
mod open;
#[cfg(feature = "testkit")]
mod stall;
mod tail;

pub use self::accept::Standing;
pub use self::error::AuditError;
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

/// How long an append waits for the database, before and again after it writes. A
/// database that hangs must not hold up the log: refusals and the ends of sessions
/// are recorded while it does. Waiting for a connection alone could otherwise take
/// 30 s.
pub(crate) const DATABASE_WAIT: Duration = Duration::from_secs(2);

/// Why an entry could not be read or stored within [`DATABASE_WAIT`].
pub(crate) const DATABASE_LATE: &str = "the database did not answer in time";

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
mod tests;
