//! Append-only, hash-chained audit log, one row of `audit_entries` per entry.
//!
//! Each row's line is `{"seq","ts","prev","event","hash"}` where
//! `hash = hex(sha256(prev ‖ "\n" ‖ json({seq,ts,event})))` and the first
//! line's `prev` is 64 zeros. Every line must be byte-for-byte the canonical
//! serialization of the record it parses to (field order as written, no extra
//! whitespace, no unknown fields), so the bytes stored are exactly what the
//! hash covers. Events carry only ids, names, fingerprints and free-text
//! summaries; they must never contain secrets.

use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};
use tokio::sync::{Mutex, RwLock as ChangeLock};

use crate::limit::Limit;
use crate::requests::{Clock, SystemClock, WriteTx, begin};

mod accept;
mod check;
mod ending;
mod error;
mod file;
mod import;
mod known;
mod late;
mod limits;
mod moved;
mod position;
#[cfg(feature = "testkit")]
mod stall;
mod waiting;

pub(crate) use self::ending::{Log, commit_waiting};
use self::limits::{APPEND_WAIT, limit_statements, within};
pub(crate) use self::limits::{Checkout, GRACE, STATEMENT_WAIT};
pub(crate) use self::moved::{check_log, move_log};
pub(crate) use self::position::Position;
#[cfg(feature = "testkit")]
pub(crate) use self::waiting::MAX_WAITING;
pub(crate) use self::waiting::{Keep, log_waiting, store_waiting};

pub use self::accept::last_recorded;
pub use self::check::{export, verify};
pub use self::error::AuditError;
pub use self::file::verify_file;
pub use self::import::{analyze, import};
pub use self::known::KnownEntry;
#[cfg(feature = "testkit")]
pub use self::stall::AppendStall;

mod bounded;
mod event;

pub(crate) use self::bounded::bounded_text;
pub use self::event::*;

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

/// Parse `raw`, entry number `seq`, as a line, requiring it to be exactly the canonical
/// serialization of the parsed record. Errors describe what is wrong.
fn parse_canonical(seq: u64, raw: &[u8]) -> Result<Line, AuditError> {
    let malformed = |reason| AuditError::Malformed { line: seq, reason };
    let longest = max_line_bytes();
    if raw.len() > longest {
        return Err(malformed(format!("longer than {longest} bytes")));
    }
    let text = std::str::from_utf8(raw).map_err(|e| malformed(e.to_string()))?;
    let line: Line = serde_json::from_str(text).map_err(|e| malformed(e.to_string()))?;
    let canonical = serde_json::to_vec(&line).map_err(|e| malformed(e.to_string()))?;
    if canonical != raw {
        return Err(malformed("not in canonical form".to_owned()));
    }
    Ok(line)
}

/// Check that `raw`, a line without its newline, is the entry that follows `last`, and
/// return that entry.
fn next_entry(last: &KnownEntry, raw: &[u8]) -> Result<KnownEntry, AuditError> {
    let seq = last.seq + 1;
    let line = parse_canonical(seq, raw)?;
    if line.seq != seq {
        return Err(AuditError::SeqGap {
            expected: seq,
            found: line.seq,
        });
    }
    if line.prev != last.hash {
        return Err(AuditError::BrokenChain { seq });
    }
    checked(line)
}

/// Check that `raw`, a line without its newline, is entry `seq` and matches its own
/// hash, and return that entry. This says nothing of the entries before it.
fn parse_link(seq: u64, raw: &[u8]) -> Result<KnownEntry, AuditError> {
    checked(parse_canonical(seq, raw)?)
}

/// The entry on `line`, if its hash is the one of its content.
fn checked(line: Line) -> Result<KnownEntry, AuditError> {
    let Line {
        seq,
        ts,
        prev,
        event,
        hash,
    } = line;
    let body = Body {
        seq,
        ts,
        event: &event,
    };
    if compute_hash(&prev, &body)? != hash {
        return Err(AuditError::BrokenChain { seq });
    }
    Ok(KnownEntry { seq, hash })
}

/// Longest line, newline excluded, that the log reads back, and so the
/// longest it writes. Reading refuses a longer one as malformed, so that one line
/// cannot make memory grow with the log; writing refuses an entry whose line would be
/// longer with [`AuditError::EntryTooLarge`], so that warden never writes a log it could
/// not open again.
static MAX_LINE_BYTES: Limit = Limit::new(16 * 1024 * 1024);

/// [`MAX_LINE_BYTES`] as a length.
fn max_line_bytes() -> usize {
    usize::try_from(MAX_LINE_BYTES.get()).unwrap_or(usize::MAX)
}

/// How long storing or reading what the owner was told of the log waits for the
/// database, in milliseconds: one that hangs must not keep the owner from being told.
/// Waiting for a connection alone could otherwise take 30 s.
pub(crate) static DATABASE_WAIT_MS: Limit = Limit::new(2_000);

/// Why something was not read or stored within [`DATABASE_WAIT_MS`].
pub(crate) const DATABASE_LATE: &str = "the database did not answer in time";

/// The time of a new entry. An unusable clock dates none, so whatever gives access,
/// and writes its entry first, does not happen.
fn entry_time(clock: &dyn Clock) -> Result<i64, AuditError> {
    clock.usable_now().ok_or(AuditError::Clock)
}

/// Serialize `event`, dated `ts`, as the line after `last`, and return it with its
/// entry. Writes nothing.
///
/// # Errors
/// [`AuditError::EntryTooLarge`] if the line would be longer than `limit`
/// ([`MAX_LINE_BYTES`] outside tests), which the log could not read back; or if
/// serialization fails.
fn encode_line(
    last: &KnownEntry,
    event: &AuditEvent,
    ts: i64,
    limit: usize,
) -> Result<(String, KnownEntry), AuditError> {
    let seq = last.seq + 1;
    let hash = compute_hash(&last.hash, &Body { seq, ts, event })?;
    let line = Line {
        seq,
        ts,
        prev: last.hash.clone(),
        event: event.clone(),
        hash: hash.clone(),
    };
    let json = serde_json::to_string(&line)?;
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
    Ok((json, KnownEntry { seq, hash }))
}

/// The event type named on the serialized line `json`, for reporting a line
/// that is not written.
fn event_kind(json: &str) -> &str {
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
    serde_json::from_str::<Tagged<'_>>(json).map_or("unknown", |t| t.event.kind)
}

/// What each entry is written with.
struct Writing {
    /// Longest line: [`MAX_LINE_BYTES`], unless a test set another with
    /// `AuditLog::set_max_line`.
    max_line: usize,
    /// What dates the entries: the system clock, unless [`AuditLog::set_clock`] set
    /// another.
    clock: Arc<dyn Clock>,
    /// Longest a short read or a commit may take: [`STATEMENT_WAIT`], unless a test set
    /// another with `AuditLog::set_statement_wait`.
    statement_wait: Duration,
}

/// Handle to the append-only audit log in a database.
///
/// Several handles, in this process or others, may append to the same log: each append
/// holds the write lock of the database and goes on from the last entry stored there.
/// Clones share what this handle knows of the log.
#[derive(Clone)]
pub struct AuditLog {
    pool: PgPool,
    /// Why the chain was refused when it was last verified, if it was.
    refused: Arc<RwLock<Option<String>>>,
    /// Why the database did not take the last entry, if it did not and still would not.
    unwritable: Arc<RwLock<Option<Unwritable>>>,
    writing: Arc<RwLock<Writing>>,
    /// Held by each [`AuditLog::append`] and [`AuditLog::try_again`]: the write lock lets
    /// one through at a time anyway, and those that wait for it here take no connection.
    turn: Arc<Mutex<()>>,
    /// Read by each [`AuditLog::commit`] while it is under way. They wait for each other in
    /// the database, not here.
    changes: Arc<ChangeLock<()>>,
    /// Entries that wait in memory while the database does not take them.
    late: Arc<late::Queue>,
    /// Which of those that wait in the database the server's log has.
    logged: Arc<waiting::Logged>,
    #[cfg(feature = "testkit")]
    stall: Arc<stall::Gate>,
}

fn join_error(e: tokio::task::JoinError) -> AuditError {
    AuditError::Io(std::io::Error::other(e))
}

/// The error of a task that broke off while it wrote entries: that can have been in its
/// commit.
fn broke_off(e: tokio::task::JoinError) -> AuditError {
    tracing::error!(target: "audit", error = %join_error(e), "a task broke off while it wrote audit entries");
    AuditError::CommitUnknown
}

/// The line of an entry that a transaction holds and has not committed yet.
#[must_use = "the server's log gets the entry once it is committed"]
pub(crate) struct Appended {
    line: String,
    entry: KnownEntry,
}

impl Appended {
    /// Write the entry to the server's log too. Call this once the transaction has
    /// committed, so that the log names no entry that was rolled back.
    pub(crate) fn log(self) {
        tracing::info!(target: "audit", line = self.line);
    }
}

/// How the transaction of an entry ends.
#[derive(Clone, Copy)]
enum Ending {
    /// The entry is on record, once the commit is confirmed within this time.
    Commit(Duration),
    /// It only shows that the database would take one.
    Rollback,
}

/// Why an entry was not written. It may be in the log all the same after
/// [`AuditError::CommitUnknown`], and after no other error.
pub(crate) struct NotWritten {
    pub(crate) error: AuditError,
    /// Whether that was in the commit.
    in_commit: bool,
    /// Its first entry, as it is in the log if it was committed after all.
    pub(crate) attempted: Option<KnownEntry>,
}

impl From<AuditError> for NotWritten {
    fn from(error: AuditError) -> Self {
        Self {
            error,
            in_commit: false,
            attempted: None,
        }
    }
}

/// Why the database does not take entries.
#[derive(Clone)]
struct Unwritable {
    why: String,
    /// Whether only an entry that is written shows that it is over. One that is rolled back
    /// does not meet what goes wrong in a commit, such as a standby that does not answer,
    /// and may not meet a lack of resources, such as a full disk.
    needs_entry: bool,
}

impl AuditLog {
    /// The log of the database `pool`, not looked at yet.
    fn unverified(pool: &PgPool) -> Self {
        Self {
            pool: pool.clone(),
            refused: Arc::default(),
            unwritable: Arc::default(),
            writing: Arc::new(RwLock::new(Writing {
                max_line: max_line_bytes(),
                clock: Arc::new(SystemClock),
                statement_wait: STATEMENT_WAIT,
            })),
            turn: Arc::default(),
            changes: Arc::default(),
            late: Arc::default(),
            logged: Arc::default(),
            #[cfg(feature = "testkit")]
            stall: Arc::default(),
        }
    }

    fn set_refused(&self, why: Option<String>) {
        *self.refused.write().unwrap_or_else(PoisonError::into_inner) = why;
    }

    /// Whether the last check of the whole log refused it.
    ///
    /// # Errors
    /// [`AuditError::Refused`], with what that check found.
    pub fn refuse_if_broken(&self) -> Result<(), AuditError> {
        let refused = self.refused.read().unwrap_or_else(PoisonError::into_inner);
        refused
            .clone()
            .map_or(Ok(()), |why| Err(AuditError::Refused(why)))
    }

    /// Date each entry from now on by `clock` instead of the system clock.
    pub(crate) fn set_clock(&self, clock: Arc<dyn Clock>) {
        self.writing
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .clock = clock;
    }

    /// Hold every append whose entry `filter` picks, with no time limit, until the
    /// result is dropped. A later call replaces it: appends from then on wait on
    /// the new stall, and dropping this one lets go only those it holds.
    #[cfg(feature = "testkit")]
    #[must_use]
    pub fn stall_appends(&self, filter: fn(&AuditEvent) -> bool) -> AppendStall {
        self.stall.hold(filter)
    }

    /// Append `event`, which is on the disk of the database when this returns.
    ///
    /// Call this with no write transaction open on the database: it takes the write
    /// lock, and would wait for that transaction until it gives up.
    ///
    /// Cancel-safe: the write runs on a task of its own, so dropping the returned
    /// future once it has its turn does not interrupt it.
    ///
    /// # Errors
    /// Nothing was written, because another writer held the write lock for 5 s
    /// ([`AuditError::LockTimeout`]), the entry is longer than the log can read back
    /// ([`AuditError::EntryTooLarge`]), the clock cannot date it
    /// ([`AuditError::Clock`]), the log is refused ([`AuditError::is_refusal`]), or
    /// the database failed ([`AuditError::Database`]) or did not answer in time
    /// ([`AuditError::Late`]). Or the database did not confirm the commit
    /// ([`AuditError::CommitUnknown`]): the entry may be in the log all the same.
    pub async fn append(&self, event: AuditEvent) -> Result<(), AuditError> {
        #[cfg(feature = "testkit")]
        self.stall.pass(&event).await;
        let turn = Arc::clone(&self.turn).lock_owned().await;
        let log = self.clone();
        tokio::spawn(async move {
            let _turn = turn;
            let ending = Ending::Commit(log.statement_wait());
            let written = log.write(&event, ending).await;
            log.report(written)
        })
        .await
        .map_err(broke_off)?
    }

    /// Append `events`, in order, in the transaction `tx` of the change they record, and
    /// commit it: see [`crate::requests::commit_recorded`]. This takes no turn, as `tx` has
    /// the write lock, for which an append with the turn may be waiting.
    ///
    /// # Errors
    /// As for [`AuditLog::append`], for the change and its entries as one.
    pub(crate) async fn commit(
        &self,
        tx: WriteTx,
        events: Vec<AuditEvent>,
    ) -> Result<(), AuditError> {
        let under_way = Arc::clone(&self.changes).read_owned().await;
        let log = self.clone();
        tokio::spawn(async move {
            let _under_way = under_way;
            let ending = Ending::Commit(log.statement_wait());
            let written = log.end(tx, &events, ending, log.append_wait()).await;
            log.report(written)
        })
        .await
        .map_err(broke_off)?
    }

    /// Remember whether the database took the entries, and give those it did to the
    /// server's log.
    fn report(&self, written: Result<Vec<Appended>, NotWritten>) -> Result<(), AuditError> {
        match written {
            Ok(appended) => {
                self.set_unwritable(None);
                appended.into_iter().for_each(Appended::log);
                self.drain_soon();
                Ok(())
            }
            Err(failed) => {
                self.note_failed(&failed);
                Err(failed.error)
            }
        }
    }

    /// Write `event` in a transaction of its own, which ends with `ending`.
    async fn write(&self, event: &AuditEvent, ending: Ending) -> Result<Vec<Appended>, NotWritten> {
        let tx = begin(&self.pool).await.map_err(AuditError::from)?;
        let wait = self.append_wait();
        self.end(tx, std::slice::from_ref(event), ending, wait)
            .await
    }

    /// Append `events` in `tx`, each statement taking `wait` at most, and end it with
    /// `ending`. Whatever goes wrong, `tx` is over when this returns, and so is its hold on
    /// the write lock, unless the server goes on with a commit that it did not confirm.
    async fn end(
        &self,
        mut tx: WriteTx,
        events: &[AuditEvent],
        ending: Ending,
        wait: Duration,
    ) -> Result<Vec<Appended>, NotWritten> {
        let appending = async {
            within(wait, limit_statements(&mut tx, wait)).await?;
            let mut appended = Vec::with_capacity(events.len());
            for event in events {
                appended.push(self.append_within(&mut tx, event, wait).await?);
            }
            Ok(appended)
        };
        let appended = match appending.await {
            Ok(appended) => appended,
            Err(AuditError::Late) => {
                tx.close();
                return Err(AuditError::Late.into());
            }
            Err(e) => {
                // Now, and not in the background: it has the write lock. A connection that
                // cannot do this is closed, which frees it too.
                if let Err(rollback) = within(wait, tx.rollback()).await {
                    tracing::warn!(error = %rollback, "a rollback failed; connection closed");
                }
                return Err(e.into());
            }
        };
        match ending {
            Ending::Commit(wait) => {
                tx.commit_within(wait).await.map_err(|error| NotWritten {
                    error: error.into(),
                    in_commit: true,
                    attempted: appended.first().map(|first| first.entry.clone()),
                })?;
            }
            Ending::Rollback => within(wait, tx.rollback()).await?,
        }
        Ok(appended)
    }

    /// Wait while a stall holds one of `events`, which a change is about to record.
    #[cfg(feature = "testkit")]
    pub(crate) async fn stalled(&self, events: &[AuditEvent]) {
        for event in events {
            self.stall.pass(event).await;
        }
    }

    fn set_unwritable(&self, why: Option<Unwritable>) {
        *self
            .unwritable
            .write()
            .unwrap_or_else(PoisonError::into_inner) = why;
    }

    /// Why the database does not take entries, as far as is known.
    fn unwritable(&self) -> Option<Unwritable> {
        self.unwritable
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Remember for [`AuditLog::check_end`] why the database did not take an entry. The
    /// other errors come from the entry, the clock or the chain, and say nothing of that.
    fn note_failed(&self, failed: &NotWritten) {
        let NotWritten {
            error, in_commit, ..
        } = failed;
        if !matches!(
            error,
            AuditError::Database(_)
                | AuditError::LockTimeout
                | AuditError::Late
                | AuditError::CommitUnknown
        ) {
            return;
        }
        // This failure does not show that the one before is over.
        let needed_entry = self.unwritable().is_some_and(|before| before.needs_entry);
        self.set_unwritable(Some(Unwritable {
            why: error.to_string(),
            needs_entry: needed_entry || *in_commit || error.is_out_of_resources(),
        }));
    }

    /// If the database did not take the last entry, find out whether it would take one now:
    /// append one in a transaction that is always rolled back, so that it is on no record.
    /// Without this, one failure would count until something else has to be recorded.
    ///
    /// Dropping the returned future closes the connection, which rolls back too.
    ///
    /// # Errors
    /// [`AuditError::Unwritable`] if it would not, or if only a real entry can show it.
    async fn try_again(&self) -> Result<(), AuditError> {
        let _turn = self.turn.lock().await;
        let Some(before) = self.unwritable() else {
            return Ok(());
        };
        if !before.needs_entry {
            match self.try_entry().await {
                Ok(()) => self.set_unwritable(None),
                Err(failed) => self.note_failed(&failed),
            }
        }
        self.unwritable()
            .map_or(Ok(()), |now| Err(AuditError::Unwritable(now.why)))
    }

    /// Append an entry in a transaction that is always rolled back, so that it is on no record.
    /// The caller has the turn.
    async fn try_entry(&self) -> Result<(), NotWritten> {
        let event = AuditEvent::Error {
            context: "audit log check".to_owned(),
            message: "tries whether the log takes an entry; always rolled back".to_owned(),
        };
        self.write(&event, Ending::Rollback).await.map(drop)
    }

    /// How long a short read or a commit may take.
    fn statement_wait(&self) -> Duration {
        self.writing
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .statement_wait
    }

    /// How long one statement of an append may take.
    fn append_wait(&self) -> Duration {
        self.statement_wait().min(APPEND_WAIT)
    }

    /// Append `event` in the transaction on `conn`, which must hold the write lock: it is on
    /// record once that commits, and the caller then gives it to the server's log with
    /// [`Appended::log`].
    ///
    /// # Errors
    /// As for [`AuditLog::append`]. After [`AuditError::Database`] or
    /// [`AuditError::LockTimeout`], the transaction can only be rolled back. After
    /// [`AuditError::Late`], the connection can only be closed.
    pub(crate) async fn append_in(
        &self,
        conn: &mut PgConnection,
        event: &AuditEvent,
    ) -> Result<Appended, AuditError> {
        self.append_within(conn, event, self.statement_wait()).await
    }

    /// [`AuditLog::append_in`], each statement taking `wait` at most.
    async fn append_within(
        &self,
        conn: &mut PgConnection,
        event: &AuditEvent,
        wait: Duration,
    ) -> Result<Appended, AuditError> {
        self.refuse_if_broken()?;
        let last = within(wait, known::last(&mut *conn))
            .await
            .inspect_err(|e| {
                tracing::error!(target: "audit", error = %e, "new audit entry refused");
            })?;
        let (line, entry) = {
            let writing = self.writing.read().unwrap_or_else(PoisonError::into_inner);
            let ts = entry_time(writing.clock.as_ref())?;
            encode_line(&last, event, ts, writing.max_line)?
        };
        let insert = sqlx::query("INSERT INTO audit_entries (seq, hash, line) VALUES ($1, $2, $3)")
            .bind(known::stored_seq(entry.seq)?)
            .bind(&entry.hash)
            .bind(&line)
            .execute(&mut *conn);
        within(wait, insert).await?;
        within(wait, known::record(conn, &entry)).await?;
        Ok(Appended { line, entry })
    }

    /// The time now, by the clock that dates the entries.
    pub(crate) fn now(&self) -> i64 {
        let writing = self.writing.read().unwrap_or_else(PoisonError::into_inner);
        writing.clock.now()
    }

    /// Wait for the appends under way, also those whose caller has given up on them.
    pub(crate) async fn settled(&self) {
        drop(self.turn.lock().await);
        drop(self.changes.write().await);
    }
}

#[cfg(test)]
impl AuditLog {
    /// Refuse each entry from now on whose line is over `bytes`, instead of the
    /// 16 MiB the log reads back, so that a test need not write that much.
    pub(crate) fn set_max_line(&self, bytes: usize) {
        self.writing
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .max_line = bytes;
    }
}

#[cfg(any(test, feature = "testkit"))]
impl AuditLog {
    /// Give each short read and each commit from now on `wait` at most, instead of 30 s, and
    /// each statement of an append too if that is under 2 s, so that a test of a database
    /// that hangs does not wait that long. It gives up the same way. Only tests and the
    /// `testkit` feature build it, so no configuration reaches it.
    pub fn set_statement_wait(&self, wait: Duration) {
        self.writing
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .statement_wait = wait;
    }
}

#[cfg(test)]
pub(crate) mod tests;
