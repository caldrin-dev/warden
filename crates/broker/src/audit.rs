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
use sqlx::{PgPool, Postgres, Transaction};
use tokio::sync::Mutex;

use crate::requests::{Clock, SystemClock, begin};

mod accept;
mod check;
mod error;
mod file;
mod import;
mod known;
mod limits;
#[cfg(feature = "testkit")]
mod stall;

use self::limits::{STATEMENT_WAIT, limit_statements, within};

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

/// Parse `raw`, entry number `seq`, as a line, requiring it to be exactly the canonical
/// serialization of the parsed record. Errors describe what is wrong.
fn parse_canonical(seq: u64, raw: &[u8]) -> Result<Line, AuditError> {
    let malformed = |reason| AuditError::Malformed { line: seq, reason };
    if raw.len() > MAX_LINE_BYTES {
        return Err(malformed(format!("longer than {MAX_LINE_BYTES} bytes")));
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
const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;

/// How long storing or reading what the owner was told of the log waits for the
/// database: one that hangs must not keep the owner from being told. Waiting for a
/// connection alone could otherwise take 30 s.
pub(crate) const DATABASE_WAIT: Duration = Duration::from_secs(2);

/// Why something was not read or stored within [`DATABASE_WAIT`].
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
    /// Longest one statement may take: [`STATEMENT_WAIT`], unless a test set another with
    /// `AuditLog::set_statement_wait`.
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
    /// Why the database did not take the last entry, if it did not.
    unwritable: Arc<RwLock<Option<String>>>,
    writing: Arc<RwLock<Writing>>,
    /// Held by each [`AuditLog::append`]: the write lock lets one through at a time
    /// anyway, and those that wait for it here take no connection.
    turn: Arc<Mutex<()>>,
    #[cfg(feature = "testkit")]
    stall: Arc<stall::Gate>,
}

fn join_error(e: tokio::task::JoinError) -> AuditError {
    AuditError::Io(std::io::Error::other(e))
}

/// The line of an entry that a transaction holds and has not committed yet.
#[must_use = "the server's log gets the entry once it is committed"]
pub(crate) struct Appended(String);

impl Appended {
    /// Write the entry to the server's log too. Call this once the transaction has
    /// committed, so that the log names no entry that was rolled back.
    pub(crate) fn log(self) {
        tracing::info!(target: "audit", line = self.0);
    }
}

impl AuditLog {
    /// The log of the database `pool`, not looked at yet.
    fn unverified(pool: &PgPool) -> Self {
        Self {
            pool: pool.clone(),
            refused: Arc::default(),
            unwritable: Arc::default(),
            writing: Arc::new(RwLock::new(Writing {
                max_line: MAX_LINE_BYTES,
                clock: Arc::new(SystemClock),
                statement_wait: STATEMENT_WAIT,
            })),
            turn: Arc::default(),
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
    /// ([`AuditError::Clock`]), or the log is refused ([`AuditError::is_refusal`]). Or
    /// the database failed ([`AuditError::Database`]) or did not answer in time
    /// ([`AuditError::Late`]): if that was during the commit, the entry may be in the log
    /// all the same.
    pub async fn append(&self, event: AuditEvent) -> Result<(), AuditError> {
        #[cfg(feature = "testkit")]
        self.stall.pass(&event).await;
        let turn = Arc::clone(&self.turn).lock_owned().await;
        let log = self.clone();
        tokio::spawn(async move {
            let _turn = turn;
            let written = log.write(&event).await;
            log.note_written(written.as_ref().err());
            written.map(Appended::log)
        })
        .await
        .map_err(join_error)?
    }

    /// Write `event` in a transaction of its own.
    async fn write(&self, event: &AuditEvent) -> Result<Appended, AuditError> {
        let wait = self.statement_wait();
        let mut tx = begin(&self.pool).await?;
        let appending = async {
            limit_statements(&mut tx, wait).await?;
            let appended = self.append_in(&mut tx, event).await?;
            // Not the commit: a server that ends its wait for a standby reports success.
            limit_statements(&mut tx, Duration::ZERO).await?;
            Ok(appended)
        };
        let appended = match appending.await {
            Ok(appended) => appended,
            Err(e) => {
                // Now, and not whenever the connection is next used: it has the write
                // lock. A connection that cannot do this is closed, which frees it too.
                drop(tx.rollback().await);
                return Err(e);
            }
        };
        within(wait, tx.commit()).await?;
        Ok(appended)
    }

    /// Remember for [`AuditLog::check_end`] whether the last entry was written, or why the
    /// database did not take it. The other errors come from the entry, the clock or the
    /// chain, and say nothing of that.
    fn note_written(&self, failed: Option<&AuditError>) {
        let why = match failed {
            None => None,
            Some(e @ (AuditError::Database(_) | AuditError::LockTimeout | AuditError::Late)) => {
                Some(e.to_string())
            }
            Some(_) => return,
        };
        *self
            .unwritable
            .write()
            .unwrap_or_else(PoisonError::into_inner) = why;
    }

    /// How long one statement may take.
    fn statement_wait(&self) -> Duration {
        self.writing
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .statement_wait
    }

    /// Append `event` in `tx`, which must come from [`begin`]: it is on record once that
    /// commits, and the caller then gives it to the server's log with [`Appended::log`].
    ///
    /// # Errors
    /// As for [`AuditLog::append`]. After [`AuditError::Database`] or
    /// [`AuditError::LockTimeout`], `tx` can only be rolled back.
    pub(crate) async fn append_in(
        &self,
        tx: &mut Transaction<'static, Postgres>,
        event: &AuditEvent,
    ) -> Result<Appended, AuditError> {
        self.refuse_if_broken()?;
        let last = known::last(&mut *tx).await.inspect_err(|e| {
            tracing::error!(target: "audit", error = %e, "new audit entry refused");
        })?;
        let (line, entry) = {
            let writing = self.writing.read().unwrap_or_else(PoisonError::into_inner);
            let ts = entry_time(writing.clock.as_ref())?;
            encode_line(&last, event, ts, writing.max_line)?
        };
        sqlx::query("INSERT INTO audit_entries (seq, hash, line) VALUES ($1, $2, $3)")
            .bind(known::stored_seq(entry.seq)?)
            .bind(&entry.hash)
            .bind(&line)
            .execute(&mut **tx)
            .await?;
        known::record(&mut *tx, &entry).await?;
        Ok(Appended(line))
    }

    /// Wait for the appends under way, also those whose caller has given up on them.
    pub(crate) async fn settled(&self) {
        drop(self.turn.lock().await);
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

    /// Give each statement from now on `wait` at most, instead of 30 s, so that a test of
    /// a database that hangs does not wait that long.
    pub(crate) fn set_statement_wait(&self, wait: Duration) {
        self.writing
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .statement_wait = wait;
    }
}

#[cfg(test)]
mod tests;
