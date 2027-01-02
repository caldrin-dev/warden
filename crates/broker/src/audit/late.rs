//! Entries about something that already happened and gives nothing: a refusal, the end of a
//! call or a session, a notice that was sent. No answer can be refused for want of one, so
//! while the database does not take them they wait in memory, and are in the server's log.
//! A crash loses those in memory.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::{Mutex, OwnedMutexGuard};

use super::ending::{commit_waiting, give_up};
use super::limits::within;
use super::waiting::{Keep, summary};
use super::{AuditError, AuditEvent, AuditLog, Ending, KnownEntry, NotWritten};
use crate::limit::Limit;
use crate::requests::{FAR_FUTURE, WriteTx, begin, sha256_hex};

/// The most entries kept in memory. Those past it are only counted.
static MAX_QUEUED: Limit = Limit::new(1000);

/// How long an entry can be under way before the server's log gets it: a crash after that
/// leaves a trace of it. Far longer than a database that works takes, and under the 2 s that
/// a stop waits for.
const TELL_AFTER: Duration = Duration::from_secs(1);

/// Longest entry quoted whole in the note that it is late. Real entries are far
/// shorter. Quoting at most doubles one, so the note always fits in the log: if it
/// did not, its entry could never be written.
const MAX_QUOTED_BYTES: usize = 64 * 1024;

/// The note that follows `event` when it is written late: its own time is when it was
/// written, not `took_effect_at`. The note holds the entry, or the length and SHA-256 of one
/// over [`MAX_QUOTED_BYTES`].
pub(super) fn late_note(event: &AuditEvent, took_effect_at: i64) -> Result<AuditEvent, AuditError> {
    let mut written = serde_json::to_string(event)?;
    if written.len() > MAX_QUOTED_BYTES {
        let digest = sha256_hex(&written);
        written = format!("{} bytes, sha256 {digest}", written.len());
    }
    let when = when(took_effect_at);
    Ok(AuditEvent::Error {
        context: "audit".to_owned(),
        message: format!("this entry was written late, it took effect {when}: {written}"),
    })
}

/// `time`, as a note says it.
pub(super) fn when(time: i64) -> String {
    if time >= FAR_FUTURE {
        "while the server's clock was wrong".to_owned()
    } else {
        format!("at {time}")
    }
}

/// What waits in memory.
#[derive(Debug, Clone)]
enum Queued {
    Entry(Box<Late>),
    /// This many entries that found the queue full, the first of them at `since`.
    Dropped {
        count: u64,
        since: i64,
    },
}

/// One entry that waits in memory, or is under way.
#[derive(Debug, Clone)]
struct Late {
    event: AuditEvent,
    took_effect_at: i64,
    /// What it is in the log if a commit that was not confirmed was made after all.
    attempted: Vec<KnownEntry>,
    keep: Keep,
    /// Whether the server's log has it as one that is not on record. Clones share this.
    is_told: Arc<AtomicBool>,
}

impl Late {
    /// Give the entry to the server's log as one that is not in the audit log, once.
    fn tell(&self) {
        if !self.is_told.swap(true, Ordering::Relaxed) {
            tracing::error!(target: "audit", event = ?self.event, took_effect_at = self.took_effect_at, "an audit entry is not stored; it waits in memory, or in the database if that takes it");
        }
    }
}

/// The entries that wait in memory, oldest first.
#[derive(Default)]
pub(super) struct Queue {
    waiting: StdMutex<VecDeque<Queued>>,
    /// Held while the queue is emptied.
    draining: Arc<Mutex<()>>,
    /// Whether the queue is being emptied and the database takes what is in it.
    is_taken: AtomicBool,
}

impl Queue {
    fn lock(&self) -> MutexGuard<'_, VecDeque<Queued>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    /// Queue `late` if others wait already, so that it stays behind them. Gives it back
    /// otherwise, and also while the others are being stored: that can take long, and
    /// whoever waits for `late` would be told that it is not on record. Each of the others
    /// has a note that it is late.
    fn push_behind(&self, late: Late) -> Option<Late> {
        let mut waiting = self.lock();
        if waiting.is_empty() || self.is_taken.load(Ordering::Relaxed) {
            return Some(late);
        }
        push(&mut waiting, late);
        None
    }

    fn push(&self, late: Late) {
        push(&mut self.lock(), late);
    }

    fn first(&self) -> Option<Queued> {
        self.lock().front().cloned()
    }

    /// Remove the first one. Only whoever holds `draining` calls this.
    fn remove_first(&self) {
        self.lock().pop_front();
    }

    /// Remember that the first one may be in the log as `entry`.
    fn attempted(&self, entry: KnownEntry) {
        if let Some(Queued::Entry(late)) = self.lock().front_mut() {
            late.attempted.push(entry);
        }
    }
}

/// Add `late` at the end of `waiting`, or count it if that is full. It goes to the server's
/// log either way.
fn push(waiting: &mut VecDeque<Queued>, late: Late) {
    late.tell();
    let queued = waiting
        .iter()
        .filter(|queued| matches!(queued, Queued::Entry(_)))
        .count();
    if u64::try_from(queued).is_ok_and(|queued| queued < MAX_QUEUED.get()) {
        waiting.push_back(Queued::Entry(Box::new(late)));
    } else if let Some(Queued::Dropped { count, .. }) = waiting.back_mut() {
        *count = count.saturating_add(1);
    } else {
        waiting.push_back(Queued::Dropped {
            count: 1,
            since: late.took_effect_at,
        });
    }
}

/// The result of `recording`, which records `late`. The server's log gets `late` if that takes
/// longer than [`TELL_AFTER`].
async fn telling(late: &Late, recording: impl Future<Output = bool>) -> bool {
    let mut recording = std::pin::pin!(recording);
    tokio::select! {
        recorded = &mut recording => return recorded,
        () = tokio::time::sleep(TELL_AFTER) => late.tell(),
    }
    recording.await
}

impl AuditLog {
    /// Record `event`, which already happened and gives nothing. Whether it is on record: in
    /// the log, or waiting for it in the database. Otherwise it waits in memory, and is
    /// stored once the database takes entries again, in order and each with a note that it
    /// is late.
    ///
    /// Dropping the returned future does not lose the entry.
    pub async fn append_late(&self, event: AuditEvent) -> bool {
        let log = self.clone();
        #[cfg(feature = "testkit")]
        let stall = self.stall.on(&event);
        let late = self.late_entry(event, Keep::UpToLimit);
        let recording = tokio::spawn(async move {
            let told = late.clone();
            let recording = async move {
                #[cfg(feature = "testkit")]
                if let Some(stall) = stall {
                    stall.wait().await;
                }
                let Some(late) = log.late.push_behind(late) else {
                    return false;
                };
                let turn = Arc::clone(&log.turn).lock_owned().await;
                log.record(late, Some(turn)).await
            };
            telling(&told, recording).await
        });
        recording.await.unwrap_or(false)
    }

    /// [`AuditLog::append_late`], without waiting for the appends under way: for the end of
    /// something that was stopped, which is told to the agent after this. `attempted` is what
    /// the entry is in the log if an earlier commit of it, which was not confirmed, was made
    /// after all: it is not written again then.
    pub(crate) async fn record_ended(
        &self,
        event: AuditEvent,
        attempted: Option<KnownEntry>,
        keep: Keep,
    ) -> bool {
        let log = self.clone();
        let mut late = self.late_entry(event, keep);
        late.attempted.extend(attempted);
        let recording = tokio::spawn(async move {
            let told = late.clone();
            telling(&told, log.record(late, None)).await
        });
        recording.await.unwrap_or(false)
    }

    fn late_entry(&self, event: AuditEvent, keep: Keep) -> Late {
        Late {
            event,
            took_effect_at: self.now(),
            attempted: Vec::new(),
            keep,
            is_told: Arc::default(),
        }
    }

    async fn record(&self, late: Late, _turn: Option<OwnedMutexGuard<()>>) -> bool {
        let Some(mut late) = self.late.push_behind(late) else {
            return false;
        };
        match self.record_once(&late).await {
            Ok(()) => true,
            Err(NotWritten {
                error, attempted, ..
            }) => {
                tracing::error!(target: "audit", %error, "the database did not take an audit entry");
                late.attempted.extend(attempted);
                self.late.push(late);
                false
            }
        }
    }

    /// Store `late` in the log or, if the chain does not take it, where it waits for it.
    async fn record_once(&self, late: &Late) -> Result<(), NotWritten> {
        let tx = begin(&self.pool).await.map_err(AuditError::from)?;
        let Some(tx) = self.unless_in_log(tx, &late.attempted).await? else {
            return Ok(());
        };
        let events = vec![late.event.clone()];
        let waiting = self
            .commit_ending(tx, events, late.took_effect_at, late.keep)
            .await?;
        // An entry that is always kept is in the server's log by now.
        if !waiting.is_empty() && late.keep == Keep::UpToLimit {
            late.tell();
        }
        Ok(())
    }

    /// Store what waits in memory, in order, until the database does not take one. If this
    /// is being done already, wait for that and go on from there. Dropping the returned
    /// future does not interrupt it.
    pub(crate) async fn drain_late(&self) {
        if self.late.is_empty() {
            return;
        }
        let draining = Arc::clone(&self.late.draining).lock_owned().await;
        if let Err(error) = tokio::spawn(self.clone().drain(draining)).await {
            tracing::error!(%error, "storing the audit entries in memory failed");
        }
    }

    /// Start [`AuditLog::drain_late`] on its own task, unless it is under way. Call this when
    /// the database just took an entry.
    pub(super) fn drain_soon(&self) {
        if self.late.is_empty() {
            return;
        }
        if let Ok(draining) = Arc::clone(&self.late.draining).try_lock_owned() {
            self.late.is_taken.store(true, Ordering::Relaxed);
            tokio::spawn(self.clone().drain(draining));
        }
    }

    /// How many entries wait in memory, not counting those that found it full.
    #[cfg(any(test, feature = "testkit"))]
    #[must_use]
    pub fn queued_entries(&self) -> usize {
        let waiting = self.late.lock();
        let is_entry = |queued: &&Queued| matches!(queued, Queued::Entry(_));
        waiting.iter().filter(is_entry).count()
    }

    /// Boxed, as what this calls starts it.
    fn drain(self, draining: OwnedMutexGuard<()>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(async move {
            let _draining = draining;
            while let Some(first) = self.late.first() {
                let turn = self.turn.lock().await;
                let stored = self.store_queued(first).await;
                drop(turn);
                if let Err(NotWritten {
                    error, attempted, ..
                }) = stored
                {
                    tracing::warn!(target: "audit", %error, "audit entries still wait in memory");
                    if let Some(entry) = attempted {
                        self.late.attempted(entry);
                    }
                    break;
                }
                self.late.remove_first();
                self.late.is_taken.store(true, Ordering::Relaxed);
            }
            self.late.is_taken.store(false, Ordering::Relaxed);
        })
    }

    /// Store `queued` in the log or, if the chain does not take it, where it waits for it.
    async fn store_queued(&self, queued: Queued) -> Result<(), NotWritten> {
        let (late, note) = match queued {
            Queued::Entry(late) => {
                let note = late_note(&late.event, late.took_effect_at)?;
                (*late, Some(note))
            }
            Queued::Dropped { count, since } => {
                // It stands for many, so it is not one that can be left out in turn.
                let late = self.late_entry(summary(count, since, "database"), Keep::Always);
                (late, None)
            }
        };
        let wait = self.append_wait();
        let tx = begin(&self.pool).await.map_err(AuditError::from)?;
        let Some(tx) = self.unless_in_log(tx, &late.attempted).await? else {
            return Ok(());
        };
        let events: Vec<_> = std::iter::once(late.event.clone()).chain(note).collect();
        let written = self.end(tx, &events, Ending::Commit(wait), wait).await;
        let failed = match written {
            Ok(appended) => {
                self.report(Ok(appended)).ok();
                return Ok(());
            }
            Err(failed) => failed,
        };
        self.note_failed(&failed);
        // It may be in the log, or the database does not answer.
        if matches!(failed.error, AuditError::CommitUnknown) || !failed.error.is_answer() {
            return Err(failed);
        }
        // Without the note, which whoever moves it to the log adds.
        let tx = begin(&self.pool).await.map_err(AuditError::from)?;
        let events = [late.event];
        commit_waiting(Some(self), tx, &events, late.took_effect_at, late.keep).await?;
        Ok(())
    }

    /// `tx`, unless one of `attempted` is in the log: `tx` is then over.
    async fn unless_in_log(
        &self,
        mut tx: WriteTx,
        attempted: &[KnownEntry],
    ) -> Result<Option<WriteTx>, AuditError> {
        let wait = self.append_wait();
        match is_in_log(&mut tx, attempted, wait).await {
            Ok(false) => Ok(Some(tx)),
            Ok(true) => {
                within(wait, tx.rollback()).await?;
                Ok(None)
            }
            Err(error) => Err(give_up(tx, error)),
        }
    }
}

/// Whether one of `entries` is in the log.
async fn is_in_log(
    tx: &mut WriteTx,
    entries: &[KnownEntry],
    wait: Duration,
) -> Result<bool, AuditError> {
    for entry in entries {
        let found = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM audit_entries WHERE seq = $1 AND hash = $2)",
        )
        .bind(super::known::stored_seq(entry.seq)?)
        .bind(&entry.hash)
        .fetch_one(&mut **tx);
        if within(wait, found).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests;
