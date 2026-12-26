//! Entries about something that already happened and gives nothing: a refusal, the end of a
//! call or a session, a notice that was sent. No answer can be refused for want of one, so
//! while the database does not take them they wait in memory, and are in the server's log.
//! A crash loses those in memory.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError};

use tokio::sync::{Mutex, OwnedMutexGuard};

use super::ending::{commit_waiting, give_up};
use super::limits::within;
use super::{AuditError, AuditEvent, AuditLog, Ending, KnownEntry, NotWritten};
use crate::requests::{FAR_FUTURE, WriteTx, begin, sha256_hex};

/// The most entries kept in memory. Those past it are only counted.
const MAX_QUEUED: usize = 1000;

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
fn when(time: i64) -> String {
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

/// One entry that waits in memory.
#[derive(Debug, Clone)]
struct Late {
    event: AuditEvent,
    took_effect_at: i64,
    /// What it is in the log if a commit that was not confirmed was made after all.
    attempted: Vec<KnownEntry>,
}

/// The entries that wait in memory, oldest first.
#[derive(Default)]
pub(super) struct Queue {
    waiting: StdMutex<VecDeque<Queued>>,
    /// Held while the queue is emptied.
    draining: Arc<Mutex<()>>,
}

impl Queue {
    fn lock(&self) -> MutexGuard<'_, VecDeque<Queued>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    /// Queue `late` if others wait already, so that it stays behind them. Gives it back
    /// otherwise.
    fn push_behind(&self, late: Late) -> Option<Late> {
        let mut waiting = self.lock();
        if waiting.is_empty() {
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
    let event = &late.event;
    let is_full = waiting
        .iter()
        .filter(|queued| matches!(queued, Queued::Entry(_)))
        .count()
        >= MAX_QUEUED;
    tracing::error!(target: "audit", ?event, took_effect_at = late.took_effect_at, is_full, "an audit entry is not stored; it waits in memory unless that is full");
    if !is_full {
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
        let recording = tokio::spawn(async move {
            #[cfg(feature = "testkit")]
            if let Some(stall) = stall {
                stall.wait().await;
            }
            let Some(late) = log.late.push_behind(log.late_entry(event)) else {
                return false;
            };
            let turn = Arc::clone(&log.turn).lock_owned().await;
            log.record(late, Some(turn)).await
        });
        recording.await.unwrap_or(false)
    }

    /// [`AuditLog::append_late`], without waiting for the appends under way: for the end of
    /// something that was stopped, which is told to the agent after this.
    pub(crate) async fn record_ended(&self, event: AuditEvent) -> bool {
        let log = self.clone();
        let late = self.late_entry(event);
        let recording = tokio::spawn(async move { log.record(late, None).await });
        recording.await.unwrap_or(false)
    }

    fn late_entry(&self, event: AuditEvent) -> Late {
        Late {
            event,
            took_effect_at: self.now(),
            attempted: Vec::new(),
        }
    }

    async fn record(&self, late: Late, _turn: Option<OwnedMutexGuard<()>>) -> bool {
        let Some(mut late) = self.late.push_behind(late) else {
            return false;
        };
        let written = async {
            let tx = begin(&self.pool).await.map_err(AuditError::from)?;
            let events = vec![late.event.clone()];
            self.commit_ending(tx, events, late.took_effect_at).await
        };
        match written.await {
            Ok(_) => true,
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

    /// Start [`AuditLog::drain_late`] on its own task, unless it is under way.
    pub(super) fn drain_soon(&self) {
        if self.late.is_empty() {
            return;
        }
        if let Ok(draining) = Arc::clone(&self.late.draining).try_lock_owned() {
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
                    return;
                }
                self.late.remove_first();
            }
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
                let message = format!(
                    "{count} entries since {} were not kept while the database did not take \
                     them; only the server's log has them",
                    when(since).trim_start_matches("at ")
                );
                let late = self.late_entry(AuditEvent::Error {
                    context: "audit".to_owned(),
                    message,
                });
                (late, None)
            }
        };
        let wait = self.ending_wait();
        let mut tx = begin(&self.pool).await.map_err(AuditError::from)?;
        let is_written = match is_in_log(&mut tx, &late.attempted, wait).await {
            Ok(is_written) => is_written,
            Err(error) => return Err(give_up(tx, error).into()),
        };
        if is_written {
            within(wait, tx.rollback()).await?;
            return Ok(());
        }
        let events: Vec<_> = std::iter::once(late.event.clone()).chain(note).collect();
        let written = self.end(tx, &events, Ending::Commit, wait).await;
        let failed = match written {
            Ok(appended) => {
                self.report(Ok(appended)).ok();
                return Ok(());
            }
            Err(failed) => failed,
        };
        self.note_failed(&failed);
        if failed.in_commit || !failed.error.is_answer() {
            return Err(failed);
        }
        // Without the note, which whoever moves it to the log adds.
        let tx = begin(&self.pool).await.map_err(AuditError::from)?;
        commit_waiting(tx, &[late.event], late.took_effect_at).await?;
        Ok(())
    }
}

/// Whether one of `entries` is in the log.
async fn is_in_log(
    tx: &mut WriteTx,
    entries: &[KnownEntry],
    wait: std::time::Duration,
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
