//! Entries of a change that ends access. The change is made whether or not the chain takes
//! them: those it does not take wait in `unwritten_audit`, stored in the same transaction,
//! and [`AuditLog::move_waiting`] adds them later.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::OwnedMutexGuard;

use super::late::late_note;
use super::limits::{STATEMENT_WAIT, limit_statements, within};
use super::waiting::{Keep, log_waiting, remove, store_waiting};
use super::{Appended, AuditError, AuditEvent, AuditLog, Ending, NotWritten, broke_off};
use crate::requests::{Clock, CommitError, FAR_FUTURE, HOLD_WAIT, WriteTx, begin};

/// An entry written this many seconds after its change is noted as late.
const LATE_SECS: i64 = 60;

/// Where the entries of a change that ends access go.
#[derive(Clone)]
pub(crate) enum Log {
    /// To the chain, or to wait in the database if it does not take them.
    Chain(AuditLog),
    /// To wait in the database. The chain is not asked. For a command.
    Waiting,
    /// As [`Log::Waiting`], for the server that has this handle: its sweeps log what others
    /// stored.
    WaitingHere(AuditLog),
}

/// What became of an entry that was tried in a savepoint.
enum Tried {
    Appended(Appended),
    /// The chain did not take it, and the transaction is as it was before.
    Refused(AuditError),
    /// The connection is of no more use, so the database rolls the transaction back.
    Lost(AuditError),
}

/// Commit the change `tx` of `now` with `events` waiting for the log, which is not touched.
/// Returns their rows. The server's log gets the entries as after
/// [`AuditLog::commit_ending`], and `server`, if this is one, takes note of that.
///
/// # Errors
/// As for [`AuditLog::commit_ending`].
pub(crate) async fn commit_waiting(
    server: Option<&AuditLog>,
    mut tx: WriteTx,
    events: &[AuditEvent],
    now: i64,
    keep: Keep,
) -> Result<Vec<i64>, AuditError> {
    let logged = server.map(AuditLog::logged);
    let mut waiting = Vec::with_capacity(events.len());
    for event in events {
        let stored = within(HOLD_WAIT, store_waiting(&mut tx, event, now, keep)).await;
        match stored {
            Ok(id) => {
                waiting.push(id);
                if let Some(logged) = logged {
                    logged.add(id);
                }
            }
            Err(error) => return Err(give_up(tx, error)),
        }
    }
    if let Err(error) = commit(tx, STATEMENT_WAIT).await {
        if let Some(logged) = logged {
            logged.forget(&waiting);
        }
        return Err(error);
    }
    if keep == Keep::Always {
        for event in events {
            log_waiting(event, now);
        }
    }
    Ok(waiting)
}

/// End `tx` after `error`. A connection that did not answer can only be closed.
pub(super) fn give_up(tx: WriteTx, error: AuditError) -> AuditError {
    if !error.is_answer() {
        tx.close();
    }
    error
}

/// Commit `tx`. [`AuditError::RolledBack`] if it is certain that nothing was committed.
async fn commit(tx: WriteTx, wait: Duration) -> Result<(), AuditError> {
    tx.commit_within(wait).await.map_err(|error| match error {
        CommitError::Refused(_) => AuditError::RolledBack(error.to_string()),
        CommitError::Unknown => AuditError::CommitUnknown,
    })
}

impl AuditLog {
    /// Append `events` in `tx`, each in a savepoint, and commit the change of `now` that
    /// `tx` made. An entry the chain does not take waits in the database instead, and so do
    /// those after it, unless it was refused for its own length. Returns the rows of those
    /// that wait. The server's log gets those of [`Keep::Always`], and the caller gives it
    /// the others.
    ///
    /// Dropping the returned future does not interrupt this once it has begun.
    ///
    /// # Errors
    /// The change was not made, except after [`AuditError::CommitUnknown`], when it is not
    /// known. After [`AuditError::RolledBack`] it is worth making again with its entries
    /// waiting ([`Log::Waiting`]).
    pub(crate) async fn commit_ending(
        &self,
        tx: WriteTx,
        events: Vec<AuditEvent>,
        now: i64,
        keep: Keep,
    ) -> Result<Vec<i64>, NotWritten> {
        // Never waits: a check of the log can be waiting for a change that hangs.
        let under_way = Arc::clone(&self.changes).try_read_owned().ok();
        // A test that holds an entry stands for a log that did not answer in time.
        #[cfg(feature = "testkit")]
        let tried = events
            .iter()
            .position(|event| self.stall.on(event).is_some())
            .unwrap_or(events.len());
        #[cfg(not(feature = "testkit"))]
        let tried = events.len();
        let log = self.clone();
        tokio::spawn(async move {
            let _under_way = under_way;
            log.end_change(tx, &events, tried, now, keep).await
        })
        .await
        .map_err(broke_off)?
    }

    async fn end_change(
        &self,
        mut tx: WriteTx,
        events: &[AuditEvent],
        tried: usize,
        now: i64,
        keep: Keep,
    ) -> Result<Vec<i64>, NotWritten> {
        let mut appended = Vec::with_capacity(events.len());
        let mut waiting = Vec::new();
        let mut left = Vec::new();
        let mut is_taking = true;
        for (index, event) in events.iter().enumerate() {
            if is_taking && index < tried {
                match self.try_append(&mut tx, event).await {
                    Tried::Appended(entry) => {
                        appended.push(entry);
                        continue;
                    }
                    Tried::Lost(error) => {
                        tx.close();
                        let why = error.to_string();
                        self.note_failed(&error.into());
                        return Err(AuditError::RolledBack(why).into());
                    }
                    Tried::Refused(error) => {
                        tracing::error!(target: "audit", %error, "the audit log did not take an entry, which waits in the database");
                        is_taking = matches!(error, AuditError::EntryTooLarge { .. });
                        self.note_failed(&error.into());
                    }
                }
            }
            let storing = store_waiting(&mut tx, event, now, keep);
            match within(self.append_wait(), storing).await {
                Ok(id) => {
                    self.logged.add(id);
                    waiting.push(id);
                    left.push(event);
                }
                Err(error) if error.is_answer() => return Err(error.into()),
                Err(error) => {
                    return Err(AuditError::RolledBack(give_up(tx, error).to_string()).into());
                }
            }
        }
        if let Err(error) = commit(tx, self.statement_wait()).await {
            self.logged.forget(&waiting);
            return Err(NotWritten {
                in_commit: true,
                attempted: appended.first().map(|entry| entry.entry.clone()),
                error,
            });
        }
        if waiting.is_empty() && !appended.is_empty() {
            self.set_unwritable(None);
            self.drain_soon();
        }
        appended.into_iter().for_each(Appended::log);
        if keep == Keep::Always {
            for event in left {
                log_waiting(event, now);
            }
        }
        Ok(waiting)
    }

    /// Whether [`AuditLog::try_append`] appended `event`.
    #[cfg(test)]
    pub(super) async fn is_appended(&self, tx: &mut WriteTx, event: &AuditEvent) -> bool {
        matches!(self.try_append(tx, event).await, Tried::Appended(_))
    }

    /// Append `event` in `tx`, or leave `tx` as it was. The limits that [`begin`] set are in
    /// force again after this.
    async fn try_append(&self, tx: &mut WriteTx, event: &AuditEvent) -> Tried {
        let wait = self.append_wait();
        let appending = async {
            within(wait, sqlx::raw_sql("SAVEPOINT entry").execute(&mut **tx)).await?;
            within(wait, limit_statements(tx, wait)).await?;
            let appended = self.append_within(tx, event, wait).await?;
            within(wait, limit_statements(tx, HOLD_WAIT)).await?;
            within(
                wait,
                sqlx::raw_sql("RELEASE SAVEPOINT entry").execute(&mut **tx),
            )
            .await?;
            Ok::<_, AuditError>(appended)
        };
        let error = match appending.await {
            Ok(appended) => return Tried::Appended(appended),
            Err(error) => error,
        };
        if !error.is_answer() {
            return Tried::Lost(error);
        }
        // This also takes back the limit on statements.
        let undo = sqlx::raw_sql("ROLLBACK TO SAVEPOINT entry").execute(&mut **tx);
        match within(wait, undo).await {
            Ok(_) => Tried::Refused(error),
            Err(undo) => Tried::Lost(undo),
        }
    }

    /// Wait until every append before this one is over, to write `event`. Each of those has
    /// limits, but not how many there are.
    pub(crate) async fn turn_for(&self, event: &AuditEvent) -> OwnedMutexGuard<()> {
        #[cfg(feature = "testkit")]
        self.stall.pass(event).await;
        #[cfg(not(feature = "testkit"))]
        let _ = event;
        Arc::clone(&self.turn).lock_owned().await
    }

    /// Add `event`, which waits in row `id` since `took_effect_at`, to the log and remove
    /// the row, in one transaction: a crash leaves the entry in one of the two. A note
    /// follows one that is late, as its own time is when it was written. Does nothing if
    /// another process has moved it. `turn` is from [`AuditLog::turn_for`].
    ///
    /// # Errors
    /// As for [`AuditLog::append`]. After a commit that was not confirmed, the row is gone
    /// if the entry is in the log.
    pub(crate) async fn move_waiting(
        &self,
        turn: OwnedMutexGuard<()>,
        id: i64,
        event: AuditEvent,
        took_effect_at: i64,
        clock: Arc<dyn Clock>,
    ) -> Result<(), AuditError> {
        let log = self.clone();
        tokio::spawn(async move {
            let _turn = turn;
            let wait = log.append_wait();
            let mut tx = begin(&log.pool).await?;
            let removed = match within(wait, remove(&mut tx, id)).await {
                Ok(removed) => removed,
                Err(error) => return Err(give_up(tx, error)),
            };
            let Some(summary) = removed else {
                within(wait, tx.rollback()).await?;
                return Ok(());
            };
            let mut events = vec![summary.unwrap_or(event)];
            // A change made by an unusable clock has no date of its own.
            if took_effect_at >= FAR_FUTURE
                || clock.now().saturating_sub(took_effect_at) >= LATE_SECS
            {
                events.push(late_note(&events[0], took_effect_at)?);
            }
            log.report(log.end(tx, &events, Ending::Commit(wait), wait).await)
        })
        .await
        .map_err(broke_off)?
    }
}
