//! Entries of a change that ends access. The change is made whether or not the chain takes
//! them: those it does not take wait in `unwritten_audit`, stored in the same transaction,
//! and [`AuditLog::move_waiting`] adds them later.

use std::sync::Arc;
use std::time::Duration;

use sqlx::PgConnection;

use super::late::late_note;
use super::limits::{STATEMENT_WAIT, limit_statements, within};
use super::{Appended, AuditError, AuditEvent, AuditLog, Ending, NotWritten, join_error};
use crate::requests::{Clock, FAR_FUTURE, WriteTx, begin};

/// Longest one statement on the log may take when nothing depends on the entry. It holds
/// the write lock meanwhile, for which a revocation waits 5 s at most.
pub(super) const ENDING_WAIT: Duration = Duration::from_secs(2);

/// An entry written this many seconds after its change is noted as late.
const LATE_SECS: i64 = 60;

/// Where the entries of a change that ends access go.
#[derive(Clone)]
pub(crate) enum Log {
    /// To the chain, or to wait in the database if it does not take them.
    Chain(AuditLog),
    /// To wait in the database. The chain is not asked.
    Waiting,
}

/// What became of an entry that was tried in a savepoint.
enum Tried {
    Appended(Appended),
    /// The chain did not take it, and the transaction is as it was before.
    Refused(AuditError),
    /// The connection is of no more use, so the database rolls the transaction back.
    Lost(AuditError),
}

/// Store `event`, of a change of `now`, to wait for the log. Returns its row.
pub(super) async fn store_waiting(
    conn: &mut PgConnection,
    event: &AuditEvent,
    now: i64,
) -> Result<i64, AuditError> {
    Ok(sqlx::query_scalar(
        "INSERT INTO unwritten_audit (event, took_effect_at) VALUES ($1, $2) RETURNING id",
    )
    .bind(serde_json::to_string(event)?)
    .bind(now)
    .fetch_one(conn)
    .await?)
}

/// Commit the change `tx` of `now` with `events` waiting for the log, which is not touched.
/// Returns their rows.
///
/// # Errors
/// As for [`AuditLog::commit_ending`].
pub(crate) async fn commit_waiting(
    mut tx: WriteTx,
    events: &[AuditEvent],
    now: i64,
) -> Result<Vec<i64>, AuditError> {
    let mut waiting = Vec::with_capacity(events.len());
    for event in events {
        let stored = within(STATEMENT_WAIT, store_waiting(&mut tx, event, now)).await;
        match stored {
            Ok(id) => waiting.push(id),
            Err(error) => return Err(give_up(tx, error)),
        }
    }
    commit(tx, STATEMENT_WAIT).await?;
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
    within(wait, tx.commit()).await.map_err(|error| {
        if error.is_answer() {
            AuditError::RolledBack(error.to_string())
        } else {
            tracing::error!(%error, "the database did not confirm a commit");
            AuditError::CommitUnknown
        }
    })
}

impl AuditLog {
    /// Longest one statement may take when nothing depends on the entry.
    pub(super) fn ending_wait(&self) -> Duration {
        self.statement_wait().min(ENDING_WAIT)
    }

    /// Append `events` in `tx`, each in a savepoint, and commit the change of `now` that
    /// `tx` made. An entry the chain does not take waits in the database instead, and so do
    /// those after it, unless it was refused for its own length. Returns the rows of those
    /// that wait.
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
            log.end_change(tx, &events, tried, now).await
        })
        .await
        .map_err(join_error)?
    }

    async fn end_change(
        &self,
        mut tx: WriteTx,
        events: &[AuditEvent],
        tried: usize,
        now: i64,
    ) -> Result<Vec<i64>, NotWritten> {
        let mut appended = Vec::with_capacity(events.len());
        let mut waiting = Vec::new();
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
            let stored = within(self.ending_wait(), store_waiting(&mut tx, event, now)).await;
            match stored {
                Ok(id) => waiting.push(id),
                Err(error) if error.is_answer() => return Err(error.into()),
                Err(error) => {
                    return Err(AuditError::RolledBack(give_up(tx, error).to_string()).into());
                }
            }
        }
        if let Err(error) = commit(tx, self.statement_wait()).await {
            return Err(NotWritten {
                in_commit: matches!(error, AuditError::CommitUnknown),
                attempted: appended.first().map(|entry| entry.entry.clone()),
                error,
            });
        }
        if waiting.is_empty() && !appended.is_empty() {
            self.set_unwritable(None);
            self.drain_soon();
        }
        appended.into_iter().for_each(Appended::log);
        Ok(waiting)
    }

    /// Append `event` in `tx`, or leave `tx` as it was.
    async fn try_append(&self, tx: &mut WriteTx, event: &AuditEvent) -> Tried {
        let wait = self.ending_wait();
        let appending = async {
            within(wait, sqlx::raw_sql("SAVEPOINT entry").execute(&mut **tx)).await?;
            within(wait, limit_statements(tx, wait)).await?;
            let appended = self.append_within(tx, event, wait).await?;
            within(wait, limit_statements(tx, Duration::ZERO)).await?;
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

    /// Add `event`, which waits in row `id` since `took_effect_at`, to the log and remove
    /// the row, in one transaction: a crash leaves the entry in one of the two. A note
    /// follows one that is late, as its own time is when it was written. Does nothing if
    /// another process has moved it.
    ///
    /// # Errors
    /// As for [`AuditLog::append`]. After a commit that was not confirmed, the row is gone
    /// if the entry is in the log.
    pub(crate) async fn move_waiting(
        &self,
        id: i64,
        event: AuditEvent,
        took_effect_at: i64,
        clock: Arc<dyn Clock>,
    ) -> Result<(), AuditError> {
        #[cfg(feature = "testkit")]
        self.stall.pass(&event).await;
        let turn = Arc::clone(&self.turn).lock_owned().await;
        let log = self.clone();
        tokio::spawn(async move {
            let _turn = turn;
            let wait = log.ending_wait();
            let mut tx = begin(&log.pool).await?;
            let removed = sqlx::query("DELETE FROM unwritten_audit WHERE id = $1")
                .bind(id)
                .execute(&mut *tx);
            let removed = match within(wait, removed).await {
                Ok(removed) => removed.rows_affected(),
                Err(error) => return Err(give_up(tx, error)),
            };
            if removed == 0 {
                within(wait, tx.rollback()).await?;
                return Ok(());
            }
            let mut events = vec![event];
            // A change made by an unusable clock has no date of its own.
            if took_effect_at >= FAR_FUTURE
                || clock.now().saturating_sub(took_effect_at) >= LATE_SECS
            {
                events.push(late_note(&events[0], took_effect_at)?);
            }
            log.report(log.end(tx, &events, Ending::Commit, wait).await)
        })
        .await
        .map_err(join_error)?
    }
}
