//! A change that ends access does not depend on the audit log: stopping access
//! matters more than recording it.
//!
//! Revoking, denying, cancelling and expiring add their audit entries to the log in the
//! transaction that makes the change (`commit_ending`). An entry that the log does not
//! take is stored in `unwritten_audit` instead, in that same transaction, so it neither
//! stops the change nor is lost. How a claimed release step ended is stored the same way,
//! with what became of the owner's notice about it (`release_outcome`): GitHub was changed
//! by then.
//!
//! The entries that wait are tried again at once, and by every sweep. Each is added to the
//! log and removed from the table in one transaction, so it is there once, whatever stops
//! that. The grants page warns the owner for as long as any is waiting.

use std::sync::Arc;
use std::time::Duration;

use sqlx::{PgConnection, PgPool, Row as _};
use warden_broker_proto::Id;

use super::watchdog::{UnderWay, WatchedLock};
use super::{Clock, RequestError, Requests, WriteTx};
use crate::audit::{
    AuditError, AuditEvent, AuditLog, Keep, Log, NotWritten, commit_waiting, store_waiting,
};
use crate::background::Background;
use crate::json_fault::JsonFault;
use crate::notify::Doorbell;
use crate::store::{self, Deployment};

/// Longest a change waits for its entries to be written.
pub(crate) const WRITE_WAIT: Duration = Duration::from_secs(2);

/// Whether a change that took effect is on record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcome {
    /// Every entry has been written to the audit log.
    Recorded,
    /// Access has stopped, but entries are still waiting for the log.
    Missing,
}

/// Store `events`, of a change of `now` that ends access, to wait for the log. For an operator
/// command, which commits them with the change on `conn` and writes them to the log after
/// that. The transaction on `conn` must hold the write lock.
///
/// # Errors
/// Storage failures.
pub(crate) async fn store_ending(
    conn: &mut PgConnection,
    events: &[AuditEvent],
    now: i64,
) -> Result<StoredEntries, RequestError> {
    let mut ids = Vec::with_capacity(events.len());
    for event in events {
        ids.push(store_waiting(conn, event, now, Keep::Always).await?);
    }
    Ok(StoredEntries(ids))
}

/// The result of trying to write the waiting entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntriesWritten {
    /// Whether the caller's own entries are on record.
    pub outcome: AuditOutcome,
    /// Why the log took no more entries, if it did not. Never holds a secret.
    pub cause: Option<String>,
    /// Why the first entry left waiting on its own account cannot be written, if
    /// there is one: it says nothing of the log, or of the caller's entries. Never
    /// holds a secret.
    pub stuck: Option<String>,
}

/// The audit entries of one change that wait in the database, because the log did not take
/// them. None if it took them all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoredEntries(Vec<i64>);

impl StoredEntries {
    /// Whether the log took them all, so that none waits.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The entries of several changes, as one.
    pub(super) fn all(changes: impl IntoIterator<Item = Self>) -> Self {
        Self(changes.into_iter().flat_map(|entries| entries.0).collect())
    }

    /// Those still waiting that say `grant_id` was revoked, or ended because it was unused.
    ///
    /// # Errors
    /// Storage failures.
    pub(super) async fn of_revoked_grant(
        pool: &PgPool,
        grant_id: &Id,
    ) -> Result<Self, sqlx::Error> {
        let ids = sqlx::query_scalar(
            "SELECT id FROM unwritten_audit WHERE CASE WHEN json_valid(event) \
                         THEN event::jsonb ->> 'type' IN ('grant_revoked', 'github_grant_unused_ended') \
                         AND event::jsonb ->> 'grant_id' = $1 ELSE false END",
        )
        .bind(grant_id.as_str())
        .fetch_all(pool)
        .await?;
        Ok(Self(ids))
    }

    /// Whether any is still waiting.
    async fn are_waiting(&self, pool: &PgPool) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM unwritten_audit \
                             WHERE id IN (SELECT value::bigint FROM json_each($1)))",
        )
        .bind(serde_json::json!(self.0).to_string())
        .fetch_one(pool)
        .await
    }

    /// Whether these are on record.
    async fn outcome(&self, pool: &PgPool) -> AuditOutcome {
        if self.0.is_empty() {
            return AuditOutcome::Recorded;
        }
        match self.are_waiting(pool).await {
            Ok(false) => AuditOutcome::Recorded,
            Ok(true) => AuditOutcome::Missing,
            Err(e) => {
                tracing::error!(error = %e, "could not read which audit entries are waiting");
                AuditOutcome::Missing
            }
        }
    }
}

/// Add `events` to `log` in `tx` and commit the change of `now` that `tx` made, which ends
/// access. An entry that the chain does not take waits in the database, and the change is
/// made all the same. Returns which entries wait.
///
/// Dropping the returned future does not interrupt the commit once it has begun. Call this
/// in [`end_access`].
///
/// # Errors
/// Storage failures, which mean the change did not happen, except
/// [`AuditError::CommitUnknown`]: it is not known whether it did.
pub(crate) async fn commit_ending(
    log: &Log,
    tx: WriteTx,
    events: Vec<AuditEvent>,
    now: i64,
) -> Result<StoredEntries, RequestError> {
    let ended = try_commit_ending(log, tx, events, now).await;
    ended.map_err(|failed| failed.error.into())
}

/// [`commit_ending`], whose error also says what the first entry is in the log if a commit
/// that was not confirmed was made after all.
///
/// # Errors
/// Those of [`commit_ending`].
pub(super) async fn try_commit_ending(
    log: &Log,
    tx: WriteTx,
    events: Vec<AuditEvent>,
    now: i64,
) -> Result<StoredEntries, NotWritten> {
    commit_kept(log, tx, events, now, Keep::Always).await
}

/// [`commit_ending`] for a change that only keeps a refusal for History, with its entry
/// `event`. It gives nothing and ends no access, so its entry counts towards those of which
/// a limited number waits.
///
/// # Errors
/// Those of [`commit_ending`].
pub(super) async fn commit_refusal(
    log: &Log,
    tx: WriteTx,
    event: AuditEvent,
    now: i64,
) -> Result<StoredEntries, RequestError> {
    let committed = commit_kept(log, tx, vec![event.clone()], now, Keep::UpToLimit).await;
    let entries = committed.map_err(|failed| failed.error)?;
    if !entries.0.is_empty() {
        crate::audit::log_waiting(&event, now);
    }
    Ok(entries)
}

async fn commit_kept(
    log: &Log,
    tx: WriteTx,
    events: Vec<AuditEvent>,
    now: i64,
    keep: Keep,
) -> Result<StoredEntries, NotWritten> {
    let waiting = match log {
        Log::Chain(audit) => audit.commit_ending(tx, events, now, keep).await?,
        Log::Waiting => commit_waiting(None, tx, &events, now, keep).await?,
        Log::WaitingHere(audit) => commit_waiting(Some(audit), tx, &events, now, keep).await?,
    };
    Ok(StoredEntries(waiting))
}

/// Do `change`, which makes one change that ends access and ends with [`commit_ending`]. If
/// it was rolled back because the database stopped answering while the log was written, do
/// it once more without the log. After a commit that was not confirmed it is not repeated.
///
/// # Errors
/// Those of `change`.
pub(crate) async fn end_access<T, F>(
    audit: &AuditLog,
    change: impl Fn(Log) -> F,
) -> Result<T, RequestError>
where
    F: Future<Output = Result<T, RequestError>>,
{
    match change(Log::Chain(audit.clone())).await {
        Err(RequestError::Audit(AuditError::RolledBack(why))) => {
            tracing::error!(cause = why, "ending access again, without the audit log");
            change(Log::WaitingHere(audit.clone())).await
        }
        done => done,
    }
}

/// The audit entries still waiting for the log, oldest first. For one that this
/// version cannot read back, an `error` event says so in its place.
///
/// # Errors
/// Storage failures.
pub async fn unwritten_entries(pool: &PgPool) -> Result<Vec<AuditEvent>, RequestError> {
    let rows = sqlx::query("SELECT id, event FROM unwritten_audit ORDER BY id")
        .fetch_all(pool)
        .await?;
    let mut entries = Vec::with_capacity(rows.len());
    for row in &rows {
        let entry = read_back(row.try_get("id")?, row.try_get("event")?);
        entries.push(entry.unwrap_or_else(|message| AuditEvent::Error {
            context: "audit".to_owned(),
            message,
        }));
    }
    Ok(entries)
}

/// The entry stored as `event` in row `id`, or why it cannot be read back.
fn read_back(id: i64, event: &str) -> Result<AuditEvent, String> {
    serde_json::from_str(event).map_err(|e| {
        let fault = JsonFault::from(&e);
        format!("waiting entry {id} cannot be read back by this version: {fault}")
    })
}

/// How many audit entries are waiting in the database of `db`, read without
/// changing it. A database from before this table has none.
///
/// # Errors
/// Why the database could not be read.
pub async fn count_waiting_read_only(db: &Deployment) -> Result<i64, String> {
    let pool = match store::open_read_only(db).await {
        Ok(pool) => pool,
        // Nothing waits in a database that is not there.
        Err(e) if store::is_missing(&e) => return Ok(0),
        Err(e) => return Err(e.to_string()),
    };
    let count = match store::has_table(&pool, "unwritten_audit").await {
        Ok(true) => sqlx::query_scalar("SELECT COUNT(*) FROM unwritten_audit")
            .fetch_one(&pool)
            .await
            .map_err(|e| e.to_string()),
        Ok(false) => Ok(0),
        Err(e) => Err(e.to_string()),
    };
    pool.close().await;
    count
}

/// Move the waiting entries to the log, in order.
///
/// An entry that cannot be written whatever the state of the log stays, so that it is
/// reported, and those after it are written: this returns why the first such entry cannot
/// be. Any other failure is the log's, and ends the pass.
async fn write_waiting(
    pool: &PgPool,
    audit: &AuditLog,
    clock: &Arc<dyn Clock>,
    writing: &UnderWay,
) -> Result<Option<String>, RequestError> {
    let mut left = None;
    let mut last_read = 0_i64;
    loop {
        // A log that takes nothing ends the pass at the first entry, so it must not have read
        // all of them. Going on after the last one read passes those that stay.
        let rows = sqlx::query(
            "SELECT id, event, took_effect_at FROM unwritten_audit WHERE id > $1 \
             ORDER BY id LIMIT $2",
        )
        .bind(last_read)
        .bind(READ_AT_ONCE)
        .fetch_all(pool)
        .await?;
        if rows.is_empty() {
            return Ok(left);
        }
        for row in &rows {
            let id: i64 = row.try_get("id")?;
            last_read = id;
            let took_effect_at: i64 = row.try_get("took_effect_at")?;
            let event = match read_back(id, row.try_get("event")?) {
                Ok(event) => event,
                Err(why) => {
                    left.get_or_insert(why);
                    continue;
                }
            };
            // An unusable clock can date no entry.
            clock.usable_now().ok_or(AuditError::Clock)?;
            let turn = writing.wait_for(audit.turn_for(&event)).await;
            let moved = audit.move_waiting(turn, id, event, took_effect_at, Arc::clone(clock));
            match moved.await {
                Ok(()) => {}
                Err(e @ AuditError::EntryTooLarge { .. }) => {
                    left.get_or_insert_with(|| format!("waiting entry {id}: {e}"));
                }
                Err(e) => return Err(e.into()),
            }
            writing.moved();
        }
    }
}

/// How many waiting entries are in memory at once.
const READ_AT_ONCE: i64 = 100;

/// The tasks of a process that write waiting entries.
struct Writers {
    /// Keeps two of them from queueing up behind a log that has stalled.
    gate: WatchedLock,
    /// Where they run. A broker that stops waits for these.
    tasks: Background,
}

impl Default for Writers {
    fn default() -> Self {
        Self {
            gate: entry_writer(),
            tasks: Background::default(),
        }
    }
}

/// The lock that is held while writing the waiting entries.
pub(super) fn entry_writer() -> WatchedLock {
    WatchedLock::new("writing the audit entries that wait")
}

/// Write the waiting entries, `own` among them, waiting for that at most `wait`
/// ([`WRITE_WAIT`] outside tests), and say whether `own` are on record. A log that has
/// stalled finishes on its own task whenever it can.
async fn write_bounded(
    pool: &PgPool,
    audit: &Arc<AuditLog>,
    writers: &Writers,
    own: &StoredEntries,
    clock: &Arc<dyn Clock>,
    wait: Duration,
) -> EntriesWritten {
    let task = {
        let (pool, audit, gate) = (pool.clone(), Arc::clone(audit), writers.gate.clone());
        let clock = Arc::clone(clock);
        writers.tasks.spawn(async move {
            let writing = gate.lock().await;
            write_waiting(&pool, &audit, &clock, &writing.work).await
        })
    };
    let (cause, stuck) = match tokio::time::timeout(wait, task).await {
        Ok(Ok(Ok(stuck))) => (None, stuck),
        Ok(Ok(Err(e))) => (Some(e.to_string()), None),
        Ok(Err(e)) => (Some(e.to_string()), None),
        Err(_) => (
            Some(format!("the audit log did not answer within {wait:?}")),
            None,
        ),
    };
    let outcome = own.outcome(pool).await;
    EntriesWritten {
        outcome,
        cause,
        stuck,
    }
}

/// Write the waiting entries, `own` among them, from a process with no running
/// [`Requests`], such as `warden-server agent revoke`. Returns within a few seconds
/// even if the log has stalled; the caller reports what is left.
pub async fn write_entries(
    pool: &PgPool,
    audit: &Arc<AuditLog>,
    own: &StoredEntries,
    clock: &Arc<dyn Clock>,
) -> EntriesWritten {
    write_bounded(pool, audit, &Writers::default(), own, clock, WRITE_WAIT).await
}

/// [`write_entries`], waiting at most `wait` instead of 2 s, so that a
/// test of a stalled log does not wait out the real limit. It gives up the same
/// way. Only the `testkit` feature builds it, so no configuration reaches it.
#[cfg(feature = "testkit")]
pub async fn write_entries_within(
    pool: &PgPool,
    audit: &Arc<AuditLog>,
    own: &StoredEntries,
    clock: &Arc<dyn Clock>,
    wait: Duration,
) -> EntriesWritten {
    write_bounded(pool, audit, &Writers::default(), own, clock, wait).await
}

impl Requests {
    /// Make each change from now on wait at most `wait` for its entries to be
    /// written, instead of 2 s, so that a test of a stalled log does
    /// not wait out the real limit. It gives up the same way. Only the `testkit`
    /// feature builds it, so no configuration reaches it.
    #[cfg(feature = "testkit")]
    pub async fn set_audit_write_wait(&self, wait: Duration) {
        *self.write_wait.write().await = wait;
    }

    /// Longest a change waits for its entries to be written: [`WRITE_WAIT`], unless a test
    /// has set another.
    pub(super) async fn write_wait(&self) -> Duration {
        *self.write_wait.read().await
    }

    /// Whether `entries`, which were to be written, are on record.
    pub(crate) async fn outcome_of(&self, entries: &StoredEntries) -> AuditOutcome {
        entries.outcome(&self.pool).await
    }

    /// Write the waiting entries, report loudly if any must stay waiting, and say
    /// whether `own`, those of the caller's change, are on record.
    pub(crate) async fn settle_entries(&self, own: &StoredEntries) -> AuditOutcome {
        if own.0.is_empty() {
            return AuditOutcome::Recorded;
        }
        self.write_waiting_entries(own).await
    }

    /// Write the waiting entries, and say whether `own` are on record.
    async fn write_waiting_entries(&self, own: &StoredEntries) -> AuditOutcome {
        let written = write_bounded(
            &self.pool,
            &self.audit,
            &Writers {
                gate: self.entry_writer.clone(),
                tasks: self.background.clone(),
            },
            own,
            &self.clock,
            self.write_wait().await,
        )
        .await;
        if let Some(stuck) = &written.stuck {
            tracing::error!(
                cause = stuck,
                "a waiting audit entry cannot be written, whatever the state of the log"
            );
        }
        if written.cause.is_some() || written.outcome == AuditOutcome::Missing {
            // Only how many: every sweep comes here, and each entry is in this log already.
            let waiting = self.unwritten_entry_count().await;
            let waiting = waiting.map_or_else(|e| e.to_string(), |count| count.to_string());
            tracing::error!(
                cause = written.cause.as_deref().unwrap_or("none reported"),
                %waiting,
                "what the waiting entries say took effect, but they are not in the audit log yet"
            );
        }
        written.outcome
    }

    /// Record how a proxied call that was stopped ended. Access is gone already, so
    /// as for the change that ended it, the log cannot hold this up: after 2 s it goes on by
    /// itself. See [`AuditLog::append_late`] for an entry that the log does not take.
    pub async fn record_stopped_call(&self, event: AuditEvent) {
        let recording = self.audit.record_ended(event, None, Keep::UpToLimit);
        if tokio::time::timeout(self.write_wait().await, recording)
            .await
            .is_err()
        {
            tracing::error!("the end of a stopped call is not on record yet");
        }
    }

    /// Try again to write the entries still waiting, unless a write is under way.
    /// The sweep calls this, so an entry is written soon after the log recovers,
    /// and soon after a start if a crash left some behind.
    pub async fn flush_waiting_entries(&self) {
        let is_writing = self.entry_writer.try_lock().is_err();
        if !is_writing {
            self.write_waiting_entries(&StoredEntries::default()).await;
            // After that, as one that was just written waits no more.
            if let Err(e) = self.audit.log_new_waiting().await {
                tracing::error!(error = %e, "could not read which audit entries are waiting");
            }
        }
    }

    /// How many audit entries are waiting for the log; the grants page warns the
    /// owner while there are any.
    ///
    /// # Errors
    /// Storage failures.
    pub async fn unwritten_entry_count(&self) -> Result<i64, RequestError> {
        Ok(sqlx::query_scalar("SELECT COUNT(*) FROM unwritten_audit")
            .fetch_one(&self.pool)
            .await?)
    }

    /// Tell the owner that `what` took effect without its audit entries, in the
    /// background: a revocation need not wait for a notifier, and the agent that
    /// revoked its own grant may be the only one to know of it otherwise.
    pub(super) fn tell_owner_unaudited(&self, what: String) {
        let this = self.clone();
        self.background.spawn(async move {
            let mut url = this.public_url.clone();
            if let Ok(mut path) = url.path_segments_mut() {
                path.pop_if_empty().push("grants");
            }
            let bell = Doorbell {
                title: "warden: revoked, but the audit log failed".to_owned(),
                message: format!(
                    "{what} took effect, but is not in the audit log yet. Check the server's log \
                     and the database that holds the audit log."
                ),
                url,
            };
            if let Err(e) = this.notifier.ring(&bell).await {
                tracing::error!(error = %e, "could not tell the owner of an unaudited revocation");
            }
        });
    }
}

#[cfg(test)]
mod tests;
