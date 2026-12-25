//! A change that ends access does not wait for the audit log: stopping access
//! matters more than recording it.
//!
//! Revoking, denying, cancelling and expiring store their audit entries in
//! `unwritten_audit`, in the transaction that makes the change. The end of a
//! proxied call stopped because its grant ended is stored there too, and so is how a
//! claimed release step ended, with what became of the owner's notice about it
//! (`release_outcome`): GitHub was changed by then. The entries
//! are then written to the log and removed from that table. So the log cannot delay
//! the change, and an entry it could not take is not lost: it waits in the
//! database, and every sweep tries again. The grants page warns the owner for as
//! long as any is waiting. A writer claims a row before writing it, so two
//! processes do not both write it; a crash after an entry is written and before it
//! is removed writes it twice, which overstates nothing.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use sqlx::{PgPool, Postgres, Row as _, Transaction};
use tokio::sync::Mutex;
use warden_broker_proto::Id;

use super::{Clock, FAR_FUTURE, RequestError, Requests};
use crate::audit::{AuditError, AuditEvent, AuditLog};
use crate::background::Background;
use crate::json_fault::JsonFault;
use crate::notify::Doorbell;
use crate::store;

/// Longest a change waits for its entries to be written.
pub(crate) const WRITE_WAIT: Duration = Duration::from_secs(2);

/// An entry written this many seconds after its change is noted as late.
const LATE_SECS: i64 = 60;

/// How long a claim on an entry lasts: after this its writer is taken to be gone.
const CLAIM_SECS: i64 = 300;

/// Whether a change that took effect is on record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcome {
    /// Every entry has been written to the audit log, or another process has
    /// claimed it to do so.
    Recorded,
    /// Access has stopped, but entries are still waiting for the log.
    Missing,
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

/// The audit entries one change stored in the database, to be written to the log.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoredEntries(Vec<i64>);

impl StoredEntries {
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

    /// Whether any is still waiting. One that another writer has claimed is that
    /// writer's to report, unless `with_claimed`: after a write that failed or did
    /// not finish, the claim may be its own.
    async fn are_waiting(&self, pool: &PgPool, with_claimed: bool) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM unwritten_audit \
                         WHERE id IN (SELECT value::bigint FROM json_each($1)) AND ($2 OR claim IS NULL))",
        )
        .bind(serde_json::json!(self.0).to_string())
        .bind(with_claimed)
        .fetch_one(pool)
        .await
    }

    /// Whether these are on record, with `with_claimed` as in [`Self::are_waiting`].
    async fn outcome(&self, pool: &PgPool, with_claimed: bool) -> AuditOutcome {
        match self.are_waiting(pool, with_claimed).await {
            Ok(false) => AuditOutcome::Recorded,
            Ok(true) => AuditOutcome::Missing,
            Err(e) => {
                tracing::error!(error = %e, "could not read which audit entries are waiting");
                AuditOutcome::Missing
            }
        }
    }
}

/// Store `events` and commit the change `tx` of `now`. This never touches the
/// audit log, so nothing about the log can delay or stop it. Returns which entries
/// they are.
///
/// # Errors
/// Storage failures, which mean the change did not happen.
pub(crate) async fn commit_with_entries(
    mut tx: Transaction<'static, Postgres>,
    events: Vec<AuditEvent>,
    now: i64,
) -> Result<StoredEntries, RequestError> {
    let mut ids = Vec::with_capacity(events.len());
    for event in events {
        let stored = sqlx::query_scalar(
            "INSERT INTO unwritten_audit (event, took_effect_at) VALUES ($1, $2) RETURNING id",
        )
        .bind(serde_json::to_string(&event)?)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
        ids.push(stored);
    }
    tx.commit().await?;
    Ok(StoredEntries(ids))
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

/// How many audit entries are waiting in the database file `db`, read without
/// changing it. A database from before this table has none.
///
/// # Errors
/// Why the database could not be read.
pub async fn count_waiting_read_only(db: &Path) -> Result<i64, String> {
    let pool = store::open_read_only(db).await.map_err(|e| e.to_string())?;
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

/// Write the waiting entries in order, each claimed first and removed once it is
/// in the log and known to be. The time is read after each write, which may take
/// long.
///
/// An entry that cannot be written whatever the state of the log is left waiting,
/// so that it stays reported, and those after it are written: this returns why the
/// first such entry cannot be. Any other failure is the log's, and ends the pass.
async fn write_waiting(
    pool: &PgPool,
    audit: &AuditLog,
    clock: &dyn Clock,
) -> Result<Option<String>, RequestError> {
    let claim = Id::random();
    let mut left = None;
    let rows = sqlx::query("SELECT id, event, took_effect_at FROM unwritten_audit ORDER BY id")
        .fetch_all(pool)
        .await?;
    for row in &rows {
        let id: i64 = row.try_get("id")?;
        let took_effect_at: i64 = row.try_get("took_effect_at")?;
        let event = match read_back(id, row.try_get("event")?) {
            Ok(event) => event,
            Err(why) => {
                left.get_or_insert(why);
                continue;
            }
        };
        // An unusable clock can date neither the entry nor a claim on it.
        let now = clock.usable_now().ok_or(AuditError::Clock)?;
        let claimed = sqlx::query(
            "UPDATE unwritten_audit SET claim = $1, claimed_at = $2 \
                         WHERE id = $3 AND (claim IS NULL OR claimed_at <= $4 OR claimed_at > $2)",
        )
        .bind(claim.as_str())
        .bind(now)
        .bind(id)
        .bind(now.saturating_sub(CLAIM_SECS))
        .execute(pool)
        .await?;
        if claimed.rows_affected() == 0 {
            continue;
        }
        if let Err(e) = write_one(audit, event, took_effect_at, clock).await {
            sqlx::query("UPDATE unwritten_audit SET claim = NULL WHERE id = $1")
                .bind(id)
                .execute(pool)
                .await?;
            if let AuditError::EntryTooLarge { .. } = e {
                left.get_or_insert_with(|| format!("waiting entry {id}: {e}"));
                continue;
            }
            return Err(e.into());
        }
        sqlx::query("DELETE FROM unwritten_audit WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await?;
    }
    Ok(left)
}

/// Longest entry quoted whole in the note that it is late. Real entries are far
/// shorter. Quoting at most doubles one, so the note always fits in the log: if it
/// did not, every sweep would write its entry again.
const MAX_QUOTED_BYTES: usize = 64 * 1024;

/// Write `event`, followed by a note when it is late: its own time is when it was
/// written, not when the change took effect. The note holds the entry, or the
/// length and SHA-256 of one over [`MAX_QUOTED_BYTES`], as another writer's entry
/// can come between the two. The caller then deletes the entry, so the database must
/// know by then that the log has to hold it.
async fn write_one(
    audit: &AuditLog,
    event: AuditEvent,
    took_effect_at: i64,
    clock: &dyn Clock,
) -> Result<(), AuditError> {
    let mut written = serde_json::to_string(&event)?;
    audit.append_known(event).await?;
    // A change made by an unusable clock has no date of its own.
    let when = if took_effect_at >= FAR_FUTURE {
        Some("while the server's clock was wrong".to_owned())
    } else if clock.now().saturating_sub(took_effect_at) >= LATE_SECS {
        Some(format!("at {took_effect_at}"))
    } else {
        None
    };
    if let Some(when) = when {
        if written.len() > MAX_QUOTED_BYTES {
            let digest = super::sha256_hex(&written);
            written = format!("{} bytes, sha256 {digest}", written.len());
        }
        let note = AuditEvent::Error {
            context: "audit".to_owned(),
            message: format!("this entry was written late, it took effect {when}: {written}"),
        };
        audit.append_known(note).await?;
    }
    Ok(())
}

/// The tasks of a process that write waiting entries.
#[derive(Default)]
struct Writers {
    /// Keeps two of them from queueing up behind a log that has stalled.
    gate: Arc<Mutex<()>>,
    /// Where they run. A broker that stops waits for these: if one is cut after it wrote an
    /// entry and before it removed the row, the next start writes the entry again.
    tasks: Background,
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
        let (pool, audit, gate) = (pool.clone(), Arc::clone(audit), Arc::clone(&writers.gate));
        let clock = Arc::clone(clock);
        writers.tasks.spawn(async move {
            let _writing = gate.lock_owned().await;
            write_waiting(&pool, &audit, clock.as_ref()).await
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
    let outcome = own.outcome(pool, cause.is_some()).await;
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
    pub(super) async fn outcome_of(&self, entries: &StoredEntries) -> AuditOutcome {
        entries.outcome(&self.pool, true).await
    }

    /// Write the waiting entries, report loudly if any must stay waiting, and say
    /// whether `own`, those of the caller's change, are on record.
    pub(crate) async fn settle_entries(&self, own: &StoredEntries) -> AuditOutcome {
        let written = write_bounded(
            &self.pool,
            &self.audit,
            &Writers {
                gate: Arc::clone(&self.entry_writer),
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
            let waiting = unwritten_entries(&self.pool).await;
            tracing::error!(
                cause = written.cause.as_deref().unwrap_or("none reported"),
                ?waiting,
                "what these entries say took effect, but they are not in the audit log yet"
            );
        }
        written.outcome
    }

    /// Record how a proxied call that was stopped ended. Access is gone already, so
    /// as for the change that ended it, the log cannot hold this up: the entry
    /// waits in the database if the log does not take it within 2 s. A
    /// call stopped because the database cannot be read may find it still cannot
    /// store the entry, and then goes straight to the log. The entry is lost only if
    /// both fail, which is logged.
    pub async fn record_stopped_call(&self, event: AuditEvent) {
        let stored = async {
            let row = serde_json::to_string(&event)?;
            let query =
                "INSERT INTO unwritten_audit (event, took_effect_at) VALUES ($1, $2) RETURNING id";
            let stored = sqlx::query_scalar(query)
                .bind(row)
                .bind(self.clock.now())
                .fetch_one(&self.pool)
                .await?;
            Ok::<_, RequestError>(StoredEntries(vec![stored]))
        };
        match stored.await {
            Ok(own) => {
                self.settle_entries(&own).await;
            }
            Err(e) => {
                tracing::error!(error = %e, "could not store the end of a stopped call; writing it to the log");
                if let Err(e) = self.audit.append(event.clone()).await {
                    tracing::error!(error = %e, ?event, "the end of a stopped call is not on record");
                }
            }
        }
    }

    /// Try again to write the entries still waiting, unless a write is under way.
    /// The sweep calls this, so an entry is written soon after the log recovers,
    /// and soon after a start if a crash left some behind.
    pub async fn flush_waiting_entries(&self) {
        let is_writing = self.entry_writer.try_lock().is_err();
        if !is_writing {
            self.settle_entries(&StoredEntries::default()).await;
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
                     and the disk that holds the audit log."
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
