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

use sqlx::{Row as _, Sqlite, SqlitePool, Transaction};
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

    /// Those still waiting that say `grant_id` was revoked.
    ///
    /// # Errors
    /// Storage failures.
    pub(super) async fn of_revoked_grant(
        pool: &SqlitePool,
        grant_id: &Id,
    ) -> Result<Self, sqlx::Error> {
        let ids = sqlx::query_scalar(
            "SELECT id FROM unwritten_audit WHERE CASE WHEN json_valid(event) \
             THEN event ->> '$.type' = 'grant_revoked' AND event ->> '$.grant_id' = ? \
             ELSE 0 END",
        )
        .bind(grant_id.as_str())
        .fetch_all(pool)
        .await?;
        Ok(Self(ids))
    }

    /// Whether any is still waiting. One that another writer has claimed is that
    /// writer's to report, unless `with_claimed`: after a write that failed or did
    /// not finish, the claim may be its own.
    async fn are_waiting(
        &self,
        pool: &SqlitePool,
        with_claimed: bool,
    ) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM unwritten_audit \
             WHERE id IN (SELECT value FROM json_each(?1)) AND (?2 OR claim IS NULL))",
        )
        .bind(serde_json::json!(self.0).to_string())
        .bind(with_claimed)
        .fetch_one(pool)
        .await
    }

    /// Whether these are on record, with `with_claimed` as in [`Self::are_waiting`].
    async fn outcome(&self, pool: &SqlitePool, with_claimed: bool) -> AuditOutcome {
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
    mut tx: Transaction<'static, Sqlite>,
    events: Vec<AuditEvent>,
    now: i64,
) -> Result<StoredEntries, RequestError> {
    let mut ids = Vec::with_capacity(events.len());
    for event in events {
        let stored =
            sqlx::query("INSERT INTO unwritten_audit (event, took_effect_at) VALUES (?, ?)")
                .bind(serde_json::to_string(&event)?)
                .bind(now)
                .execute(&mut *tx)
                .await?;
        ids.push(stored.last_insert_rowid());
    }
    tx.commit().await?;
    Ok(StoredEntries(ids))
}

/// The audit entries still waiting for the log, oldest first. For one that this
/// version cannot read back, an `error` event says so in its place.
///
/// # Errors
/// Storage failures.
pub async fn unwritten_entries(pool: &SqlitePool) -> Result<Vec<AuditEvent>, RequestError> {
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
    pool: &SqlitePool,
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
            "UPDATE unwritten_audit SET claim = ?1, claimed_at = ?2 \
             WHERE id = ?3 AND (claim IS NULL OR claimed_at <= ?4 OR claimed_at > ?2)",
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
            sqlx::query("UPDATE unwritten_audit SET claim = NULL WHERE id = ?")
                .bind(id)
                .execute(pool)
                .await?;
            if let AuditError::EntryTooLarge { .. } = e {
                left.get_or_insert_with(|| format!("waiting entry {id}: {e}"));
                continue;
            }
            return Err(e.into());
        }
        sqlx::query("DELETE FROM unwritten_audit WHERE id = ?")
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
    pool: &SqlitePool,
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
    pool: &SqlitePool,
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
    pool: &SqlitePool,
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
    pub(super) async fn settle_entries(&self, own: &StoredEntries) -> AuditOutcome {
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
            let query = "INSERT INTO unwritten_audit (event, took_effect_at) VALUES (?, ?)";
            let stored = sqlx::query(query)
                .bind(row)
                .bind(self.clock.now())
                .execute(&self.pool)
                .await?;
            Ok::<_, RequestError>(StoredEntries(vec![stored.last_insert_rowid()]))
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
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::time::Duration;

    use warden_broker_proto::Id;

    use super::{
        AuditEvent, AuditLog, AuditOutcome, Clock, EntriesWritten, StoredEntries, WRITE_WAIT,
        Writers, commit_with_entries, count_waiting_read_only, unwritten_entries, write_bounded,
    };
    use crate::requests::{FAR_FUTURE, begin};
    use crate::store;
    use crate::test_wait::HANG;

    /// A clock a test moves by hand.
    struct TestClock(AtomicI64);

    impl Clock for TestClock {
        fn now(&self) -> i64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    fn clock_at(now: i64) -> (Arc<TestClock>, Arc<dyn Clock>) {
        let clock = Arc::new(TestClock(AtomicI64::new(now)));
        (Arc::clone(&clock), clock)
    }

    fn event() -> AuditEvent {
        AuditEvent::Denied { id: Id::random() }
    }

    /// A database, and an audit log with its path.
    async fn setup(
        dir: &tempfile::TempDir,
    ) -> (sqlx::SqlitePool, Arc<AuditLog>, std::path::PathBuf) {
        let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = AuditLog::open_with_database(&path, &pool).await.unwrap();
        let audit = Arc::new(audit);
        (pool, audit, path)
    }

    /// How long a write whose log is held by another writer is given: the lock is
    /// held throughout, so the write fails however long it waits.
    const STALL_WAIT: Duration = Duration::from_millis(50);

    /// Write the waiting entries as a process of its own does, all of them the
    /// caller's, waiting at most `wait`.
    async fn write_within(
        pool: &sqlx::SqlitePool,
        audit: &Arc<AuditLog>,
        clock: &Arc<dyn Clock>,
        wait: Duration,
    ) -> EntriesWritten {
        let all = sqlx::query_scalar("SELECT id FROM unwritten_audit")
            .fetch_all(pool)
            .await
            .unwrap();
        write_bounded(
            pool,
            audit,
            &Writers::default(),
            &StoredEntries(all),
            clock,
            wait,
        )
        .await
    }

    /// [`write_within`] the real limit.
    async fn write_entries(
        pool: &sqlx::SqlitePool,
        audit: &Arc<AuditLog>,
        clock: &Arc<dyn Clock>,
    ) -> EntriesWritten {
        write_within(pool, audit, clock, WRITE_WAIT).await
    }

    async fn commit_one(pool: &sqlx::SqlitePool, now: i64) -> AuditEvent {
        let entry = event();
        let tx = begin(pool).await.unwrap();
        commit_with_entries(tx, vec![entry.clone()], now)
            .await
            .unwrap();
        entry
    }

    #[tokio::test]
    async fn an_entry_waits_in_the_database_until_it_is_in_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let (pool, audit, path) = setup(&dir).await;
        let entry = commit_one(&pool, 1000).await;
        assert_eq!(unwritten_entries(&pool).await.unwrap(), [entry]);
        assert_eq!(crate::audit::verify(&path).unwrap(), 0);
        let db = dir.path().join("warden.db");
        assert_eq!(count_waiting_read_only(&db).await.unwrap(), 1);

        let (_, clock) = clock_at(1000);
        let written = write_entries(&pool, &audit, &clock).await;
        assert_eq!(written.outcome, AuditOutcome::Recorded);
        assert_eq!(written.cause, None);
        assert_eq!(unwritten_entries(&pool).await.unwrap(), []);
        assert_eq!(crate::audit::verify(&path).unwrap(), 1);
        assert_eq!(count_waiting_read_only(&db).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn an_entry_the_log_refuses_stays_and_is_written_later_with_a_note() {
        let dir = tempfile::tempdir().unwrap();
        let (pool, audit, path) = setup(&dir).await;
        std::fs::write(&path, b"not an audit line\n").unwrap();
        let entry = commit_one(&pool, 1000).await;
        let named = serde_json::to_string(&serde_json::to_string(&entry).unwrap()).unwrap();

        let (time, clock) = clock_at(1000);
        let written = write_within(&pool, &audit, &clock, HANG).await;
        assert_eq!(written.outcome, AuditOutcome::Missing);
        assert!(written.cause.is_some());
        assert_eq!(unwritten_entries(&pool).await.unwrap(), [entry]);

        std::fs::write(&path, b"").unwrap();
        time.0.store(1060, Ordering::SeqCst);
        let written = write_entries(&pool, &audit, &clock).await;
        assert_eq!(written.outcome, AuditOutcome::Recorded);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.contains("written late, it took effect at 1000"),
            "{text}"
        );
        // The note holds the entry it is about.
        assert!(text.contains(named.trim_matches('"')), "{text}");
    }

    /// Store `event` as text to be read back, as a change of time 1000 does.
    async fn store_raw(pool: &sqlx::SqlitePool, event: &str) {
        sqlx::query("INSERT INTO unwritten_audit (event, took_effect_at) VALUES (?, 1000)")
            .bind(event)
            .execute(pool)
            .await
            .unwrap();
    }

    fn error_event(message: String) -> AuditEvent {
        AuditEvent::Error {
            context: "test".to_owned(),
            message,
        }
    }

    #[tokio::test]
    async fn an_entry_that_can_never_be_written_does_not_hold_back_those_after_it() {
        let too_long = error_event("x".repeat(4096));
        let too_long = serde_json::to_string(&too_long).unwrap();
        for (stored, why) in [
            (r#"{"type":"from_a_newer_version"}"#, "cannot be read back"),
            (too_long.as_str(), "not written"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (pool, audit, path) = setup(&dir).await;
            audit.set_max_line(4096).await;
            store_raw(&pool, stored).await;
            let AuditEvent::Denied { id } = commit_one(&pool, 1000).await else {
                panic!("a denial was stored");
            };

            let (_, clock) = clock_at(1000);
            for _ in 0..2 {
                let written = write_within(&pool, &audit, &clock, HANG).await;
                // The one after it is in the log, once, and it is still waiting.
                assert_eq!(crate::audit::verify(&path).unwrap(), 1);
                assert!(
                    std::fs::read_to_string(&path)
                        .unwrap()
                        .contains(id.as_str())
                );
                assert_eq!(unwritten_entries(&pool).await.unwrap().len(), 1);
                assert_eq!(written.outcome, AuditOutcome::Missing);
                // The log is not at fault, and the entry says why.
                assert_eq!(written.cause, None);
                let cause = written.stuck.unwrap();
                assert!(cause.contains("entry 1") && cause.contains(why), "{cause}");
            }

            // A later change whose own entry is written is on record all the same.
            let tx = begin(&pool).await.unwrap();
            let own = commit_with_entries(tx, vec![event()], 1000).await.unwrap();
            let writers = Writers::default();
            let written = write_bounded(&pool, &audit, &writers, &own, &clock, HANG).await;
            assert_eq!(written.outcome, AuditOutcome::Recorded);
            assert!(written.stuck.unwrap().contains("entry 1"));
            assert_eq!(crate::audit::verify(&path).unwrap(), 2);
        }
    }

    /// Revoking a grant again reports on that grant's own entry only.
    #[tokio::test]
    async fn the_waiting_entry_of_a_revoked_grant_is_found_among_others() {
        let dir = tempfile::tempdir().unwrap();
        let (pool, _, _) = setup(&dir).await;
        store_raw(&pool, "not json").await;
        let (grant, other) = (Id::random(), Id::random());
        let revoked = AuditEvent::GrantRevoked {
            grant_id: grant.clone(),
            by: "owner".to_owned(),
        };
        let tx = begin(&pool).await.unwrap();
        let own = commit_with_entries(tx, vec![revoked], 1000).await.unwrap();
        assert_eq!(
            StoredEntries::of_revoked_grant(&pool, &grant)
                .await
                .unwrap(),
            own
        );
        assert_eq!(
            StoredEntries::of_revoked_grant(&pool, &other)
                .await
                .unwrap(),
            StoredEntries::default()
        );
    }

    #[tokio::test]
    async fn a_late_entry_too_long_to_quote_is_noted_by_its_digest() {
        let dir = tempfile::tempdir().unwrap();
        let (pool, audit, path) = setup(&dir).await;
        let entry = serde_json::to_string(&error_event("x".repeat(64 * 1024))).unwrap();
        store_raw(&pool, &entry).await;

        let (_, clock) = clock_at(1060);
        let written = write_within(&pool, &audit, &clock, HANG).await;
        assert_eq!(written.cause, None);
        assert_eq!(written.outcome, AuditOutcome::Recorded);
        assert_eq!(crate::audit::verify(&path).unwrap(), 2);
        let text = std::fs::read_to_string(&path).unwrap();
        let note = text.lines().nth(1).unwrap();
        assert!(note.contains(&crate::requests::sha256_hex(&entry)));
    }

    /// Its own time is that of the repair, which is not when the change was made.
    #[tokio::test]
    async fn an_entry_of_an_unusable_clock_is_noted_once_written() {
        let dir = tempfile::tempdir().unwrap();
        let (pool, audit, path) = setup(&dir).await;
        commit_one(&pool, FAR_FUTURE).await;
        let (_, clock) = clock_at(1000);
        let written = write_entries(&pool, &audit, &clock).await;
        assert_eq!(written.outcome, AuditOutcome::Recorded);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.contains("written late, it took effect while the server's clock was wrong"),
            "{text}"
        );
    }

    /// Whichever cause ends first, the other still holds the entries back. Then each
    /// is written once, in order, with its note, and the last is the one the log must
    /// hold from there on.
    #[tokio::test]
    async fn entries_wait_out_a_refused_log_and_an_unusable_clock_at_once() {
        for clock_first in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let (pool, audit, path) = setup(&dir).await;
            audit.append_known(event()).await.unwrap();
            let whole = std::fs::read(&path).unwrap();
            // Cut at the end of an entry: only the database tells.
            std::fs::write(&path, b"").unwrap();
            let (time, clock) = clock_at(FAR_FUTURE);
            audit.set_clock(Arc::clone(&clock)).await;
            let entries = [
                commit_one(&pool, FAR_FUTURE).await,
                commit_one(&pool, FAR_FUTURE).await,
            ];
            let repair_clock = || time.0.store(1000, Ordering::SeqCst);
            let repair_log = || std::fs::write(&path, &whole).unwrap();

            for repaired in 0..2 {
                if repaired == 1 && clock_first {
                    repair_clock();
                } else if repaired == 1 {
                    repair_log();
                }
                let before = std::fs::read(&path).unwrap();
                let written = write_within(&pool, &audit, &clock, HANG).await;
                assert_eq!(written.outcome, AuditOutcome::Missing);
                assert!(written.cause.is_some());
                assert_eq!(unwritten_entries(&pool).await.unwrap(), entries);
                assert_eq!(std::fs::read(&path).unwrap(), before);
            }

            repair_clock();
            repair_log();
            for _ in 0..2 {
                let written = write_within(&pool, &audit, &clock, HANG).await;
                assert_eq!(written.outcome, AuditOutcome::Recorded);
                assert_eq!(written.cause, None);
            }
            assert_eq!(unwritten_entries(&pool).await.unwrap(), []);
            let text = std::fs::read_to_string(&path).unwrap();
            let events: Vec<AuditEvent> = text
                .lines()
                .skip(1)
                .map(|line| {
                    let line: serde_json::Value = serde_json::from_str(line).unwrap();
                    serde_json::from_value(line["event"].clone()).unwrap()
                })
                .collect();
            let note = |entry: &AuditEvent| AuditEvent::Error {
                context: "audit".to_owned(),
                message: format!(
                    "this entry was written late, it took effect while the server's clock was \
                     wrong: {}",
                    serde_json::to_string(entry).unwrap()
                ),
            };
            let [first, second] = &entries;
            assert_eq!(
                events,
                [first.clone(), note(first), second.clone(), note(second)]
            );
            let db = dir.path().join("warden.db");
            let known = crate::audit::known_entry_read_only(&db).await.unwrap();
            assert_eq!(known.unwrap().seq, 5);
        }
    }

    #[tokio::test]
    async fn an_entry_written_at_once_has_no_note() {
        let dir = tempfile::tempdir().unwrap();
        let (pool, audit, path) = setup(&dir).await;
        commit_one(&pool, 1000).await;
        let (_, clock) = clock_at(1059);
        write_entries(&pool, &audit, &clock).await;
        assert!(!std::fs::read_to_string(&path).unwrap().contains("late"));
    }

    #[tokio::test]
    async fn an_entry_that_waited_on_a_stalled_write_is_noted_as_late() {
        let dir = tempfile::tempdir().unwrap();
        let (pool, audit, path) = setup(&dir).await;
        commit_one(&pool, 1000).await;
        let holder = std::fs::File::open(&path).unwrap();
        holder.lock().unwrap();
        let (time, clock) = clock_at(1000);
        let written = write_within(&pool, &audit, &clock, STALL_WAIT).await;
        assert_eq!(written.outcome, AuditOutcome::Missing);

        // The write under way finishes an hour later, by this clock.
        time.0.store(4600, Ordering::SeqCst);
        drop(holder);
        while !unwritten_entries(&pool).await.unwrap().is_empty() {
            write_entries(&pool, &audit, &clock).await;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.contains("written late, it took effect at 1000"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn two_processes_writing_at_once_write_each_entry_once() {
        let dir = tempfile::tempdir().unwrap();
        let (pool, audit, path) = setup(&dir).await;
        // Separate handles and separate gates, as in two processes.
        let other = AuditLog::open_with_database(&path, &pool).await.unwrap();
        let other = Arc::new(other);
        for _ in 0..40 {
            commit_one(&pool, 1000).await;
        }
        let (_, clock) = clock_at(1000);
        // Each given as long as a busy machine could need: what is tested is
        // that the two share the work, not how fast the log is.
        let (first, second) = tokio::join!(
            write_within(&pool, &audit, &clock, HANG),
            write_within(&pool, &other, &clock, HANG)
        );
        assert_eq!(first.cause, None);
        assert_eq!(second.cause, None);
        // Neither reports a failure because the other holds some entries.
        assert_eq!(first.outcome, AuditOutcome::Recorded);
        assert_eq!(second.outcome, AuditOutcome::Recorded);
        assert_eq!(crate::audit::verify(&path).unwrap(), 40);
    }

    #[tokio::test]
    async fn a_claim_left_by_a_crash_is_taken_over_only_after_it_lapses() {
        let dir = tempfile::tempdir().unwrap();
        let (pool, audit, path) = setup(&dir).await;
        commit_one(&pool, 1000).await;
        sqlx::query("UPDATE unwritten_audit SET claim = 'gone', claimed_at = 1000")
            .execute(&pool)
            .await
            .unwrap();
        let (time, clock) = clock_at(1299);
        write_entries(&pool, &audit, &clock).await;
        assert_eq!(crate::audit::verify(&path).unwrap(), 0);
        time.0.store(1300, Ordering::SeqCst);
        let written = write_entries(&pool, &audit, &clock).await;
        assert_eq!(written.outcome, AuditOutcome::Recorded);
        // The entry, and the note that it is late.
        assert_eq!(crate::audit::verify(&path).unwrap(), 2);
    }

    #[tokio::test]
    async fn a_claim_stamped_ahead_of_the_clock_is_taken_over() {
        let dir = tempfile::tempdir().unwrap();
        let (pool, audit, path) = setup(&dir).await;
        commit_one(&pool, 1000).await;
        sqlx::query("UPDATE unwritten_audit SET claim = 'gone', claimed_at = 5000")
            .execute(&pool)
            .await
            .unwrap();
        let (_, clock) = clock_at(1000);
        write_entries(&pool, &audit, &clock).await;
        assert_eq!(crate::audit::verify(&path).unwrap(), 1);
    }

    #[tokio::test]
    async fn a_stalled_log_does_not_hold_up_the_answer() {
        let dir = tempfile::tempdir().unwrap();
        let (pool, audit, path) = setup(&dir).await;
        commit_one(&pool, 1000).await;
        // Another writer holds the lock throughout, so the write cannot succeed,
        // whether it gives up first or this does.
        let holder = std::fs::File::open(&path).unwrap();
        holder.lock().unwrap();
        let (_, clock) = clock_at(1000);
        let written = write_within(&pool, &audit, &clock, STALL_WAIT).await;
        assert_eq!(written.outcome, AuditOutcome::Missing);
        assert!(written.cause.is_some());
    }
}
