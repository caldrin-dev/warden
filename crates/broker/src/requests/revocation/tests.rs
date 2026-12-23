//! Tests of storing audit entries and writing them to the log.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use warden_broker_proto::Id;

use super::{
    AuditEvent, AuditLog, AuditOutcome, Clock, EntriesWritten, StoredEntries, WRITE_WAIT, Writers,
    commit_with_entries, count_waiting_read_only, unwritten_entries, write_bounded,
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
async fn setup(dir: &tempfile::TempDir) -> (sqlx::SqlitePool, Arc<AuditLog>, std::path::PathBuf) {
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
