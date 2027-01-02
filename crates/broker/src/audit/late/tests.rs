//! Tests of the entries that wait in memory.

use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;

use super::MAX_QUEUED;
use crate::audit::{AuditEvent, AuditLog, Keep, verify};
use crate::requests::{Clock, begin, unwritten_entries};
use crate::store;
use crate::testkit::{
    audit_entries, break_audit_log, give_up_on_the_lock_soon, hold_write_lock, repair_audit_log,
};

struct At(i64);

impl Clock for At {
    fn now(&self) -> i64 {
        self.0
    }
}

async fn log() -> (tempfile::TempDir, PgPool, AuditLog) {
    let dir = tempfile::tempdir().unwrap();
    let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
    let log = AuditLog::open(&pool).await.unwrap();
    log.set_clock(Arc::new(At(1000)));
    (dir, pool, log)
}

fn event(n: usize) -> AuditEvent {
    AuditEvent::Error {
        context: "test".to_owned(),
        message: format!("event {n}"),
    }
}

/// Have the database take no entry at all, neither in the log nor to wait for it.
async fn take_nothing(pool: &PgPool) {
    break_audit_log(pool).await;
    sqlx::raw_sql("ALTER TABLE unwritten_audit RENAME TO away")
        .execute(pool)
        .await
        .unwrap();
}

async fn take_entries(pool: &PgPool) {
    repair_audit_log(pool).await;
    sqlx::raw_sql("ALTER TABLE away RENAME TO unwritten_audit")
        .execute(pool)
        .await
        .unwrap();
}

/// The message of each entry in the log.
async fn messages(pool: &PgPool) -> Vec<String> {
    let entries = audit_entries(pool).await;
    let message = |line: &serde_json::Value| line["event"]["message"].as_str().unwrap().to_owned();
    entries.iter().map(message).collect()
}

/// `event n`, then the note that it is late.
fn assert_late(written: &[String], n: usize) {
    assert_eq!(written[0], format!("event {n}"));
    let note = "this entry was written late, it took effect at 1000: ";
    assert!(written[1].starts_with(note), "{written:?}");
    assert!(written[1].contains(&format!("event {n}\"")), "{written:?}");
}

#[tokio::test]
async fn an_entry_the_database_takes_is_not_queued() {
    let (_dir, pool, log) = log().await;
    assert!(log.append_late(event(0)).await);
    assert_eq!(messages(&pool).await, ["event 0"]);

    // The chain takes nothing, but the database does.
    break_audit_log(&pool).await;
    assert!(log.append_late(event(1)).await);
    assert_eq!(log.queued_entries(), 0);
    assert_eq!(unwritten_entries(&pool).await.unwrap(), [event(1)]);
}

#[tokio::test]
async fn queued_entries_are_stored_in_order_once_the_database_answers() {
    let (_dir, pool, log) = log().await;
    take_nothing(&pool).await;
    for n in 0..5 {
        assert!(!log.append_late(event(n)).await);
    }
    log.drain_late().await;
    assert_eq!(log.queued_entries(), 5);
    take_entries(&pool).await;

    // One that comes now stays behind them.
    assert!(!log.append_late(event(5)).await);
    for _ in 0..2 {
        log.drain_late().await;
        assert_eq!(log.queued_entries(), 0);
        let written = messages(&pool).await;
        assert_eq!(written.len(), 12, "{written:?}");
        for (n, pair) in written.chunks(2).enumerate() {
            assert_late(pair, n);
        }
    }
    verify(&pool).await.unwrap();
}

#[tokio::test]
async fn the_next_entry_written_has_the_queue_stored() {
    let (_dir, pool, log) = log().await;
    take_nothing(&pool).await;
    assert!(!log.append_late(event(0)).await);
    take_entries(&pool).await;
    log.append(event(1)).await.unwrap();
    crate::test_wait::within_hang("the queue being stored", async {
        while log.queued_entries() > 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    let written = messages(&pool).await;
    assert_eq!(written[0], "event 1");
    assert_late(&written[1..], 0);
    assert_eq!(written.len(), 3);
}

#[tokio::test]
async fn entries_past_the_limit_are_counted_in_one_entry() {
    const MOST: usize = 20;
    assert_eq!(MAX_QUEUED.get(), 1000);
    let _fewer = MAX_QUEUED.lower(MOST.try_into().unwrap());
    let (_dir, pool, log) = log().await;
    take_nothing(&pool).await;
    // All but the last few without asking the database, which would refuse each.
    for n in 0..MOST - 3 {
        log.late.push(log.late_entry(event(n), Keep::UpToLimit));
    }
    for n in MOST - 3..MOST + 7 {
        assert!(!log.append_late(event(n)).await);
    }
    // What is only counted is no entry.
    assert_eq!(log.queued_entries(), MOST);
    take_entries(&pool).await;
    log.drain_late().await;
    assert_eq!(log.queued_entries(), 0);
    let written = messages(&pool).await;
    assert_eq!(written.len(), 2 * MOST + 1);
    assert_late(&written[2 * MOST - 2..], MOST - 1);
    let summary = &written[2 * MOST];
    assert!(summary.starts_with("7 entries since 1000 "), "{summary}");
    verify(&pool).await.unwrap();
}

/// The chain does not take what waited in memory, but the database works by then.
#[tokio::test]
async fn a_queue_the_chain_refuses_waits_in_the_database() {
    let (_dir, pool, log) = log().await;
    take_nothing(&pool).await;
    assert!(!log.append_late(event(0)).await);
    assert!(!log.append_late(event(1)).await);
    take_entries(&pool).await;
    break_audit_log(&pool).await;
    log.drain_late().await;
    assert_eq!(log.queued_entries(), 0);
    // Without the notes, which are added when they are moved.
    assert_eq!(
        unwritten_entries(&pool).await.unwrap(),
        [event(0), event(1)]
    );
}

/// The commit of an entry was not confirmed, and was made.
#[tokio::test]
async fn an_entry_that_was_written_after_all_is_not_written_again() {
    let (_dir, pool, log) = log().await;
    log.append(event(0)).await.unwrap();
    let written = verify(&pool).await.unwrap();
    let mut late = log.late_entry(event(0), Keep::UpToLimit);
    late.attempted.push(written.clone());
    log.late.push(late);
    log.drain_late().await;
    assert_eq!(log.queued_entries(), 0);
    assert_eq!(verify(&pool).await.unwrap(), written);
}

/// The rest of a change that ends access is limited like any other.
#[tokio::test]
async fn an_entry_tried_in_a_change_leaves_the_limits_of_its_transaction() {
    let (_dir, pool, log) = log().await;
    let limits = "SELECT current_setting('statement_timeout') || ' ' || \
                  current_setting('idle_in_transaction_session_timeout')";
    for is_taken in [true, false] {
        if !is_taken {
            break_audit_log(&pool).await;
        }
        let mut tx = begin(&pool).await.unwrap();
        assert_eq!(log.is_appended(&mut tx, &event(0)).await, is_taken);
        let found: String = sqlx::query_scalar(limits)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(found, "10s 10s", "{is_taken}");
        tx.rollback().await.unwrap();
    }
}

async fn sql(pool: &PgPool, text: &'static str) {
    sqlx::raw_sql(text).execute(pool).await.unwrap();
}

/// A queue takes long to store, and the answer of a proxied call that ends meanwhile would be
/// withheld for that long.
#[tokio::test]
async fn an_entry_that_comes_while_the_queue_is_being_stored_does_not_wait_for_all_of_it() {
    const QUEUED: usize = 8;
    let (_dir, pool, log) = log().await;
    take_nothing(&pool).await;
    for n in 0..QUEUED {
        assert!(!log.append_late(event(n)).await);
    }
    take_entries(&pool).await;
    // The new one gets its turn after one or two of the others, however slow each is. This
    // only has it come before the last of them.
    sql(
        &pool,
        "CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN PERFORM pg_sleep(0.01); RETURN NEW; END $$;
         CREATE TRIGGER slow BEFORE INSERT ON audit_entries
             FOR EACH ROW EXECUTE FUNCTION slow()",
    )
    .await;
    let draining = tokio::spawn({
        let log = log.clone();
        async move { log.drain_late().await }
    });
    crate::test_wait::within_hang("the first being stored", async {
        while log.queued_entries() == QUEUED {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    assert!(log.append_late(event(QUEUED)).await);
    assert!(log.queued_entries() > 0, "it waited for all of them");
    draining.await.unwrap();
    assert_eq!(messages(&pool).await.len(), 2 * QUEUED + 1);
    verify(&pool).await.unwrap();
}

/// The database answers, so nothing is unknown, and those behind it must not wait for good.
#[tokio::test]
async fn a_queued_entry_whose_commit_is_refused_waits_in_the_database() {
    let (_dir, pool, log) = log().await;
    take_nothing(&pool).await;
    assert!(!log.append_late(event(0)).await);
    assert!(!log.append_late(event(1)).await);
    take_entries(&pool).await;
    sql(
        &pool,
        "CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'refused'; END $$;
         CREATE CONSTRAINT TRIGGER refuse AFTER INSERT ON audit_entries
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION refuse()",
    )
    .await;
    log.drain_late().await;
    assert_eq!(log.queued_entries(), 0);
    assert_eq!(
        unwritten_entries(&pool).await.unwrap(),
        [event(0), event(1)]
    );
}

/// Only the first entry finds out that the database does not answer.
#[tokio::test]
async fn others_do_not_wait_for_a_database_that_is_down() {
    let (_dir, pool, log) = log().await;
    let held = hold_write_lock(&pool).await;
    let soon = give_up_on_the_lock_soon();
    assert!(!log.append_late(event(0)).await);
    drop(soon);
    for n in 1..50 {
        // Shorter than the 5 s for which a try waits for the lock.
        let one = tokio::time::timeout(Duration::from_secs(4), log.append_late(event(n)));
        assert!(!one.await.expect("it waited for the database"));
    }
    held.rollback().await.unwrap();
    log.drain_late().await;
    assert_eq!(messages(&pool).await.len(), 100);
}
