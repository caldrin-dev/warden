//! Tests of the entries that wait in memory.

use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;

use super::{Late, MAX_QUEUED};
use crate::audit::{AuditEvent, AuditLog, verify};
use crate::requests::{Clock, unwritten_entries};
use crate::store;
use crate::testkit::{audit_entries, break_audit_log, hold_write_lock, repair_audit_log};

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
            tokio::time::sleep(Duration::from_millis(5)).await;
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
    let (_dir, pool, log) = log().await;
    take_nothing(&pool).await;
    for n in 0..MAX_QUEUED + 7 {
        assert!(!log.append_late(event(n)).await);
    }
    assert_eq!(log.queued_entries(), MAX_QUEUED);
    take_entries(&pool).await;
    log.drain_late().await;
    assert_eq!(log.queued_entries(), 0);
    let written = messages(&pool).await;
    assert_eq!(written.len(), 2 * MAX_QUEUED + 1);
    assert_late(&written[2 * MAX_QUEUED - 2..], MAX_QUEUED - 1);
    let summary = &written[2 * MAX_QUEUED];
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
    log.late.push(Late {
        event: event(0),
        took_effect_at: 1000,
        attempted: vec![written.clone()],
    });
    log.drain_late().await;
    assert_eq!(log.queued_entries(), 0);
    assert_eq!(verify(&pool).await.unwrap(), written);
}

/// Only the first entry finds out that the database does not answer.
#[tokio::test]
async fn others_do_not_wait_for_a_database_that_is_down() {
    let (_dir, pool, log) = log().await;
    let held = hold_write_lock(&pool).await;
    assert!(!log.append_late(event(0)).await);
    // Shorter than the 5 s for which each try waits for the lock.
    let rest = async {
        for n in 1..50 {
            assert!(!log.append_late(event(n)).await);
        }
    };
    tokio::time::timeout(Duration::from_secs(4), rest)
        .await
        .expect("each waited for the database");
    held.rollback().await.unwrap();
    log.drain_late().await;
    assert_eq!(messages(&pool).await.len(), 100);
}
