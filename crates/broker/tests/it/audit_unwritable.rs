//! A log that can be read and not written: the owner is told, and what ends access says
//! that it did not take effect when the database takes no write at all.

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use sqlx::PgPool;
use warden_broker::audit::{AuditError, AuditEvent, AuditLog};
use warden_broker::audit_throttle::{Allowance, Summary};
use warden_broker::requests::{AuditOutcome, Clock as _};
use warden_broker::store;
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{
    FakeBackend, TestBroker, audit_text, break_audit_log, hold_write_lock,
};
use warden_broker_proto::{AgentName, Id, RequestStatus, Window};

use crate::common::logs::Logs;

const DAY: i64 = 86_400;
/// How long the log is unavailable before the owner is told.
const PATIENCE: i64 = 300;

fn denied() -> AuditEvent {
    AuditEvent::Denied { id: Id::random() }
}

async fn change(pool: &PgPool, sql: &'static str) {
    sqlx::raw_sql(sql).execute(pool).await.unwrap();
}

/// What a role without INSERT on the table gets. The tests' own role is a superuser, whom
/// no grant holds back.
const REFUSE_INSERTS: &str = "CREATE FUNCTION refuse_entry() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN RAISE EXCEPTION 'permission denied for table audit_entries' USING ERRCODE = '42501'; END $$;
    CREATE TRIGGER entry BEFORE INSERT ON audit_entries FOR EACH ROW EXECUTE FUNCTION refuse_entry()";
/// Each insert takes longer than any test.
const HANG_INSERTS: &str = "CREATE FUNCTION hang_entry() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN PERFORM pg_sleep(3600); RETURN NEW; END $$;
    CREATE TRIGGER entry BEFORE INSERT ON audit_entries FOR EACH ROW EXECUTE FUNCTION hang_entry()";
const TAKE_INSERTS: &str = "DROP TRIGGER entry ON audit_entries";

async fn rung_after_check(broker: &TestBroker) -> usize {
    broker.state().requests.check_audit_log().await;
    broker.capture.rung().len()
}

/// Whether the database says that the server still finds the log `trouble`, which is what
/// `warden-server doctor` reports.
async fn is_reported(pool: &PgPool, trouble: &str) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM audit_notices WHERE trouble = $1 AND began_at IS NOT NULL)",
    )
    .bind(trouble)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Reading the log finds nothing wrong here: only an entry that failed does.
#[tokio::test]
async fn the_owner_is_told_of_a_log_that_takes_no_entry_until_one_is_written() {
    let broker = TestBroker::new().await;
    let (pool, audit) = (&broker.state().pool, &broker.state().audit);
    audit.append(denied()).await.unwrap();
    change(pool, REFUSE_INSERTS).await;
    assert_eq!(
        rung_after_check(&broker).await,
        0,
        "nothing was written yet"
    );
    let refused = audit.append(denied()).await;
    assert!(
        matches!(refused, Err(AuditError::Database(_))),
        "{refused:?}"
    );

    assert_eq!(rung_after_check(&broker).await, 0, "it may pass");
    assert!(is_reported(pool, "unavailable").await);
    broker.clock.advance(PATIENCE);
    assert_eq!(rung_after_check(&broker).await, 1);
    let bell = &broker.capture.rung()[0];
    assert!(bell.title.contains("audit log unavailable"), "{bell:?}");
    assert!(bell.message.contains("missing a grant"), "{bell:?}");

    // Nothing shows that it can be written again before an entry was.
    change(pool, TAKE_INSERTS).await;
    assert_eq!(rung_after_check(&broker).await, 1);
    assert!(is_reported(pool, "unavailable").await);
    audit.append(denied()).await.unwrap();
    assert_eq!(rung_after_check(&broker).await, 1);
    assert!(!is_reported(pool, "unavailable").await);
}

/// The daily check of the whole log only reads it, so it goes on.
#[tokio::test]
async fn a_change_is_still_found_while_the_log_takes_no_entry() {
    let broker = TestBroker::new().await;
    let (pool, audit) = (&broker.state().pool, &broker.state().audit);
    for _ in 0..3 {
        audit.append(denied()).await.unwrap();
    }
    assert_eq!(rung_after_check(&broker).await, 0);
    change(pool, REFUSE_INSERTS).await;
    assert!(audit.append(denied()).await.is_err());
    change(
        pool,
        r#"UPDATE audit_entries SET line = replace(line, '"ts":1', '"ts":11') WHERE seq = 1"#,
    )
    .await;
    broker.clock.advance(DAY);
    assert_eq!(rung_after_check(&broker).await, 1);
    let bell = &broker.capture.rung()[0];
    assert!(bell.title.contains("audit log refused"), "{bell:?}");
}

/// A database that no longer answers an append gives no error either.
#[tokio::test]
async fn an_append_that_hangs_is_found_by_the_check() {
    let broker = TestBroker::new().await;
    let pool = &broker.state().pool;
    let requests = &broker.state().requests;
    requests
        .set_log_check_wait(Duration::from_millis(500))
        .await;
    assert_eq!(rung_after_check(&broker).await, 0);
    change(pool, HANG_INSERTS).await;
    let audit = broker.state().audit.clone();
    let hung = tokio::spawn(async move { audit.append(denied()).await });
    within_hang("the append having the write lock", async {
        loop {
            let is_free: bool = sqlx::query_scalar(
                "SELECT pg_try_advisory_xact_lock(hashtextextended(current_schema(), 0))",
            )
            .fetch_one(pool)
            .await
            .unwrap();
            if !is_free {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;

    assert_eq!(rung_after_check(&broker).await, 0);
    broker.clock.advance(PATIENCE);
    assert_eq!(rung_after_check(&broker).await, 1);
    let bell = &broker.capture.rung()[0];
    assert!(bell.title.contains("audit log unavailable"), "{bell:?}");
    hung.abort();
}

/// The write lock is the database's, so a writer that is stuck with it stops a revocation
/// as well. It says so in bounded time, and goes through once the lock is free.
#[tokio::test]
async fn a_revocation_fails_while_another_writer_holds_the_database_and_then_works() {
    let broker = TestBroker::new().await;
    broker
        .backend
        .set_api_secret(FakeBackend::example_api_secret(), "not-a-real-secret");
    broker.add_agent("bot").await;
    let request = TestBroker::api_request("github", "list issues", Window::M15);
    let (created, token) = broker.create_request("bot", request).await;
    let done = broker.approve(&token, Window::M15).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let bot = AgentName::try_from("bot".to_owned()).unwrap();
    let requests = &broker.state().requests;
    let status = async || {
        requests
            .status(&bot, &created.id, Duration::ZERO)
            .await
            .unwrap()
    };
    let RequestStatus::Approved(grant) = status().await else {
        panic!("it was approved");
    };

    let writing = hold_write_lock(&broker.state().pool).await;
    let asked = Instant::now();
    let failed = requests.revoke_grant(&grant.grant_id, "owner").await;
    assert!(failed.is_err(), "{failed:?}");
    let waited = asked.elapsed();
    assert!(waited < Duration::from_secs(25), "{waited:?}");
    assert!(matches!(status().await, RequestStatus::Approved(_)));

    writing.rollback().await.unwrap();
    let revoked = requests.revoke_grant(&grant.grant_id, "owner").await;
    assert_eq!(revoked.unwrap(), AuditOutcome::Recorded);
    assert_eq!(status().await, RequestStatus::Revoked);
}

fn held_by_the_test(agent: AgentName, count: u64) -> AuditEvent {
    AuditEvent::ReleaseRefusalsHeld { agent, count }
}

/// What such an entry tells of has happened, so the server's log keeps it.
#[tokio::test]
async fn a_throttled_entry_that_cannot_be_written_is_in_the_server_s_log() {
    let logs = Logs::capture();
    let dir = tempfile::tempdir().unwrap();
    let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
    let audit = AuditLog::open(&pool).await.unwrap();
    let broker = TestBroker::new().await;
    let throttle = broker.state().requests.audit_throttles().throttle(
        "a test entry",
        Allowance {
            per_key: 1,
            overall: None,
        },
        Summary::PerKey(held_by_the_test),
    );
    break_audit_log(&pool).await;
    let id = Id::random();
    let bot = AgentName::try_from("bot".to_owned()).unwrap();
    let event = AuditEvent::Denied { id: id.clone() };
    throttle
        .record(&audit, &bot, broker.clock.now(), 1, event)
        .await;
    assert_eq!(audit_text(&pool).await, "");
    let line = logs.line_with(id.as_str()).expect("the entry is logged");
    assert!(line.contains("could not audit a test entry"), "{line}");
}
