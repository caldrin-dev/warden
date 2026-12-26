//! What ends access takes effect whatever keeps the audit log from taking its entry. The
//! entry waits, the owner's page says so, and it is in the log once when that works again.

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use warden_broker::audit::{self, AuditEvent};
use warden_broker::requests::{self, AuditOutcome, Clock, FAR_FUTURE};
use warden_broker::testkit::{TestBroker, break_audit_log, repair_audit_log, wait};
use warden_broker_proto::{AgentName, Id, RequestStatus, Window};

/// What keeps the log from taking an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// The chain does not end with the last entry recorded.
    Refused,
    /// The database refuses each insert, as without the INSERT grant.
    Insert,
    /// The clock can date no entry.
    Clock,
    /// Another session has the table, so each insert hangs.
    Hang,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ending {
    RevokeGrant,
    RevokeAgent,
    /// `warden-server agent revoke`.
    RevokeAgentCommand,
    Deny,
    Cancel,
    Expire,
}

fn bot() -> AgentName {
    "bot".parse().unwrap()
}

async fn sql(broker: &TestBroker, statement: &'static str) {
    sqlx::raw_sql(statement)
        .execute(&broker.state().pool)
        .await
        .unwrap();
}

async fn status(broker: &TestBroker, id: &Id) -> RequestStatus {
    let requests = &broker.state().requests;
    requests.status(&bot(), id, Duration::ZERO).await.unwrap()
}

/// A transaction that keeps the log's table from each insert.
type Holder = sqlx::Transaction<'static, sqlx::Postgres>;

/// Bring `fault` about. What this returns is part of it.
async fn begin_fault(broker: &TestBroker, fault: Fault) -> Option<Holder> {
    let pool = &broker.state().pool;
    match fault {
        Fault::Refused => break_audit_log(pool).await,
        Fault::Insert => {
            sql(
                broker,
                "CREATE TRIGGER refuse_it BEFORE INSERT ON audit_entries \
                 FOR EACH ROW EXECUTE FUNCTION test_refuse()",
            )
            .await;
        }
        Fault::Clock => broker.clock.set(FAR_FUTURE),
        Fault::Hang => {
            let mut tx = pool.begin().await.unwrap();
            sqlx::query("LOCK TABLE audit_entries IN SHARE MODE")
                .execute(&mut *tx)
                .await
                .unwrap();
            return Some(tx);
        }
    }
    None
}

/// End `fault`, which began at `now` with `holder`.
async fn end_fault(broker: &TestBroker, fault: Fault, now: i64, holder: Option<Holder>) {
    match fault {
        Fault::Refused => repair_audit_log(&broker.state().pool).await,
        Fault::Insert => sql(broker, "DROP TRIGGER refuse_it ON audit_entries").await,
        Fault::Clock => broker.clock.set(now),
        Fault::Hang => holder.unwrap().rollback().await.unwrap(),
    }
}

/// Do `ending` on the request `id`, which has the approval token `token` or is granted.
/// Returns what the owner is told of the entry, how the request ended and the kind of the
/// entry.
async fn end(
    broker: &TestBroker,
    ending: Ending,
    id: &Id,
    token: &str,
) -> (AuditOutcome, RequestStatus, &'static str) {
    let requests = &broker.state().requests;
    let pool = &broker.state().pool;
    match ending {
        Ending::RevokeGrant => {
            // From the table: nothing is live by an unusable clock.
            let grant: String = sqlx::query_scalar("SELECT id FROM grants")
                .fetch_one(pool)
                .await
                .unwrap();
            let grant = Id::try_from(grant).unwrap();
            let outcome = requests.revoke_grant(&grant, "owner").await.unwrap();
            (outcome, RequestStatus::Revoked, "grant_revoked")
        }
        Ending::RevokeAgent => {
            let outcome = requests.revoke_agent(&bot()).await.unwrap();
            (outcome, RequestStatus::Revoked, "agent_revoked")
        }
        Ending::RevokeAgentCommand => {
            let clock: Arc<dyn Clock> = Arc::clone(&broker.clock) as _;
            let revoked = requests::revoke_agent(pool, &bot(), clock.now())
                .await
                .unwrap();
            let audit = &broker.state().audit;
            let written = requests::write_entries(pool, audit, &revoked.entries, &clock).await;
            (written.outcome, RequestStatus::Revoked, "agent_revoked")
        }
        Ending::Deny => {
            let outcome = requests.deny(token).await.unwrap();
            (outcome, RequestStatus::Denied, "denied")
        }
        Ending::Cancel => {
            requests.cancel(&bot(), id).await.unwrap();
            let outcome = AuditOutcome::Missing;
            (outcome, RequestStatus::Cancelled, "request_cancelled")
        }
        Ending::Expire => {
            broker.clock.advance(24 * 3600);
            assert_eq!(requests.sweep_expired().await.unwrap(), 1);
            (AuditOutcome::Missing, RequestStatus::Expired, "expired")
        }
    }
}

async fn warns(broker: &TestBroker) -> bool {
    let page = broker.get("/grants").await;
    page.body.contains("Not in the audit log")
}

/// Do `ending` with `fault`. Access has ended and the entry waits. It is written once the
/// fault is gone, after one that waited before it.
async fn ends(ending: Ending, fault: Fault) {
    let what = format!("{ending:?} with {fault:?}");
    let broker = TestBroker::new().await;
    broker.add_agent("bot").await;
    broker.enroll_soft_passkey().await;
    let signing = TestBroker::commit_signing_request("first", Window::D30);
    let (first, first_token) = broker.create_request("bot", signing).await;
    let (created, token) = broker
        .create_request("bot", TestBroker::pi_request("second", Window::H1))
        .await;
    broker.wait_for_audit_kind("notified", 2).await;
    if matches!(
        ending,
        Ending::RevokeGrant | Ending::RevokeAgent | Ending::RevokeAgentCommand
    ) {
        let approved = broker.approve(&token, Window::M15).await;
        assert_eq!(approved.status, StatusCode::OK, "{what}: {}", approved.body);
    }
    let requests = &broker.state().requests;
    let pool = &broker.state().pool;
    let before = audit::verify(pool).await.unwrap().seq;
    let now = broker.clock.now();

    let holder = begin_fault(&broker, fault).await;
    let denied = requests.deny(&first_token).await.unwrap();
    assert_eq!(denied, AuditOutcome::Missing, "{what}");
    let (outcome, ended, kind) = end(&broker, ending, &created.id, &token).await;
    assert_eq!(outcome, AuditOutcome::Missing, "{what}");
    if fault != Fault::Clock {
        assert_eq!(status(&broker, &created.id).await, ended, "{what}");
    }
    assert!(warns(&broker).await, "{what}");

    end_fault(&broker, fault, now, holder).await;
    assert_eq!(status(&broker, &created.id).await, ended, "{what}");
    assert_eq!(status(&broker, &first.id).await, RequestStatus::Denied);
    assert_eq!(audit::verify(pool).await.unwrap().seq, before, "{what}");
    for _ in 0..2 {
        requests.flush_waiting_entries().await;
    }
    assert_eq!(requests.unwritten_entry_count().await.unwrap(), 0, "{what}");
    assert!(!warns(&broker).await, "{what}");
    audit::verify(pool).await.unwrap();
    let written: Vec<String> = warden_broker::testkit::audit_entries(pool)
        .await
        .iter()
        .skip(usize::try_from(before).unwrap())
        .map(|line| line["event"]["type"].as_str().unwrap().to_owned())
        .filter(|kind| kind != "error")
        .collect();
    assert_eq!(written[..2], ["denied", kind], "{what}: {written:?}");
    // Revoking an agent also says which of its requests ended.
    let more = usize::from(kind == "agent_revoked");
    assert_eq!(written.len(), 2 + more, "{what}: {written:?}");
}

async fn all_end(fault: Fault, endings: &[Ending]) {
    for ending in endings {
        ends(*ending, fault).await;
    }
}

const EVERY: [Ending; 6] = [
    Ending::RevokeGrant,
    Ending::RevokeAgent,
    Ending::RevokeAgentCommand,
    Ending::Deny,
    Ending::Cancel,
    Ending::Expire,
];

/// What waited in memory and in the database when the server stops is stored once.
#[tokio::test]
async fn a_clean_stop_stores_what_waits_in_memory_once() {
    let broker = TestBroker::new().await;
    let state = broker.state();
    let ended = |n: usize| AuditEvent::Error {
        context: "test".to_owned(),
        message: format!("event {n}"),
    };
    break_audit_log(&state.pool).await;
    assert!(state.audit.append_late(ended(0)).await);
    sql(&broker, "ALTER TABLE unwritten_audit RENAME TO away").await;
    for n in 1..4 {
        assert!(!state.audit.append_late(ended(n)).await);
    }
    sql(&broker, "ALTER TABLE away RENAME TO unwritten_audit").await;
    repair_audit_log(&state.pool).await;

    for _ in 0..2 {
        state.requests.flush_held_at_shutdown().await;
        assert_eq!(state.audit.queued_entries(), 0);
    }
    // The next start writes what waited in the database.
    state.requests.flush_waiting_entries().await;
    audit::verify(&state.pool).await.unwrap();
    let written = warden_broker::testkit::audit_entries(&state.pool).await;
    let messages: Vec<_> = written
        .iter()
        .map(|line| line["event"]["message"].as_str().unwrap())
        .filter(|message| message.starts_with("event "))
        .collect();
    assert_eq!(messages, ["event 1", "event 2", "event 3", "event 0"]);
}

#[tokio::test]
async fn access_ends_with_a_refused_chain() {
    all_end(Fault::Refused, &EVERY).await;
}

#[tokio::test]
async fn access_ends_when_inserts_into_the_log_are_refused() {
    all_end(Fault::Insert, &EVERY).await;
}

/// Nothing expires by an unusable clock, as it would only until that is repaired.
#[tokio::test]
async fn access_ends_with_an_unusable_clock() {
    all_end(Fault::Clock, &EVERY[..5]).await;
}

/// The insert hangs for as long as the test wants, with the write lock held.
#[tokio::test]
async fn an_append_that_hangs_does_not_stop_a_revocation() {
    let ended = Box::pin(ends(Ending::RevokeGrant, Fault::Hang));
    wait::within_hang("ending access", ended).await;
}
