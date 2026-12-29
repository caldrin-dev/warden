//! What ends access takes effect whatever keeps the audit log from taking its entry. The
//! entry waits, the owner's page says so, and it is in the log once when that works again.

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use warden_broker::audit::{self, AuditEvent};
use warden_broker::requests::{self, AuditOutcome, Clock, FAR_FUTURE};
use warden_broker::testkit::{
    TestBroker, break_audit_log, hold_write_lock, repair_audit_log, wait,
};
use warden_broker_proto::{AgentName, Id, RequestStatus, Window};

use crate::common::hung::HungLog;

/// What keeps the log from taking an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// The chain does not end with the last entry recorded.
    Refused,
    /// The database refuses each insert, as without the INSERT grant.
    Insert,
    /// The clock can date no entry.
    Clock,
    /// Each insert hangs in the database, with the write lock held.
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

/// Bring `fault` about. What this returns is part of it.
async fn begin_fault(broker: &TestBroker, fault: Fault) -> Option<HungLog> {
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
            // Shorter than the real 2 s each, and given up in the same way.
            let state = broker.state();
            state.audit.set_statement_wait(Duration::from_millis(500));
            let write_wait = Duration::from_millis(50);
            state.requests.set_audit_write_wait(write_wait).await;
            return Some(HungLog::new(pool).await);
        }
    }
    None
}

/// End `fault`, which began at `now` with `hung`.
async fn end_fault(broker: &TestBroker, fault: Fault, now: i64, hung: Option<HungLog>) {
    match fault {
        Fault::Refused => repair_audit_log(&broker.state().pool).await,
        Fault::Insert => sql(broker, "DROP TRIGGER refuse_it ON audit_entries").await,
        Fault::Clock => broker.clock.set(now),
        Fault::Hang => {
            hung.unwrap().let_go().await;
            let usual = Duration::from_secs(30);
            broker.state().audit.set_statement_wait(usual);
        }
    }
}

/// Do `ending` on the request `id`, which has the approval token `token` or is granted.
/// Returns what the owner is told of the entry, if anything, how the request ended and the
/// kind of the entry.
async fn end(
    broker: &TestBroker,
    ending: Ending,
    id: &Id,
    token: &str,
) -> (Option<AuditOutcome>, RequestStatus, &'static str) {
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
            (Some(outcome), RequestStatus::Revoked, "grant_revoked")
        }
        Ending::RevokeAgent => {
            let outcome = requests.revoke_agent(&bot()).await.unwrap();
            (Some(outcome), RequestStatus::Revoked, "agent_revoked")
        }
        Ending::RevokeAgentCommand => {
            let clock: Arc<dyn Clock> = Arc::clone(&broker.clock) as _;
            let revoked = requests::revoke_agent(pool, &bot(), clock.now())
                .await
                .unwrap();
            let audit = &broker.state().audit;
            let written = requests::write_entries(pool, audit, &revoked.entries, &clock).await;
            (
                Some(written.outcome),
                RequestStatus::Revoked,
                "agent_revoked",
            )
        }
        Ending::Deny => {
            let outcome = requests.deny(token).await.unwrap();
            (Some(outcome), RequestStatus::Denied, "denied")
        }
        Ending::Cancel => {
            requests.cancel(&bot(), id).await.unwrap();
            (None, RequestStatus::Cancelled, "request_cancelled")
        }
        Ending::Expire => {
            broker.clock.advance(24 * 3600);
            assert_eq!(requests.sweep_expired().await.unwrap(), 1);
            (None, RequestStatus::Expired, "expired")
        }
    }
}

async fn warns(broker: &TestBroker) -> bool {
    let page = broker.get("/grants").await;
    page.body.contains("Not in the audit log")
}

/// The kinds of the entries in the log after number `before`, then of those that wait. One
/// statement reads both, so an entry that is being moved is in one of the two.
async fn new_and_waiting(pool: &sqlx::PgPool, before: u64) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT kind FROM ( \
             SELECT 1 AS place, seq AS id, line::jsonb -> 'event' ->> 'type' AS kind \
             FROM audit_entries WHERE seq > $1 \
             UNION ALL SELECT 2, id, event::jsonb ->> 'type' FROM unwritten_audit) entries \
         WHERE kind <> 'error' ORDER BY place, id",
    )
    .bind(i64::try_from(before).unwrap())
    .fetch_all(pool)
    .await
    .unwrap()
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

    let hung = begin_fault(&broker, fault).await;
    let deny = async {
        let outcome = requests.deny(&first_token).await.unwrap();
        (outcome, requests.unwritten_entry_count().await.unwrap())
    };
    let ending = end(&broker, ending, &created.id, &token);
    let ((denied, _), (outcome, ended, kind)) = if let Some(hung) = &hung {
        // The second needs the write lock while the append of the first hangs with it.
        let ending = async {
            hung.until_hung(1).await;
            ending.await
        };
        let ended = tokio::join!(deny, ending);
        // And it leaves the lock to the next, with the log as it was.
        let other = hold_write_lock(pool).await;
        other.rollback().await.unwrap();
        ended
    } else {
        let denied = deny.await;
        assert_eq!(denied.1, 1, "{what}");
        (denied, ending.await)
    };
    assert_eq!(denied, AuditOutcome::Missing, "{what}");
    if let Some(outcome) = outcome {
        assert_eq!(outcome, AuditOutcome::Missing, "{what}");
    }
    // Revoking an agent also says which of its requests ended.
    let entries = 2 + usize::from(kind == "agent_revoked");
    let waiting = requests.unwritten_entry_count().await.unwrap();
    assert_eq!(usize::try_from(waiting).unwrap(), entries, "{what}");
    if fault != Fault::Clock {
        assert_eq!(status(&broker, &created.id).await, ended, "{what}");
    }
    assert!(warns(&broker).await, "{what}");

    end_fault(&broker, fault, now, hung).await;
    assert_eq!(status(&broker, &created.id).await, ended, "{what}");
    assert_eq!(status(&broker, &first.id).await, RequestStatus::Denied);
    // The write that hung goes on once it is let go, and moves entries at once.
    if fault != Fault::Hang {
        assert_eq!(audit::verify(pool).await.unwrap().seq, before, "{what}");
    }
    let all = new_and_waiting(pool, before).await;
    assert_eq!(all.len(), entries, "{what}: {all:?}");
    // As the sweep does. One pass writes all that waits, except that a sweep leaves it to a
    // write that is under way, and one that hung ends its pass at the entry that it could not
    // write. Whatever moves an entry, it is always in one of the two, once and in order.
    requests.set_audit_write_wait(wait::HANG).await;
    let passes = wait::within_hang("writing what waits", async {
        let mut passes = 0;
        while requests.unwritten_entry_count().await.unwrap() > 0 {
            requests.flush_waiting_entries().await;
            passes += 1;
            assert_eq!(new_and_waiting(pool, before).await, all, "{what}");
        }
        passes
    })
    .await;
    if fault != Fault::Hang {
        assert_eq!(passes, 1, "{what}");
    }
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
    assert_eq!(written.len(), entries, "{what}: {written:?}");
}

async fn all_end(fault: Fault, endings: &[Ending]) {
    for ending in endings {
        Box::pin(ends(*ending, fault)).await;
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
    Box::pin(all_end(Fault::Refused, &EVERY)).await;
}

#[tokio::test]
async fn access_ends_when_inserts_into_the_log_are_refused() {
    Box::pin(all_end(Fault::Insert, &EVERY)).await;
}

/// Nothing expires by an unusable clock, as it would only until that is repaired.
#[tokio::test]
async fn access_ends_with_an_unusable_clock() {
    Box::pin(all_end(Fault::Clock, &EVERY[..5])).await;
}

/// Two appends hang one after the other for as long as the test wants, each with the write
/// lock held: that of the ending, and that of one before it.
#[tokio::test]
async fn access_ends_while_appends_hang() {
    let all = EVERY.map(|ending| tokio::spawn(Box::pin(ends(ending, Fault::Hang))));
    for one in all {
        wait::within_hang("ending access", one).await.unwrap();
    }
}
