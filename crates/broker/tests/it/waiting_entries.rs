//! Entries that the log does not take: what the server's log says of them, and how many of
//! them may wait. nextest gives each test a process of its own, which its log needs.

use std::time::Duration;

use sqlx::PgPool;
use warden_broker::audit::AuditEvent;
use warden_broker::audit_throttle::{Allowance, AuditThrottles, Summary};
use warden_broker::requests::RequestLimits;
use warden_broker::requests::revocation::unwritten_entries;
use warden_broker::testkit::wait::{pass, within_hang};
use warden_broker::testkit::{
    TestBroker, break_audit_log, give_up_on_the_lock_soon, hold_write_lock, let_fewer_entries_wait,
    repair_audit_log, wait_for_audit_kind,
};
use warden_broker_proto::{AgentName, Window};

use crate::common::hung::until_lock_awaited;
use crate::common::logs::Logs;

/// How long an entry is under way before the server's log has it.
const TOLD_AFTER: Duration = Duration::from_secs(1);

/// What a stop does while another holds the write lock, until the 2 s are over for which it
/// waits. They pass at once, in two steps: an entry is told after the first.
async fn stop_with_the_lock_held<T>(pool: &PgPool, stop: impl Future<Output = T>) -> T {
    let passing = async {
        until_lock_awaited(pool).await;
        pass(TOLD_AFTER).await;
        pass(TOLD_AFTER).await;
    };
    within_hang("the stop", async { tokio::join!(stop, passing).0 }).await
}

fn refusal(n: usize) -> AuditEvent {
    AuditEvent::Error {
        context: "test".to_owned(),
        message: format!("refusal {n}."),
    }
}

/// A broker with a request that waits for the owner, and the token of its link.
async fn asked() -> (TestBroker, String) {
    let broker = TestBroker::with_request_limits(RequestLimits {
        max_pending: 1,
        max_new: 10,
        window_secs: 600,
    })
    .await;
    broker.add_agent("bot").await;
    let request = TestBroker::pi_request("restart the job", Window::M15);
    let (_created, token) = broker.create_request("bot", request).await;
    wait_for_audit_kind(&broker.state().pool, "notified", 1).await;
    (broker, token)
}

/// The log can refuse entries for days, and is tried again every 15 s.
#[tokio::test]
async fn each_entry_that_waits_is_in_the_servers_log_once() {
    let logs = Logs::capture();
    let (broker, token) = asked().await;
    let requests = &broker.state().requests;
    break_audit_log(&broker.state().pool).await;
    for n in 0..3 {
        assert!(broker.state().audit.append_late(refusal(n)).await);
    }
    requests.deny(&token).await.unwrap();
    for _ in 0..3 {
        requests.flush_waiting_entries().await;
    }
    assert_eq!(requests.unwritten_entry_count().await.unwrap(), 4);
    for n in 0..3 {
        assert_eq!(logs.count(&format!("refusal {n}.")), 1, "refusal {n}");
    }
    assert_eq!(logs.count("Denied"), 1);
    // The sweeps say how many there are.
    assert!(logs.count("waiting=4") >= 3);
}

/// A trigger of the database, a command and a server that stopped store entries that this
/// server has not logged.
#[tokio::test]
async fn an_entry_that_another_process_stored_is_in_the_servers_log_once() {
    let logs = Logs::capture();
    let (broker, token) = asked().await;
    let state = broker.state();
    let store = async |event: String| {
        sqlx::query("INSERT INTO unwritten_audit (event, took_effect_at) VALUES ($1, 5)")
            .bind(event)
            .execute(&state.pool)
            .await
            .unwrap();
    };
    break_audit_log(&state.pool).await;
    // More than are read at once, before and after one that this server logs itself.
    for n in 0..150 {
        store(serde_json::to_string(&refusal(n)).unwrap()).await;
    }
    state.requests.deny(&token).await.unwrap();
    store(r#"{"type":"newer"}"#.to_owned()).await;
    store(serde_json::to_string(&refusal(150)).unwrap()).await;
    for _ in 0..3 {
        state.requests.flush_waiting_entries().await;
    }
    store(serde_json::to_string(&refusal(151)).unwrap()).await;
    for _ in 0..2 {
        state.requests.flush_waiting_entries().await;
    }
    for n in 0..152 {
        assert_eq!(logs.count(&format!("refusal {n}.")), 1, "refusal {n}");
    }
    assert_eq!(logs.count("Denied"), 1);
    assert_eq!(logs.count("cannot be read back by this version"), 1);
}

async fn types_waiting(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar("SELECT event::jsonb ->> 'type' FROM unwritten_audit ORDER BY id")
        .fetch_all(pool)
        .await
        .unwrap()
}

/// Agents can cause refusals for as long as the log takes nothing, and a full disk would stop
/// revocations.
#[tokio::test]
async fn refusals_past_the_limit_are_counted_and_ends_of_access_are_all_kept() {
    const MOST: usize = 20;
    let _fewer = let_fewer_entries_wait(MOST.try_into().unwrap());
    let (broker, token) = asked().await;
    let state = broker.state();
    break_audit_log(&state.pool).await;
    for n in 0..MOST + 3 {
        assert!(state.audit.append_late(refusal(n)).await);
    }
    state.requests.deny(&token).await.unwrap();
    // What a trigger of the database stores.
    sqlx::query("INSERT INTO unwritten_audit (event, took_effect_at) VALUES ($1, 5)")
        .bind(serde_json::to_string(&refusal(5000)).unwrap())
        .execute(&state.pool)
        .await
        .unwrap();
    for n in MOST + 3..MOST + 7 {
        assert!(state.audit.append_late(refusal(n)).await);
    }

    let waiting = unwritten_entries(&state.pool).await.unwrap();
    assert_eq!(waiting.len(), MOST + 3);
    assert_eq!(waiting[MOST - 1], refusal(MOST - 1));
    let AuditEvent::Error { message, .. } = &waiting[MOST] else {
        panic!("{:?}", waiting[MOST]);
    };
    assert!(message.starts_with("7 entries since "), "{message}");
    assert_eq!(types_waiting(&state.pool).await[MOST + 1], "denied");
    assert_eq!(waiting[MOST + 2], refusal(5000));

    repair_audit_log(&state.pool).await;
    within_hang("the entries being written", async {
        while state.requests.unwritten_entry_count().await.unwrap() > 0 {
            state.requests.flush_waiting_entries().await;
        }
    })
    .await;
    warden_broker::audit::verify(&state.pool).await.unwrap();
    // There is room again.
    break_audit_log(&state.pool).await;
    assert!(state.audit.append_late(refusal(1007)).await);
    assert_eq!(
        unwritten_entries(&state.pool).await.unwrap(),
        [refusal(1007)]
    );
}

#[tokio::test]
async fn a_thousand_refusals_wait_before_any_is_only_counted() {
    let (broker, _token) = asked().await;
    let state = broker.state();
    break_audit_log(&state.pool).await;
    sqlx::query(
        "INSERT INTO unwritten_audit (event, took_effect_at, counted) \
         SELECT $1, 5, 0 FROM generate_series(1, 999)",
    )
    .bind(serde_json::to_string(&refusal(0)).unwrap())
    .execute(&state.pool)
    .await
    .unwrap();
    for n in 1..4 {
        assert!(state.audit.append_late(refusal(n)).await);
    }
    let waiting = unwritten_entries(&state.pool).await.unwrap();
    assert_eq!(waiting.len(), 1001);
    assert_eq!(waiting[999], refusal(1));
    let AuditEvent::Error { message, .. } = &waiting[1000] else {
        panic!("{:?}", waiting[1000]);
    };
    assert!(message.starts_with("2 entries since "), "{message}");
}

/// Rows that this version cannot read, as after a downgrade, are more than one pass reads.
#[tokio::test]
async fn entries_behind_many_that_can_never_be_written_are_written() {
    let (broker, token) = asked().await;
    let state = broker.state();
    sqlx::query(
        "INSERT INTO unwritten_audit (event, took_effect_at) \
         SELECT '{\"type\":\"newer\"}', 5 FROM generate_series(1, 450)",
    )
    .execute(&state.pool)
    .await
    .unwrap();
    break_audit_log(&state.pool).await;
    state.requests.deny(&token).await.unwrap();
    state.requests.flush_waiting_entries().await;
    repair_audit_log(&state.pool).await;
    within_hang("the denial being written", async {
        while state.requests.unwritten_entry_count().await.unwrap() > 450 {
            state.requests.flush_waiting_entries().await;
        }
    })
    .await;
    assert_eq!(broker.audit_events("denied").await.len(), 1);
}

/// A crash while the database hangs would leave no trace of it otherwise.
#[tokio::test]
async fn an_entry_is_in_the_servers_log_while_the_database_hangs() {
    let logs = Logs::capture();
    let (broker, _token) = asked().await;
    let audit = broker.state().audit.clone();
    assert!(audit.append_late(refusal(0)).await);
    // As written, and not as missing.
    assert_eq!(logs.count("refusal 0."), 1);
    assert_eq!(logs.count("ERROR"), 0);

    let pool = &broker.state().pool;
    let held = hold_write_lock(pool).await;
    let recording = tokio::spawn(async move { audit.append_late(refusal(1)).await });
    until_lock_awaited(pool).await;
    assert_eq!(logs.count("refusal 1."), 0);
    pass(TOLD_AFTER).await;
    within_hang("the entry in the server's log", async {
        while logs.count("refusal 1.") == 0 {
            assert!(
                !recording.is_finished(),
                "it was logged only once it failed"
            );
            tokio::task::yield_now().await;
        }
    })
    .await;
    held.rollback().await.unwrap();
    assert!(recording.await.unwrap());
}

/// Neither the counts of one limiter nor the limiters wait for each other then: only the first
/// would be in the server's log before the broker is gone.
#[tokio::test]
async fn every_limiter_has_its_counts_in_the_servers_log_when_a_stop_finds_a_hang() {
    let logs = Logs::capture();
    let broker = TestBroker::new().await;
    let audit = &broker.state().audit;
    let throttles = AuditThrottles::default();
    let nothing_at_once = Allowance {
        per_key: 0,
        overall: None,
    };
    let held = |key: usize, _: u64| refusal(key);
    for keys in [[1, 2], [3, 4]] {
        let limiter = throttles.throttle("tests", nothing_at_once, Summary::PerKey(held));
        for key in keys {
            limiter.record(audit, &key, 1000, 1, refusal(0)).await;
        }
    }
    let pool = &broker.state().pool;
    let lock = hold_write_lock(pool).await;
    // As long as a stop waits for them.
    let stop = Duration::from_secs(2);
    let flushing = tokio::time::timeout(stop, throttles.flush(audit, 1001, true));
    let flushed = stop_with_the_lock_held(pool, flushing).await;
    assert!(flushed.is_err(), "the database hangs");
    for key in 1..=4 {
        assert_eq!(logs.count(&format!("refusal {key}.")), 1, "{key}");
    }
    lock.rollback().await.unwrap();
}

/// What is held back is only in memory.
#[tokio::test]
async fn held_counts_are_in_the_servers_log_when_a_stop_finds_a_database_that_hangs() {
    let logs = Logs::capture();
    let (broker, _token) = asked().await;
    let requests = &broker.state().requests;
    let bot = AgentName::try_from("bot".to_owned()).unwrap();
    // The second is held back.
    for goal in ["first", "second"] {
        let request = TestBroker::relay_request(goal, Window::M15);
        requests.create(&bot, request).await.map(drop).unwrap_err();
    }
    let before = logs.count("RequestLimited");
    let pool = &broker.state().pool;
    let held = hold_write_lock(pool).await;
    let soon = give_up_on_the_lock_soon();
    assert!(!broker.state().audit.append_late(refusal(0)).await);
    drop(soon);
    stop_with_the_lock_held(pool, requests.flush_held_at_shutdown()).await;
    assert_eq!(logs.count("RequestLimited"), before + 1);
    held.rollback().await.unwrap();
}
