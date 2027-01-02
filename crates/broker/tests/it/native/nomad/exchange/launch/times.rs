//! How long a call waits for the owner and how long its approval lasts, by the broker's clock.

use std::time::Duration;

use futures_util::future::join_all;
use warden_broker::agents;
use warden_broker::testkit::{HungCommits, wait_for_audit_kind};

use super::requests::answer;
use super::{Fixture, StatusCode, TEST_START, Value, json, operation, request, within_hang};

/// Ask for a call and have the owner approve it after 25 minutes. Returns how to send it.
async fn approved_late(f: &Fixture) -> Value {
    let (reference, url, _) = f.propose().await;
    f.wait(25).await;
    f.approve(&url).await;
    json!({"operation_b64":reference["operation_b64"],"request":request()})
}

#[tokio::test]
async fn approved_after_25_minutes_is_sent() {
    let f = Fixture::new().await;
    let send = approved_late(&f).await;
    // Its last second.
    f.broker.clock.advance(299);
    answer(&f);
    assert_eq!(f.post("use", &send).await.status, StatusCode::OK);
    assert_eq!(f.post("use", &send).await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn not_sent_5_minutes_after_approval() {
    let f = Fixture::new().await;
    let send = approved_late(&f).await;
    f.broker.clock.advance(300);
    answer(&f);
    assert_eq!(f.post("use", &send).await.status, StatusCode::FORBIDDEN);
    assert!(f.upstream.received().is_empty());
    let reference = json!({"operation_b64":send["operation_b64"]});
    assert_eq!(f.status(&reference).await, "expired");
}

/// What ends an approval before its time.
#[derive(Debug, Clone, Copy)]
enum End {
    Closed,
    Lapsed,
    AgentRevoked,
    Restarted,
}

#[tokio::test]
async fn a_late_approval_is_worth_nothing_once_its_launch_or_agent_ends() {
    let launches = Fixture::several(4).await;
    let proposed = join_all(launches.iter().map(Fixture::propose)).await;
    // Renewed for the last time after 15 minutes, approved after 27.
    let clock = launches[0].broker.clock.clone();
    clock.advance(800);
    join_all(launches.iter().map(Fixture::renew)).await;
    clock.advance(100);
    join_all(launches.iter().map(Fixture::renew)).await;
    clock.advance(750);
    let mut sends = Vec::new();
    for (f, (reference, url, _)) in launches.iter().zip(&proposed) {
        f.approve(url).await;
        sends.push(json!({"operation_b64":reference["operation_b64"],"request":request()}));
    }
    let refused = async |f: &Fixture, send: &Value, end: End| {
        answer(f);
        let answered = f.post("use", send).await;
        assert!(!answered.status.is_success(), "{end:?}: {}", answered.body);
        assert!(f.upstream.received().is_empty(), "{end:?}");
    };
    let four: [Fixture; 4] = launches.try_into().ok().unwrap();
    let [closed, revoked, lapsed, restarted] = four;
    let done = closed
        .post("close", &json!({"generation":closed.generation}))
        .await;
    assert!(done.status.is_success(), "{}", done.body);
    refused(&closed, &sends[0], End::Closed).await;
    agents::revoke(&revoked.broker.state().pool, &revoked.agent, TEST_START)
        .await
        .unwrap();
    refused(&revoked, &sends[1], End::AgentRevoked).await;
    // The approvals have 150 seconds left after this, and only one of the launches has.
    restarted.renew().await;
    clock.advance(150);
    refused(&lapsed, &sends[2], End::Lapsed).await;
    drop((closed, revoked, lapsed));
    let reference = json!({"operation_b64":sends[3]["operation_b64"]});
    assert_eq!(restarted.status(&reference).await, "approved");
    let restarted = restarted.restarted().await;
    refused(&restarted, &sends[3], End::Restarted).await;
}

/// The owner had their time and did not answer, whatever else happened before the sweep.
#[tokio::test]
async fn a_request_whose_time_was_over_expired_whatever_ends_it() {
    let launches = Fixture::several(3).await;
    let proposed = join_all(launches.iter().map(Fixture::propose)).await;
    let [closed, lapsed, revoked] = &launches[..] else {
        unreachable!("three launches")
    };
    let state = closed.broker.state();
    closed.broker.clock.advance(1800);
    let done = closed
        .post("close", &json!({"generation":closed.generation}))
        .await;
    assert!(done.status.is_success(), "{}", done.body);
    state.requests.revoke_agent(&revoked.agent).await.unwrap();
    assert_eq!(state.requests.sweep_launches().await.unwrap(), 1);
    // The revoked agent's ended at once.
    assert_eq!(stored(lapsed).await.0, "pending");
    assert_eq!(stored(closed).await.0, "pending");
    assert_eq!(stored(revoked).await.0, "expired");
    assert_eq!(state.requests.sweep_expired().await.unwrap(), 2);
    for ((f, (_, url, _)), end) in
        launches
            .iter()
            .zip(&proposed)
            .zip([End::Closed, End::Lapsed, End::AgentRevoked])
    {
        assert_unanswered(f, url, end).await;
    }

    let last = closed.another("restarted").await;
    let (_, url, _) = last.propose().await;
    last.broker.clock.advance(1800);
    drop(launches);
    let last = last.restarted().await;
    let requests = &last.broker.state().requests;
    assert_eq!(requests.sweep_expired().await.unwrap(), 0);
    assert_unanswered(&last, &url, End::Restarted).await;
    assert_eq!(last.broker.audit_events("expired").await.len(), 4);
    let others = last.broker.audit_events("request_ended").await;
    assert!(others.is_empty(), "{others:?}");
}

/// The status of the one request of `f`, and what ended it.
async fn stored(f: &Fixture) -> (String, Option<String>) {
    sqlx::query_as("SELECT status, ended_by FROM requests WHERE agent = $1")
        .bind(f.launcher())
        .fetch_one(&f.broker.state().pool)
        .await
        .unwrap()
}

/// Assert that the one request of `f`, with its page at `url`, ended because the owner did not
/// answer, although `end` came before the sweep.
async fn assert_unanswered(f: &Fixture, url: &str, end: End) {
    let expired = ("expired".to_owned(), Some("no answer".to_owned()));
    assert_eq!(stored(f).await, expired, "{end:?}");
    let page = f.broker.get(url).await;
    let said = "You did not answer within 30 minutes.";
    assert!(page.body.contains(said), "{end:?}: {}", page.body);
    f.broker.state().requests.flush_waiting_entries().await;
    let id: String = sqlx::query_scalar("SELECT id FROM requests WHERE agent = $1")
        .bind(f.launcher())
        .fetch_one(&f.broker.state().pool)
        .await
        .unwrap();
    let entries = f.broker.audit_events("expired").await;
    let entries = entries.iter().filter(|entry| entry["id"] == id);
    assert_eq!(entries.count(), 1, "{end:?}");
}

#[tokio::test]
async fn a_lapsed_lease_ends_waiting_and_approved_operations() {
    let f = Fixture::new().await;
    f.broker.clock.advance(890);
    let (waiting, waiting_url, digest) = f.propose().await;
    let (approved, url, _) = f.propose().await;
    f.approve(&url).await;
    let finish = super::recorded::signed(&f, &waiting_url, &digest).await;
    let requests = &f.broker.state().requests;
    assert_eq!(requests.sweep_launches().await.unwrap(), 0);
    f.broker.clock.advance(10);

    // From then on, not only from the next sweep.
    assert_eq!(f.status(&approved).await, "revoked");
    let path = format!("{waiting_url}/finish");
    let late = f.broker.post_json(&path, &finish).await;
    assert!(!late.status.is_success(), "{}", late.body);
    assert_eq!(f.status(&waiting).await, "pending");

    assert_eq!(requests.sweep_launches().await.unwrap(), 1);
    assert_eq!(f.status(&waiting).await, "cancelled");
    assert_eq!(f.status(&approved).await, "revoked");
    let events = f.broker.audit_events("request_ended").await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["by"], "launch not renewed");
    assert_eq!(f.broker.audit_events("proxy_launch_closed").await.len(), 1);
    assert_eq!(requests.sweep_launches().await.unwrap(), 0);
}

#[tokio::test]
async fn a_damaged_launch_holds_up_the_end_of_no_other() {
    let f = Fixture::new().await;
    let (damaged, url, _) = f.propose().await;
    f.approve(&url).await;
    let pool = &f.broker.state().pool;
    for table in ["proxy_launches", "proxy_operations"] {
        let sql = format!("UPDATE {table} SET generation = 'damaged'");
        let changed = sqlx::query(sqlx::AssertSqlSafe(sql)).execute(pool).await;
        assert_eq!(changed.unwrap().rows_affected(), 1, "{table}");
    }
    // Another launch, made by registering what the damaged record no longer says.
    f.renew().await;
    let (waiting, _, _) = f.propose().await;
    f.broker.clock.advance(900);
    let requests = &f.broker.state().requests;
    assert_eq!(requests.sweep_launches().await.unwrap(), 1);
    assert_eq!(f.status(&waiting).await, "cancelled");
    answer(&f);
    let send = json!({"operation_b64":damaged["operation_b64"],"request":request()});
    let answered = f.post("use", &send).await;
    assert!(!answered.status.is_success(), "{}", answered.body);
    assert!(f.upstream.received().is_empty());
}

/// Wait until a change waits for the broker's write lock.
async fn until_a_change_waits(f: &Fixture) {
    within_hang("a change waiting for the write lock", async {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM pg_locks,
                 (SELECT hashtextextended(current_schema(), 0) AS key) AS k
             WHERE locktype = 'advisory' AND NOT granted AND objsubid = 1
             AND ((classid::bigint << 32) | objid::bigint) = k.key)",
        )
        .fetch_one(&f.broker.state().pool)
        .await
        .unwrap()
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

#[tokio::test]
async fn a_lease_renewed_in_its_last_second_is_not_ended() {
    // The renewal that hangs, the sweep and what looks at them each need a session.
    let f = Box::pin(Fixture::with_sessions(4, Some(2))).await;
    f.broker.clock.advance(899);
    let (waiting, _, _) = f.propose().await;
    let state = f.broker.state();
    wait_for_audit_kind(&state.pool, "notified", 1).await;
    let hung = HungCommits::new(&state.pool, "audit_entries").await;
    let ((), ended, ()) = tokio::join!(
        f.renew(),
        async {
            // The sweep still reads the lease that the renewal replaces.
            hung.until_hung(1).await;
            f.broker.clock.advance(1);
            state.requests.sweep_launches().await
        },
        async {
            until_a_change_waits(&f).await;
            hung.let_go(i64::MAX).await;
        }
    );
    assert_eq!(ended.unwrap(), 0);
    assert_eq!(f.status(&waiting).await, "pending");
    assert!(f.broker.holds_calls());
}

#[tokio::test]
async fn protocol_1_ends_with_its_lease() {
    let f = Fixture::speaking(None).await;
    f.broker.clock.advance(400);
    let create = json!({"generation":f.generation,"request":request()});
    let created = f.post("create", &create).await;
    let encoded = created.json()["operation_b64"].clone();
    let op = operation(&encoded);
    assert_eq!(op.scope().dispatch_before, TEST_START + 900);
    assert_eq!(op.scope().end_before, TEST_START + 900);
    let url = f.broker.capture.next().await.url;
    f.broker.clock.advance(499);
    assert_eq!(f.broker.get(url.path()).await.status, StatusCode::OK);
    f.broker.clock.advance(1);
    let requests = &f.broker.state().requests;
    requests.sweep_expired().await.unwrap();
    assert_eq!(f.broker.get(url.path()).await.status, StatusCode::NOT_FOUND);
    let reference = json!({"operation_b64":encoded});
    assert_eq!(f.status(&reference).await, "expired");
    assert_eq!(
        f.post("create", &create).await.status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn an_agent_revoked_from_the_command_line_leaves_no_call_behind() {
    let f = Fixture::new().await;
    let (_, url, _) = f.propose().await;
    let state = f.broker.state();
    let agent = "launcher".parse().unwrap();
    agents::revoke(&state.pool, &agent, TEST_START)
        .await
        .unwrap();
    // The page shows the bytes.
    let shown = async || f.broker.get(&url).await.body.contains("namespace=build");
    assert!(shown().await);
    state.requests.sweep_launches().await.unwrap();
    assert!(!shown().await);
}

#[tokio::test]
async fn a_launcher_that_stops_asking_is_not_listening() {
    let f = Fixture::new().await;
    let (reference, _, _) = f.propose().await;
    let requests = f.broker.state().requests.clone();
    let at_once = requests.with_unheard_after(Duration::ZERO);
    // One that never asked waits until its deadline.
    assert_eq!(at_once.cancel_unheard().await.unwrap(), 0);
    assert_eq!(f.status(&reference).await, "pending");
    assert_eq!(at_once.cancel_unheard().await.unwrap(), 1);
    assert_eq!(f.status(&reference).await, "cancelled");
}
