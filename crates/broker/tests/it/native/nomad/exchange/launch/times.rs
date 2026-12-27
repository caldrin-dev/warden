//! How long a call waits for the owner and how long its approval lasts, by the broker's clock.

use std::time::Duration;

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
    for end in [End::Closed, End::Lapsed, End::AgentRevoked, End::Restarted] {
        let mut f = Fixture::new().await;
        let (reference, url, _) = f.propose().await;
        // Renewed for the last time after 15 minutes, approved after 27.
        f.wait(15).await;
        f.broker.clock.advance(750);
        f.approve(&url).await;
        let send = json!({"operation_b64":reference["operation_b64"],"request":request()});
        match end {
            End::Closed => {
                let closed = f.post("close", &json!({"generation":f.generation})).await;
                assert!(closed.status.is_success(), "{}", closed.body);
            }
            End::Lapsed => f.broker.clock.advance(150),
            End::AgentRevoked => {
                let pool = &f.broker.state().pool;
                let agent = "launcher".parse().unwrap();
                agents::revoke(pool, &agent, TEST_START).await.unwrap();
            }
            End::Restarted => f.broker = f.broker.restart().await,
        }
        answer(&f);
        let answered = f.post("use", &send).await;
        assert!(!answered.status.is_success(), "{end:?}: {}", answered.body);
        assert!(f.upstream.received().is_empty(), "{end:?}");
    }
}

/// The owner had their time and did not answer, whatever else happened before the sweep.
#[tokio::test]
async fn a_request_whose_time_was_over_expired_whatever_ends_it() {
    for end in [End::Closed, End::Lapsed, End::AgentRevoked, End::Restarted] {
        let mut f = Fixture::new().await;
        let (_, url, _) = f.propose().await;
        f.broker.clock.advance(1800);
        let requests = f.broker.state().requests.clone();
        match end {
            End::Closed => {
                let closed = f.post("close", &json!({"generation":f.generation})).await;
                assert!(closed.status.is_success(), "{}", closed.body);
            }
            End::Lapsed => assert_eq!(requests.sweep_launches().await.unwrap(), 1),
            End::AgentRevoked => {
                let agent = "launcher".parse().unwrap();
                requests.revoke_agent(&agent).await.unwrap();
            }
            End::Restarted => f.broker = f.broker.restart().await,
        }
        let ended_at_once = matches!(end, End::AgentRevoked | End::Restarted);
        let swept = f.broker.state().requests.sweep_expired().await.unwrap();
        assert_eq!(swept, u64::from(!ended_at_once), "{end:?}");

        let stored: (String, String) = sqlx::query_as("SELECT status, ended_by FROM requests")
            .fetch_one(&f.broker.state().pool)
            .await
            .unwrap();
        assert_eq!(stored, ("expired".into(), "no answer".into()), "{end:?}");
        let page = f.broker.get(&url).await;
        let said = "You did not answer within 30 minutes.";
        assert!(page.body.contains(said), "{end:?}: {}", page.body);
        f.broker.state().requests.flush_waiting_entries().await;
        assert_eq!(f.broker.audit_events("expired").await.len(), 1, "{end:?}");
        let others = f.broker.audit_events("request_ended").await;
        assert!(others.is_empty(), "{end:?}: {others:?}");
    }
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
    let f = Fixture::new().await;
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
