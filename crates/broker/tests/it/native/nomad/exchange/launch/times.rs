//! How long a call waits for the owner and how long its approval lasts, by the broker's clock.

use std::time::Duration;

use warden_broker::agents;

use super::requests::answer;
use super::{Fixture, StatusCode, TEST_START, Value, json, operation, request};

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
    assert_eq!(f.broker.audit_events("request_unheard").await.len(), 1);
    assert_eq!(f.broker.audit_events("proxy_launch_closed").await.len(), 1);
    assert_eq!(requests.sweep_launches().await.unwrap(), 0);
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
