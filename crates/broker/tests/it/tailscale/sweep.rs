//! The identities that calls left at Tailscale, which the broker deletes later.

use http::StatusCode;
use warden_broker::testkit::TEST_START;
use warden_broker::testkit::tailscale::ISSUER_URL;
use warden_broker::testkit::wait::until;

use super::calls::{CREATE, Calls, DEVICES, EXCHANGE, SCOPES, devices};
use super::ceiling::Sweep;

/// The subject of a child of warden's.
fn subject(request: char) -> String {
    format!("warden:tailscale:call:{}", request.to_string().repeat(32))
}

fn is_there(calls: &Calls, id: &str) -> bool {
    calls.children().iter().any(|child| child.id == id)
}

/// Have the next broker delete the only child, which the dead one left, with the audit entries
/// `told` in the end.
async fn next_broker_sweeps(calls: &Calls, told: &[&str]) {
    let child = calls.children()[0].id.clone();
    calls.broker.clock.advance(600);
    let sweep = Sweep::start(&calls.broker);
    calls.childless().await;
    sweep.stop().await;
    let history = calls.history().await;
    assert!(!history.contains("may still work"), "{history}");
    let events = calls.broker.audit_events("tailscale_child").await;
    let outcomes: Vec<_> = events
        .iter()
        .map(|event| event["outcome"].as_str().unwrap())
        .collect();
    assert_eq!(outcomes, told);
    let request = calls.request_id().await;
    for event in &events {
        assert_eq!(event["child"], child.as_str());
        assert_eq!(event["request_id"], request.as_str());
    }
}

/// The broker dies after it sent the call and before it deletes the child.
#[tokio::test]
async fn a_child_left_by_a_dead_broker_is_deleted_by_the_next() {
    let mut calls = Calls::new(SCOPES).await;
    let operation = calls.approved(&devices()).await;
    let gate = calls.fake.hold_next("/devices");
    let die = async {
        until("the call", || calls.sent(DEVICES).len() == 1).await;
        // It gets no further than asking for the token to delete the child with.
        let _never_opened = calls.fake.hold_next(EXCHANGE);
        gate.open();
    };
    let list = devices();
    let (sent, ()) = tokio::join!(calls.send(&operation, &list), die);
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    // For the ceiling, then for the call: the parent, its child, and the parent again.
    until("the deletion", || calls.exchanged().len() == 4).await;
    calls.broker = calls.broker.restart().await;
    assert_eq!(calls.deletions(), 0);
    let history = calls.history().await;
    assert!(history.contains("Its token may still work"), "{history}");
    next_broker_sweeps(&calls, &["created", "swept"]).await;
}

/// The broker dies after Tailscale made the child and before it learns that.
#[tokio::test]
async fn a_child_that_a_dead_broker_never_knew_is_deleted_by_the_next() {
    let mut calls = Calls::new(SCOPES).await;
    let operation = calls.approved(&devices()).await;
    let _never_opened = calls.fake.hold_next(CREATE);
    let list = devices();
    tokio::select! {
        answer = calls.send(&operation, &list) => panic!("answered: {}", answer.body),
        () = until("the child", || calls.children().len() == 1) => {}
    }
    calls.broker = calls.broker.restart().await;
    calls
        .rows("child_id IS NULL AND deleted_at IS NULL", 1)
        .await;
    // Nobody got a token of it.
    let history = calls.history().await;
    assert!(!history.contains("may still work"), "{history}");
    next_broker_sweeps(&calls, &["swept"]).await;
}

#[tokio::test]
async fn the_child_of_a_call_under_way_is_left() {
    let calls = Calls::new(SCOPES).await;
    let operation = calls.approved(&devices()).await;
    let gate = calls.fake.hold_next("/devices");
    let list = devices();
    let call = calls.send(&operation, &list);
    let sweep = async {
        until("the call", || calls.sent(DEVICES).len() == 1).await;
        let child = calls.children()[0].id.clone();
        // Listed after the child, so once it is gone the sweep has passed that.
        let clock = &calls.broker.clock;
        clock.set(TEST_START - 600);
        let old = calls.fake.add_identity(ISSUER_URL, &subject('a'));
        clock.set(TEST_START);
        let sweep = Sweep::start(&calls.broker);
        until("the old one is deleted", || !is_there(&calls, &old)).await;
        sweep.stop().await;
        assert!(is_there(&calls, &child));
        gate.open();
    };
    let (sent, ()) = tokio::join!(call, sweep);
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    calls.childless().await;
}

/// A call can still be using it.
#[tokio::test]
async fn a_child_younger_than_ten_minutes_is_left() {
    let calls = Calls::unread(SCOPES).await;
    let old = calls.fake.add_identity(ISSUER_URL, &subject('a'));
    calls.broker.clock.advance(1);
    let young = calls.fake.add_identity(ISSUER_URL, &subject('b'));
    calls.broker.clock.advance(599);
    let sweep = Sweep::start(&calls.broker);
    until("the old one is deleted", || !is_there(&calls, &old)).await;
    sweep.stop().await;
    calls.settled().await;
    assert!(is_there(&calls, &young));
}

#[tokio::test]
async fn an_identity_that_is_not_wardens_is_never_deleted() {
    let calls = Calls::unread(SCOPES).await;
    let request = "a".repeat(32);
    let theirs = [
        ("https://other.example.org", subject('a')),
        (ISSUER_URL, format!("example:tailscale:call:{request}")),
        (ISSUER_URL, format!("warden:tailscale:{request}")),
        (ISSUER_URL, "warden:tailscale:call:*".to_owned()),
    ]
    .map(|(issuer, subject)| calls.fake.add_identity(issuer, &subject));
    // Listed after the others, so once it is gone the sweep has passed them.
    let own = calls.fake.add_identity(ISSUER_URL, &subject('b'));
    calls.broker.clock.advance(3600);
    let sweep = Sweep::start(&calls.broker);
    until("warden's own is deleted", || !is_there(&calls, &own)).await;
    sweep.stop().await;
    calls.settled().await;
    for id in &theirs {
        assert!(is_there(&calls, id), "{id}");
    }
}

/// Doctor's part is in `doctor/tests/tailscale.rs`.
#[tokio::test]
async fn a_sweep_that_tailscale_refuses_changes_nothing() {
    let calls = Calls::unread(SCOPES).await;
    let left = calls.fake.add_identity(ISSUER_URL, &subject('a'));
    calls.broker.clock.advance(3600);
    calls.fake.fail_next("/keys", 403);
    let sweep = Sweep::start(&calls.broker);
    until("the refused sweep", || calls.listings() == 1).await;
    calls.settled().await;
    assert!(is_there(&calls, &left));
    assert_eq!(calls.broker.audit_events("tailscale_child").await.len(), 0);

    // The next one is a minute later, and not ten.
    calls.broker.clock.advance(60);
    until("the next sweep", || !is_there(&calls, &left)).await;
    assert_eq!(calls.listings(), 2);
    sweep.stop().await;
}
