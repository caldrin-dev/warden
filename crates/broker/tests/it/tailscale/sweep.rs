//! The identities that calls left at Tailscale, which the broker deletes later.

use http::StatusCode;
use warden_broker::testkit::tailscale::ISSUER_URL;
use warden_broker::testkit::wait::until;

use super::calls::{Calls, SCOPES, devices};
use super::ceiling::Sweep;

/// The subject of a child of warden's.
fn subject(request: char) -> String {
    format!("warden:tailscale:call:{}", request.to_string().repeat(32))
}

fn is_there(calls: &Calls, id: &str) -> bool {
    calls.children().iter().any(|child| child.id == id)
}

/// The broker is gone before it can delete the child of a call that was sent.
#[tokio::test]
async fn a_child_left_by_a_dead_broker_is_deleted_at_start() {
    let calls = Calls::new(SCOPES).await;
    let operation = calls.approved(&devices()).await;
    calls.fail_deletions();
    let sent = calls.send(&operation, &devices()).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    until("both tries", || calls.deletions() == 2).await;
    let child = calls.children()[0].id.clone();
    let history = calls.history().await;
    assert!(history.contains("Its token may still work"), "{history}");

    calls.broker.clock.advance(600);
    let sweep = Sweep::start(&calls.broker);
    calls.childless().await;
    sweep.stop().await;
    let history = calls.history().await;
    assert!(!history.contains("may still work"), "{history}");
    let events = calls.broker.audit_events("tailscale_child").await;
    let told: Vec<_> = events
        .iter()
        .map(|event| event["outcome"].as_str().unwrap())
        .collect();
    assert_eq!(told, ["created", "swept"]);
    let request = calls.request_id().await;
    for event in &events {
        assert_eq!(event["child"], child.as_str());
        assert_eq!(event["request_id"], request.as_str());
    }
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
    let listed = || {
        let mut made = calls.fake.calls();
        made.retain(|call| call.method == "GET" && call.path_and_query.ends_with("/keys"));
        made.len()
    };
    until("the refused sweep", || listed() == 1).await;
    calls.settled().await;
    assert!(is_there(&calls, &left));
    assert_eq!(calls.broker.audit_events("tailscale_child").await.len(), 0);

    // The next one is ten minutes later.
    calls.broker.clock.advance(600);
    until("the next sweep", || !is_there(&calls, &left)).await;
    assert_eq!(listed(), 2);
    sweep.stop().await;
}
