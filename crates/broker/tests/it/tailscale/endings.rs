//! How a call ends that something goes wrong with: what the agent and the owner are told, and
//! that its child is deleted.

use http::StatusCode;
use serde_json::json;
use warden_broker::testkit::wait::until;

use super::calls::{Calls, SCOPES, devices};
use super::ceiling::{Sweep, kept_of};

const DEVICES: &str = "/api/v2/tailnet/-/devices";
/// Where a child is made. The fake takes the end of a path.
const CREATE: &str = "/keys";
const EXCHANGE: &str = "/token-exchange";

/// The call `devices()` that a refusal of Tailscale's stopped with `status`, which the agent and
/// the owner are told.
async fn not_sent(path: &str, status: u16) -> Calls {
    let calls = Calls::new(SCOPES).await;
    let operation = calls.approved(&devices()).await;
    calls.fake.fail_next(path, status);
    let sent = calls.send(&operation, &devices()).await;
    assert_eq!(sent.status, StatusCode::SERVICE_UNAVAILABLE);
    let said = format!(
        "Not sent: Tailscale refused warden's own login ({status}). Nothing was changed, and you \
         can ask again."
    );
    assert!(sent.body.contains(&said), "{}", sent.body);
    let history = calls.history().await.replace("&#39;", "'");
    assert!(history.contains(&said), "{history}");
    assert_eq!(calls.sent(DEVICES).len(), 0);
    calls
}

#[tokio::test]
async fn a_refused_parent_exchange_is_not_sent_with_its_status() {
    let calls = not_sent(EXCHANGE, 401).await;
    assert_eq!(calls.created().len(), 0);
    calls.childless().await;
    // Nothing is left that stops the next one.
    let sent = calls.run(&devices()).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    calls.childless().await;
}

#[tokio::test]
async fn a_429_on_create_is_not_sent() {
    let calls = not_sent(CREATE, 429).await;
    // Warden does not try again by itself.
    assert_eq!(calls.created().len(), 1);
    calls.childless().await;
}

/// Tailscale does not say whether it made the child, so the broker looks for one.
#[tokio::test]
async fn an_error_on_create_is_not_sent_and_the_child_is_looked_for() {
    let calls = not_sent(CREATE, 503).await;
    calls.settled().await;
    assert_eq!(calls.created().len(), 1);
    // None was there. Tailscale can still be about to make it, so the record stays open, but
    // nobody has a token of it.
    calls
        .rows("child_id IS NULL AND deleted_at IS NULL", 1)
        .await;
    let history = calls.history().await;
    assert!(!history.contains("may still work"), "{history}");

    // One that it made without saying which.
    let calls = Calls::new(SCOPES).await;
    let operation = calls.approved(&devices()).await;
    calls.fake.answer_next(CREATE, &json!({"message":"made"}));
    let sent = calls.send(&operation, &devices()).await;
    assert!(sent.body.contains("Not sent"), "{}", sent.body);
    assert_eq!(calls.sent(DEVICES).len(), 0);
    calls.childless().await;
    assert_eq!(calls.deletions(), 1);
}

#[tokio::test]
async fn a_scope_the_ceiling_lost_is_not_sent_and_names_the_scope() {
    let calls = Calls::new(SCOPES).await;
    let operation = calls.approved(&devices()).await;
    calls
        .fake
        .change(&calls.parent, &["federated_keys", "dns:read"], &[]);
    let sent = calls.send(&operation, &devices()).await;
    assert_eq!(sent.status, StatusCode::SERVICE_UNAVAILABLE);
    let said = "Not sent: warden may not give devices:core:read in Tailscale. Nothing was \
                changed, and you can ask again.";
    assert!(sent.body.contains(said), "{}", sent.body);
    let history = calls.history().await;
    assert!(history.contains(said), "{history}");
    assert_eq!(calls.sent(DEVICES).len(), 0);
    calls.childless().await;
    // What the parent holds now is read at once, so the next one never reaches the owner.
    calls.settled().await;
    let kept = kept_of(&calls.broker).await.unwrap();
    assert!(!kept.scopes.contains("devices:core"));
    let refused = calls.create(&devices()).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert!(refused.body.contains("may not be given devices:core:read"));
}

/// The broker knows it before it asks Tailscale for anything.
#[tokio::test]
async fn a_scope_that_the_broker_saw_go_is_named_without_a_child() {
    let calls = Calls::new(SCOPES).await;
    let operation = calls.approved(&devices()).await;
    calls
        .fake
        .change(&calls.parent, &["federated_keys", "dns:read"], &[]);
    calls.read_ceiling().await;
    let sent = calls.send(&operation, &devices()).await;
    assert!(
        sent.body.contains("may not give devices:core:read"),
        "{}",
        sent.body
    );
    assert_eq!(calls.created().len(), 0);
    let history = calls.history().await;
    assert!(
        history.contains("may not give devices:core:read"),
        "{history}"
    );
    calls.childless().await;
}

#[tokio::test]
async fn a_revocation_in_flight_still_deletes_the_child() {
    let calls = Calls::new(SCOPES).await;
    let operation = calls.approved(&devices()).await;
    let gate = calls.fake.hold_next("/devices");
    let list = devices();
    let send = calls.send(&operation, &list);
    let revoke = async {
        until("the call", || calls.sent(DEVICES).len() == 1).await;
        assert_eq!(calls.children().len(), 1);
        calls.revoke(&operation).await;
    };
    let (answer, ()) = tokio::join!(send, revoke);
    assert_ne!(answer.status, StatusCode::OK, "{}", answer.body);
    calls.childless().await;
    gate.open();
}

/// The launcher goes away while the broker makes the child, and the call was not sent.
#[tokio::test]
async fn a_caller_timeout_before_the_call_deletes_the_child() {
    let calls = Calls::new(SCOPES).await;
    let operation = calls.approved(&devices()).await;
    let gate = calls.fake.hold_next(CREATE);
    let list = devices();
    let send = calls.send(&operation, &list);
    tokio::select! {
        answer = send => panic!("answered: {}", answer.body),
        () = until("the child", || calls.children().len() == 1) => {}
    }
    gate.open();
    calls.rows("deleted_at IS NOT NULL", 1).await;
    assert_eq!(calls.children().len(), 0);
    assert_eq!(calls.sent(DEVICES).len(), 0);
}

#[tokio::test]
async fn a_failed_delete_is_retried_and_history_says_the_token_may_work() {
    let calls = Calls::new(SCOPES).await;
    calls.fail_deletions();
    let sent = calls.run(&devices()).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    calls.settled().await;
    assert_eq!(calls.deletions(), 2);
    let history = calls.history().await;
    assert!(
        history.contains("Completed. Its token may still work until "),
        "{history}"
    );

    // The sweep has the last word, once no call can still use it.
    calls.broker.clock.advance(600);
    let sweep = Sweep::start(&calls.broker);
    calls.childless().await;
    sweep.stop().await;
    let history = calls.history().await;
    assert!(history.contains("Completed"), "{history}");
    assert!(!history.contains("may still work"), "{history}");
}
