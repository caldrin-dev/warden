//! How a call ends that something goes wrong with: what the agent and the owner are told, and
//! that its child is deleted.

use http::StatusCode;
use serde_json::json;
use warden_broker::testkit::tailscale::ISSUER_URL;
use warden_broker::testkit::wait::until;
use warden_broker::testkit::{TEST_START, break_audit_log, repair_audit_log};

use super::calls::{CREATE, Calls, DEVICES, EXCHANGE, SCOPES, devices, request};
use super::ceiling::{Sweep, kept_of};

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

/// Warden logs in for none of the tool's own logins, so it does not say that it could not.
#[tokio::test]
async fn a_login_of_the_tool_that_cannot_be_set_up_is_not_told_as_a_login_of_wardens() {
    let login = request("POST", "/api/v2/oauth/token-exchange", "client_id=a&jwt=b");
    // The target is read before the approval is used, which refuses the call, and again to set
    // the call up.
    let mut reads = 0;
    let calls = Calls::new(SCOPES).await;
    let sent = loop {
        calls.broker.backend.fail_tailscale_reads_after(usize::MAX);
        let operation = calls.approved(&login).await;
        calls.broker.backend.fail_tailscale_reads_after(reads);
        let sent = calls.send(&operation, &login).await;
        if sent.body.contains("Not sent: ") {
            break sent;
        }
        reads += 1;
        assert!(reads < 10, "{}", sent.body);
    };
    assert_eq!(sent.status, StatusCode::SERVICE_UNAVAILABLE);
    let said = "Not sent: warden could not set the call up. Nothing was changed, and you can ask \
                again.";
    assert!(sent.body.contains(said), "{}", sent.body);
    let history = calls.history().await;
    assert!(history.contains(said), "{history}");
    assert!(!history.contains("could not log in"), "{history}");
    assert_eq!(calls.sent(EXCHANGE).len(), 0);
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
                changed. You can ask again once warden's parent identity there has it.";
    assert!(sent.body.contains(said), "{}", sent.body);
    let history = calls.history().await.replace("&#39;", "'");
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
    let _often = warden_broker::testkit::look_at_calls_every(50);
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

/// Tailscale made the child and gives no token of it, so none can still work, also while the
/// child is there.
#[tokio::test]
async fn a_refused_child_exchange_is_not_sent_and_no_token_may_work() {
    let calls = Calls::new(SCOPES).await;
    let operation = calls.approved(&devices()).await;
    let refuse = async || {
        calls.fake.fail_next(EXCHANGE, 429);
        calls.fail_deletion(500, &[]);
    };
    let sent = calls.send_with(&operation, &devices(), refuse).await;
    let said = "Not sent: Tailscale refused warden's own login (429). Nothing was changed, and \
                you can ask again.";
    assert!(sent.body.contains(said), "{}", sent.body);
    assert!(!sent.body.contains("may still work"), "{}", sent.body);
    assert_eq!(calls.sent(DEVICES).len(), 0);
    calls.settled().await;
    assert_eq!(calls.children().len(), 1);
    let history = calls.history().await.replace("&#39;", "'");
    assert!(history.contains(said), "{history}");
    assert!(!history.contains("may still work"), "{history}");

    calls.broker.clock.advance(60);
    let sweep = Sweep::start(&calls.broker);
    calls.childless().await;
    sweep.stop().await;
}

/// An error of Tailscale's own does not say that there is no token.
#[tokio::test]
async fn an_error_on_the_child_exchange_says_that_a_token_may_work() {
    let calls = Calls::new(SCOPES).await;
    let operation = calls.approved(&devices()).await;
    let fail = async || {
        calls.fake.fail_next(EXCHANGE, 503);
        calls.fail_deletion(500, &[]);
    };
    let sent = calls.send_with(&operation, &devices(), fail).await;
    assert!(sent.body.contains("Not sent: "), "{}", sent.body);
    calls.settled().await;
    let history = calls.history().await;
    assert!(history.contains("Its token may still work"), "{history}");
    assert_eq!(calls.sent(DEVICES).len(), 0);
}

/// Without a record of the child, nobody could tell what its token is of.
#[tokio::test]
async fn a_child_that_cannot_be_recorded_gets_no_token_and_is_deleted() {
    let calls = Calls::new(SCOPES).await;
    let operation = calls.approved(&devices()).await;
    let pool = &calls.broker.state().pool;
    let fail = async || break_audit_log(pool).await;
    let sent = calls.send_with(&operation, &devices(), fail).await;
    assert_ne!(sent.status, StatusCode::OK, "{}", sent.body);
    calls.settled().await;
    assert_eq!(calls.children().len(), 0);
    assert_eq!(calls.sent(DEVICES).len(), 0);
    let mut exchanged = calls.exchanged();
    exchanged.retain(|client| *client != calls.parent);
    assert_eq!(exchanged, Vec::<String>::new());
    repair_audit_log(pool).await;
}

/// The owner of the item changes it while the broker makes the child.
#[tokio::test]
async fn a_target_that_changes_before_the_call_sends_nothing() {
    let calls = Calls::new(SCOPES).await;
    let operation = calls.approved(&devices()).await;
    let other = calls.fake.add_parent(SCOPES, &["tag:ci", "tag:web"]);
    let gate = calls.fake.hold_next(CREATE);
    let change = async {
        until("the child", || calls.children().len() == 2).await;
        let target = calls.fake.target(&other);
        calls
            .broker
            .backend
            .set_tailscale("tailnet-01", Some(target));
        gate.open();
    };
    let list = devices();
    let (sent, ()) = tokio::join!(calls.send(&operation, &list), change);
    assert_ne!(sent.status, StatusCode::OK, "{}", sent.body);
    calls.rows("deleted_at IS NOT NULL", 1).await;
    let left: Vec<String> = calls.children().into_iter().map(|c| c.id).collect();
    assert_eq!(left, [other]);
    assert_eq!(calls.sent(DEVICES).len(), 0);
}

/// What Tailscale refused a moment ago it refuses again, so the next try is the sweep's.
#[tokio::test]
async fn a_failed_delete_is_tried_again_after_a_minute() {
    let calls = Calls::new(SCOPES).await;
    calls.fail_deletion(500, &[]);
    let sent = calls.run(&devices()).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    calls.settled().await;
    assert_eq!(calls.deletions(), 1);
    let history = calls.history().await;
    assert!(
        history.contains("Completed. Its token may still work until "),
        "{history}"
    );

    let sweep = Sweep::start(&calls.broker);
    until("the first sweep", || calls.listings() == 1).await;
    calls.settled().await;
    assert_eq!(calls.deletions(), 1);
    calls.broker.clock.advance(60);
    calls.childless().await;
    assert_eq!(calls.deletions(), 2);
    sweep.stop().await;
    let history = calls.history().await;
    assert!(history.contains("Completed"), "{history}");
    assert!(!history.contains("may still work"), "{history}");
}

/// Each try reads the 1Password item and the ceilings first, so not every second.
#[tokio::test]
async fn a_delete_waits_a_minute_even_if_tailscale_asks_for_less() {
    let calls = Calls::new(SCOPES).await;
    calls.fail_deletion(429, &[("retry-after", "0")]);
    assert_eq!(calls.run(&devices()).await.status, StatusCode::OK);
    calls.settled().await;
    assert_eq!(calls.deletions(), 1);

    calls.broker.clock.advance(59);
    let sweep = Sweep::start(&calls.broker);
    until("the first sweep", || calls.listings() == 1).await;
    calls.settled().await;
    assert_eq!(calls.deletions(), 1);
    calls.broker.clock.advance(1);
    calls.childless().await;
    sweep.stop().await;
}

/// Two targets can be the same tailnet, so one sweep can see a child twice. The clock goes on
/// between the two.
#[tokio::test]
async fn a_refused_deletion_is_not_tried_again_by_the_same_sweep() {
    let calls = Calls::new(SCOPES).await;
    let second = calls.fake.target(&calls.parent);
    calls
        .broker
        .backend
        .set_tailscale("tailnet-02", Some(second));
    calls.fail_deletion(500, &[]);
    assert_eq!(calls.run(&devices()).await.status, StatusCode::OK);
    calls.settled().await;
    let child = calls.children()[0].id.clone();
    // Listed after the child, and left to the second target: once it is gone, that is done.
    let clock = &calls.broker.clock;
    clock.set(TEST_START - 600);
    let subject = format!("warden:tailscale:call:{}", "b".repeat(32));
    let last = calls.fake.add_identity(ISSUER_URL, &subject);
    calls.fake.fail_next(&last, 500);

    clock.set(TEST_START + 60);
    let headers = [("retry-after", "600")];
    calls.fake.fail_next_with_headers(&child, 429, &headers);
    let gate = calls.fake.hold_next(&child);
    let sweep = Sweep::start(&calls.broker);
    until("the sweep's deletion", || calls.deletions() == 2).await;
    clock.advance(30);
    gate.open();
    let is_there = |id: &str| calls.children().iter().any(|child| child.id == id);
    until("the last is deleted", || !is_there(&last)).await;
    sweep.stop().await;
    assert!(is_there(&child));
    // The call's own, that of the first target, and two of the last.
    assert_eq!(calls.deletions(), 4);
}

/// Whichever step of the deletion Tailscale limits, and if the sweep's try is refused too.
#[tokio::test]
async fn a_delete_waits_as_long_as_tailscale_asks() {
    let calls = Calls::new(SCOPES).await;
    let operation = calls.approved(&devices()).await;
    let gate = calls.fake.hold_next("/devices");
    let limit = async {
        until("the call", || calls.sent(DEVICES).len() == 1).await;
        let headers = [("retry-after", "120")];
        calls.fake.fail_next_with_headers(EXCHANGE, 429, &headers);
        gate.open();
    };
    let list = devices();
    let (sent, ()) = tokio::join!(calls.send(&operation, &list), limit);
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    calls.settled().await;
    assert_eq!(calls.deletions(), 0);

    calls.broker.clock.advance(119);
    let sweep = Sweep::start(&calls.broker);
    until("the first sweep", || calls.listings() == 1).await;
    calls.settled().await;
    assert_eq!(calls.deletions(), 0);
    let child = calls.children()[0].id.clone();
    let headers = [("retry-after", "Thu, 01 Jan 2099 00:00:00 GMT")];
    calls.fake.fail_next_with_headers(&child, 429, &headers);
    calls.broker.clock.advance(1);
    until("the refused deletion", || calls.deletions() == 1).await;
    calls.settled().await;
    assert_eq!(calls.children().len(), 1);
    // Never longer than until the next sweep.
    calls.broker.clock.advance(600);
    calls.childless().await;
    sweep.stop().await;
}
