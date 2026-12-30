//! The answered request once a later call has its approval and did not send it yet: what ends the
//! answer ends that call, and what its app is told of each.

use super::super::endings::{Cause, happen};
use super::super::github::approver::Approver;
use super::super::in_line;
use super::*;

/// A later call that has the approval of an answered one, and was not sent.
struct Carried<'a> {
    app: TestLauncher<'a>,
    launch: TestLaunch,
    /// The bytes of the call, which are those of both.
    bytes: Vec<u8>,
    answered: Asked,
    operation: Id,
}

async fn carried<'a>(broker: &'a TestBroker, upstream: &HttpsUpstream) -> Carried<'a> {
    let (app, launch) = reader(broker, upstream).await;
    let (asked, bytes) = reading(&launch);
    let answered = left(broker, &launch, &asked).await;
    approve(broker, &answered.link).await;
    let later = by_pass(broker, &launch, &again(&launch, &asked)).await;
    let (operation, _) = later.unwrap();
    assert_eq!(approved_operations(broker).await, 1);
    // The entry for the ring is written after the answer, and would wait in line as well.
    broker.wait_for_audit_kind("notified", 1).await;
    Carried {
        app,
        launch,
        bytes,
        answered,
        operation,
    }
}

/// The owner revokes the answered request.
async fn revoke(broker: &TestBroker, call: &Carried<'_>) -> TestResponse {
    let path = format!("/requests/{}/revoke", call.answered.request);
    broker.post_json(&path, &json!({})).await
}

/// The later call sends its bytes.
async fn send(broker: &TestBroker, call: &Carried<'_>) -> TestResponse {
    use_it(broker, &call.launch, &call.operation, &call.bytes).await
}

/// The later call was ended by `by`, and cannot be sent.
async fn is_ended(broker: &TestBroker, upstream: &HttpsUpstream, call: &Carried<'_>, by: &str) {
    assert_eq!(approved_operations(broker).await, 0);
    let answer = send(broker, call).await;
    refused(&answer, StatusCode::CONFLICT, "ended");
    let status = told(broker, &call.launch, &call.operation).await;
    assert_eq!(status["status"], "revoked", "{status}");
    assert_eq!(status["ended"]["by"], by, "{status}");
    assert!(upstream.received().is_empty());
}

#[tokio::test]
async fn revoking_the_answered_request_stops_the_call_that_has_its_approval() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let call = carried(&broker, &upstream).await;
    let revoked = revoke(&broker, &call).await;
    assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.body);
    is_ended(&broker, &upstream, &call, "owner").await;
    // It is over now, and there is nothing more to revoke.
    let revoked = revoke(&broker, &call).await;
    assert_eq!(revoked.status, StatusCode::CONFLICT, "{}", revoked.body);
}

/// The call that has the approval is sent, or the owner is told that it is revoked, and never both.
#[tokio::test]
async fn a_revoke_of_the_answer_and_a_send_at_once_leave_one_of_the_two() {
    for revoked_first in [true, false] {
        let upstream = HttpsUpstream::start().await;
        let broker = TestBroker::new().await;
        let call = carried(&broker, &upstream).await;
        let (revoking, sending) = (revoke(&broker, &call), send(&broker, &call));
        let (revoked, sent) = if revoked_first {
            in_line(&broker, revoking, sending).await
        } else {
            let (sent, revoked) = in_line(&broker, sending, revoking).await;
            (revoked, sent)
        };
        if revoked_first {
            assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.body);
            refused(&sent, StatusCode::CONFLICT, "ended");
            is_ended(&broker, &upstream, &call, "owner").await;
        } else {
            assert_eq!(revoked.status, StatusCode::CONFLICT, "{}", revoked.body);
            assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
            assert_eq!(upstream.received().len(), 1);
        }
    }
}

/// A retry that takes the pass as the owner revokes the answer.
#[tokio::test]
async fn a_revoke_and_a_retry_at_once_leave_nothing_to_send() {
    for retried_first in [true, false] {
        let upstream = HttpsUpstream::start().await;
        let broker = TestBroker::new().await;
        let (_app, launch) = reader(&broker, &upstream).await;
        let (asked, _) = reading(&launch);
        let call = left(&broker, &launch, &asked).await;
        approve(&broker, &call.link).await;
        broker.wait_for_audit_kind("notified", 1).await;
        let retry = again(&launch, &asked);
        let retrying = by_pass(&broker, &launch, &retry);
        let path = format!("/requests/{}/revoke", call.request);
        let nothing = json!({});
        let revoking = broker.post_json(&path, &nothing);
        let (retried, revoked) = if retried_first {
            in_line(&broker, retrying, revoking).await
        } else {
            let (revoked, retried) = in_line(&broker, revoking, retrying).await;
            (retried, revoked)
        };
        assert_eq!(retried.is_some(), retried_first);
        assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.body);
        assert_eq!(approved_operations(&broker).await, 0, "{retried_first}");
    }
}

/// The later call has no trust of its own: it rests on that in the app and in whoever answered.
#[tokio::test]
async fn a_removal_stops_the_call_that_has_the_approval() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let call = carried(&broker, &upstream).await;
    let named = (&call.launch, &call.operation);
    happen(Cause::AppRemoved, &call.app, &broker, named, None).await;
    assert_eq!(approved_operations(&broker).await, 0);
    let answer = send(&broker, &call).await;
    refused(&answer, StatusCode::GONE, "launch_over");
    assert!(upstream.received().is_empty());

    let broker = TestBroker::new().await;
    let call = carried(&broker, &upstream).await;
    let passkey: String = sqlx::query_scalar("SELECT passkey_id FROM launch_passes")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    Approver::Passkey(passkey).remove(&broker).await;
    is_ended(&broker, &upstream, &call, "approver removed").await;
}

/// The later call is one of its own to the app, which can withdraw that. Withdrawing the answered
/// one, such as to tidy up after the retry, does not take the retry back.
#[tokio::test]
async fn the_app_withdraws_the_later_call_by_its_own_name() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let call = carried(&broker, &upstream).await;
    for (operation, left) in [(&call.answered.operation, 1), (&call.operation, 0)] {
        let named = json!({"generation": call.launch.generation, "operation": operation});
        let answer = call.launch.post(&broker, "/v1/launch/cancel", &named).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        assert_eq!(approved_operations(&broker).await, left);
    }
}

/// What the app is told of the approval of `call`, if that became a pass.
async fn pass_told(broker: &TestBroker, launch: &TestLaunch, call: &Asked) -> Value {
    let status = told(broker, launch, &call.operation).await;
    assert_eq!(status["status"], "revoked", "{status}");
    assert_eq!(status["ended"]["by"], "caller timeout", "{status}");
    status["pass"].clone()
}

#[tokio::test]
async fn the_status_of_an_answered_call_says_what_its_approval_covers() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let entries = may_call(&[("GET", "/v1/status")]);
    let other = TestLauncher::new(&broker, "other-app", &entries).await;
    let (app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let call = left(&broker, &launch, &asked).await;
    let ends_at = broker.clock.now() + PASS_SECS;
    approve(&broker, &call.link).await;
    let open = json!({"ends_at": ends_at});
    assert_eq!(pass_told(&broker, &launch, &call).await, open);

    // Neither another app nor another launch of this one learns of it.
    for stranger in [
        other.register(&launch.session).await,
        app.register(&launch.session).await,
    ] {
        let named = json!({"generation": stranger.generation, "operation": call.operation});
        let answer = stranger.post(&broker, "/v1/launch/status", &named).await;
        refused(&answer, StatusCode::NOT_FOUND, "not_found");
    }

    broker.clock.advance(PASS_SECS - 1);
    assert_eq!(pass_told(&broker, &launch, &call).await, open);
    let later = by_pass(&broker, &launch, &again(&launch, &asked)).await;
    let (operation, request) = later.unwrap();
    let used = json!({"ends_at": ends_at, "used_by": request});
    assert_eq!(pass_told(&broker, &launch, &call).await, used);
    // The later call has an approval of its own, and gives no pass.
    let status = told(&broker, &launch, &operation).await;
    assert_eq!(status["status"], "approved", "{status}");
    assert_eq!(status["pass"], Value::Null, "{status}");
    // What was used stays used.
    broker.clock.advance(1);
    assert_eq!(pass_told(&broker, &launch, &call).await, used);
}

/// Once nothing can use the approval any more, there is no word of it.
#[tokio::test]
async fn the_status_of_an_answered_call_names_no_pass_that_is_over() {
    let upstream = HttpsUpstream::start().await;
    for what in ["time", "revoked", "approver"] {
        let broker = TestBroker::new().await;
        let (_app, launch) = reader(&broker, &upstream).await;
        let (asked, _) = reading(&launch);
        let call = left(&broker, &launch, &asked).await;
        approve(&broker, &call.link).await;
        match what {
            "time" => broker.clock.advance(PASS_SECS),
            "revoked" => {
                let path = format!("/requests/{}/revoke", call.request);
                let revoked = broker.post_json(&path, &json!({})).await;
                assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.body);
            }
            // By another process, which this broker is not told of.
            _ => {
                sqlx::query("DELETE FROM passkeys")
                    .execute(broker.operator())
                    .await
                    .unwrap();
            }
        }
        assert_eq!(
            pass_told(&broker, &launch, &call).await,
            Value::Null,
            "{what}"
        );
    }
}
