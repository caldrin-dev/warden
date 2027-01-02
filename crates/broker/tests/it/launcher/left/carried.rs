//! The answered request once a later call has its approval: what ends the answer ends that call, and
//! what its app is told of each.

use warden_broker::testkit::look_at_calls_every;
use warden_broker::testkit::upstream::{Gate, Scripted};

use super::super::endings::{Cause, happen};
use super::super::github::approver::Approver;
use super::super::github::held::until_called;
use super::super::in_line;
use super::super::services::STATUS;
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
    carried_by(broker, app, launch).await
}

/// As [`carried`], for calls of `launch`.
async fn carried_by<'a>(
    broker: &'a TestBroker,
    app: TestLauncher<'a>,
    launch: TestLaunch,
) -> Carried<'a> {
    let (asked, bytes) = reading(&launch);
    let answered = left(broker, &launch, &asked).await;
    approve(broker, &answered.link).await;
    let later = by_pass(broker, &launch, &again(&launch, &asked)).await;
    let (operation, _) = later.unwrap();
    assert_eq!(approved_operations(broker).await, 1);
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

/// The service holds its answer to the call until the gate opens.
fn holds_the_answer(upstream: &HttpsUpstream) -> Gate {
    let gate = Gate::new();
    upstream.script_route(STATUS, Scripted::with_body(200, "up").held_by(&gate));
    gate
}

/// What the audit log says became of the later call, after its approval, and who did that.
async fn became(broker: &TestBroker, call: &Carried<'_>) -> Vec<(String, Option<String>)> {
    let mut entries = broker.audit_events("proxy_operation").await;
    entries.retain(|entry| {
        entry["operation"] == json!(call.operation) && entry["outcome"] != "approved"
    });
    let word = |value: &Value| value.as_str().map(str::to_owned);
    let changes = entries.iter();
    changes
        .map(|entry| (word(&entry["outcome"]).unwrap(), word(&entry["by"])))
        .collect()
}

/// The owner stopped the later call as it was being sent, and `sent` is what its app got: nobody knows
/// whether the service carried it out, and nothing sends it again.
async fn is_cut(broker: &TestBroker, call: &Carried<'_>, sent: &TestResponse) {
    refused(sent, StatusCode::BAD_GATEWAY, "uncertain");
    let status = told(broker, &call.launch, &call.operation).await;
    assert_eq!(status["status"], "uncertain", "{status}");
    let owner = Some("owner".to_owned());
    assert_eq!(
        became(broker, call).await,
        [("consumed".to_owned(), None), ("stopped".to_owned(), owner)]
    );
    refused(&send(broker, call).await, StatusCode::CONFLICT, "conflict");
    // It is over now, and there is nothing more to revoke.
    let revoked = revoke(broker, call).await;
    assert_eq!(revoked.status, StatusCode::CONFLICT, "{}", revoked.body);
}

#[tokio::test]
async fn revoking_the_answered_request_stops_the_later_call_as_it_is_sent() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let call = carried(&broker, &upstream).await;
    // It never opens: only the revocation ends the call.
    let _gate = holds_the_answer(&upstream);
    let revoking = async {
        until_called(&upstream).await;
        let revoked = revoke(&broker, &call).await;
        assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.body);
        assert_eq!(
            revoked.json()["message"],
            "Revoked. If the call was already sent, the service may have carried it out."
        );
    };
    let (sent, ()) = tokio::join!(send(&broker, &call), revoking);
    is_cut(&broker, &call, &sent).await;
    assert_eq!(upstream.received().len(), 1);
}

/// What was answered stays so, and the owner is told that there was nothing left to revoke.
#[tokio::test]
async fn revoking_the_answered_request_leaves_a_later_call_that_is_finished() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let call = carried(&broker, &upstream).await;
    let sent = send(&broker, &call).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    let state = async || {
        let status = told(&broker, &call.launch, &call.operation).await;
        (
            status,
            became(&broker, &call).await,
            passes_of(&broker).await,
        )
    };
    let before = state().await;
    assert_eq!(before.0["status"], "completed", "{}", before.0);
    let done = ["consumed", "completed"].map(|what| (what.to_owned(), None));
    assert_eq!(before.1, done);
    let revoked = revoke(&broker, &call).await;
    assert_eq!(revoked.status, StatusCode::CONFLICT, "{}", revoked.body);
    assert_eq!(
        revoked.json()["error"],
        "this is over already, so there was nothing to revoke. History shows how it ended"
    );
    assert_eq!(state().await, before);
}

/// The owner is told that the answer is revoked, and the call that has the approval is stopped, before
/// it is sent or as it is.
#[tokio::test]
async fn a_revoke_of_the_answer_and_a_send_at_once_stop_the_call() {
    let upstream = HttpsUpstream::start().await;
    // Two of them wait in line for the lock that a third one has.
    let broker = TestBroker::with_sessions(3, TestBroker::new()).await;
    let _sooner = look_at_calls_every(50);
    let (app, launch) = reader(&broker, &upstream).await;
    let app = app.kept();
    let mut scenes = broker.into_scenes().await;
    for revoked_first in [true, false] {
        let broker = scenes.next().await;
        upstream.forget();
        let call = carried_by(&broker, app.on(&broker), launch.clone()).await;
        // So that the call cannot be over before the revocation has its turn.
        let _gate = holds_the_answer(&upstream);
        let (revoking, sending) = (revoke(&broker, &call), send(&broker, &call));
        let (revoked, sent) = if revoked_first {
            in_line(&broker, revoking, sending).await
        } else {
            let (sent, revoked) = in_line(&broker, sending, revoking).await;
            (revoked, sent)
        };
        assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.body);
        if revoked_first {
            refused(&sent, StatusCode::CONFLICT, "ended");
            is_ended(&broker, &upstream, &call, "owner").await;
        } else {
            is_cut(&broker, &call, &sent).await;
        }
    }
}

/// A retry that takes the pass as the owner revokes the answer.
#[tokio::test]
async fn a_revoke_and_a_retry_at_once_leave_nothing_to_send() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let mut scenes = broker.into_scenes().await;
    for retried_first in [true, false] {
        let broker = scenes.next().await;
        upstream.forget();
        let (asked, _) = reading(&launch);
        let call = left(&broker, &launch, &asked).await;
        approve(&broker, &call.link).await;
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
    let (app, launch) = reader(&broker, &upstream).await;
    let app = app.kept();
    let mut scenes = broker.into_scenes().await;
    {
        let broker = scenes.next().await;
        let call = carried_by(&broker, app.on(&broker), launch.clone()).await;
        let named = (&call.launch, &call.operation);
        happen(Cause::AppRemoved, &call.app, &broker, named, None).await;
        assert_eq!(approved_operations(&broker).await, 0);
        let answer = send(&broker, &call).await;
        refused(&answer, StatusCode::GONE, "launch_over");
        assert!(upstream.received().is_empty());
    }
    let broker = scenes.next().await;
    let call = carried_by(&broker, app.on(&broker), launch).await;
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
    let other = TestLauncher::stored(&broker, "other-app", &entries).await;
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
    let broker = TestBroker::with_sessions(2, TestBroker::new()).await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let mut scenes = broker.into_scenes().await;
    for what in ["time", "revoked", "approver"] {
        let broker = scenes.next().await;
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
