//! What a clock that is wrong leaves of an app's calls, and what is ended by one.

use warden_broker::requests::FAR_FUTURE;
use warden_broker::testkit::upstream::Scripted;

use super::super::github::{ISSUES, mints};
use super::*;

/// That the approval of `operation` can still be used, once.
async fn is_sent(
    broker: &TestBroker,
    upstream: &HttpsUpstream,
    launch: &TestLaunch,
    operation: &Id,
) {
    mints(broker, upstream, &[("issues", "write")]);
    upstream.script_route(ISSUES, Scripted::with_body(201, "{}"));
    let answer = use_call(broker, launch, operation, &issue("a new one")).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let again = use_call(broker, launch, operation, &issue("a new one")).await;
    refused(&again, StatusCode::CONFLICT, "conflict");
    assert_eq!(calls(upstream).len(), 1);
}

/// Every lease and every approval would be over by such a clock. Nothing is sent meanwhile, and what
/// was asked for and approved is still there once the clock is right.
#[tokio::test]
async fn an_unusable_clock_ends_nothing_wrongly() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, APP, &["issues:write"]).await;
    let payload = issue("a new one");
    let (approved, _) = asked_until(State::Approved, Cause::Revoked, &broker, &launch).await;
    let (waiting, _) = asked_until(State::Waiting, Cause::Revoked, &broker, &launch).await;
    let before = [
        told(&broker, &launch, &approved).await,
        told(&broker, &launch, &waiting).await,
    ];
    let now = broker.clock.now();
    broker.clock.set(FAR_FUTURE);
    let answer = use_call(&broker, &launch, &approved, &payload).await;
    refused(&answer, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    let requests = &broker.state().requests;
    requests.sweep_expired().await.unwrap();
    assert_eq!(sweep(&broker).await, 0);
    assert_eq!(requests.cancel_unheard().await.unwrap(), 0);
    // The owner can still find it there and end it.
    let access = broker.get("/grants").await.body;
    let request = before[0]["request"].as_str().unwrap();
    assert!(access.contains(request), "{access}");

    broker.clock.set(now);
    let after = [
        told(&broker, &launch, &approved).await,
        told(&broker, &launch, &waiting).await,
    ];
    assert_eq!(after, before);
    assert!(broker.holds_calls());
    assert!(upstream.received().is_empty());
    is_sent(&broker, &upstream, &launch, &approved).await;
}

/// A restart ends what waits, as the broker does not hold it any more. It leaves an approval, as it
/// cannot tell whether that ended by itself before. The app has the bytes, so it can still use one
/// that did not.
#[tokio::test]
async fn a_restart_by_an_unusable_clock_leaves_an_approval_that_goes_on() {
    let (mut broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, APP, &["issues:write"]).await;
    let (approved, _) = asked_until(State::Approved, Cause::Revoked, &broker, &launch).await;
    let (waiting, _) = asked_until(State::Waiting, Cause::Revoked, &broker, &launch).await;
    let now = broker.clock.now();
    broker.clock.set(FAR_FUTURE);
    broker = broker.restart().await;
    broker.clock.set(now);
    let status = told(&broker, &launch, &waiting).await;
    assert_eq!(status["ended"]["by"].as_str(), RESTARTED, "{status}");
    let status = told(&broker, &launch, &approved).await;
    assert_eq!(status["status"], "approved", "{status}");
    is_sent(&broker, &upstream, &launch, &approved).await;
}

/// What ends a call for good does so by such a clock too, though nobody can tell then which calls
/// ended by themselves before.
#[tokio::test]
async fn what_is_ended_by_an_unusable_clock_stays_ended() {
    let mut cells = Vec::new();
    for (cause, used, by) in [
        (Cause::Cancelled, ENDED, AGENT),
        (Cause::Revoked, ENDED, OWNER),
        (Cause::LaunchClosed, OVER, CLOSED),
        (Cause::AppRemovedByCommand, OVER, CLOSED),
        (Cause::DeviceRemoved, ENDED, NO_APPROVER),
        (Cause::DeviceRemovedByCommand, ENDED, NO_APPROVER),
    ] {
        for is_restarted in [false, true] {
            let cell = Box::pin(stays_ended(cause, used, by, is_restarted));
            cells.push((format!("{cause:?}, restarted: {is_restarted}"), cell));
        }
    }
    each_holds(cells).await;
}

/// A restart with the right time after that is not what ended it.
async fn stays_ended(
    cause: Cause,
    (status, code): (u16, &str),
    by: Option<&str>,
    is_restarted: bool,
) {
    let (mut broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, APP, &["issues:write"]).await;
    let (operation, approver) = asked_until(State::Approved, cause, &broker, &launch).await;
    let request = told(&broker, &launch, &operation).await["request"].clone();
    let now = broker.clock.now();
    broker.clock.set(FAR_FUTURE);
    end_at_wrong_time(cause, &broker, (&launch, &operation), &request, approver).await;
    // A removed approver is on record at once. What status and History work out from the device
    // that is gone would say the same of a row that was left approved.
    if matches!(cause, Cause::DeviceRemoved | Cause::DeviceRemovedByCommand) {
        let (state, stored_by) = stored(&broker, &operation).await;
        assert_eq!((state.as_str(), stored_by.as_deref()), ("revoked", by));
    }
    broker.clock.set(now);
    if is_restarted {
        broker = broker.restart().await;
    }
    let answer = use_call(&broker, &launch, &operation, &issue("a new one")).await;
    refused(&answer, StatusCode::from_u16(status).unwrap(), code);
    // An app that is gone is told only that its launch is over.
    if cause != Cause::AppRemovedByCommand {
        let said = told(&broker, &launch, &operation).await;
        assert_eq!(said["ended"]["by"].as_str(), by, "{said}");
    }
    let history = broker.get("/history").await.body;
    let by = by.unwrap();
    assert!(history.contains(&format!("· {by}</span>")), "{history}");
    assert!(!history.contains("broker restarted"), "{history}");
    assert!(upstream.received().is_empty());
}

/// Have `cause` end the call that is named by its launch and its operation, of `request`. Nothing is
/// asked of the broker that needs a usable clock.
async fn end_at_wrong_time(
    cause: Cause,
    broker: &TestBroker,
    (launch, operation): (&TestLaunch, &Id),
    request: &serde_json::Value,
    approver: Option<Approver>,
) {
    let named = json!({"generation": launch.generation, "operation": operation});
    let answer = match cause {
        Cause::Cancelled => launch.post(broker, "/v1/launch/cancel", &named).await,
        Cause::LaunchClosed => {
            let end = json!({"generation": launch.generation});
            launch.post(broker, "/v1/launch/close", &end).await
        }
        Cause::Revoked => {
            let path = format!("/requests/{}/revoke", request.as_str().unwrap());
            broker.post_json(&path, &json!({})).await
        }
        Cause::DeviceRemoved | Cause::DeviceRemovedByCommand => {
            end_approver(cause, broker, approver).await;
            return;
        }
        _ => {
            let (name, now) = (APP.parse().unwrap(), broker.clock.now());
            let removed = remove_app(&broker.state().pool, &name, None, now).await;
            assert!(removed.is_ok());
            return;
        }
    };
    assert!(answer.status.is_success(), "{}", answer.body);
}
