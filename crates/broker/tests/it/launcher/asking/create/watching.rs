//! What a launcher learns of a call that it asked for, and who else learns nothing of it.

use futures_util::StreamExt as _;
use futures_util::stream::FuturesUnordered;
use warden_broker::load::{MAX_WAITS_PER_AGENT, MAX_WAITS_PER_LAUNCH};
use warden_broker::testkit::CapturingNotifier;

use super::*;
use crate::common::still::StillClock;

mod approving;
mod ending;
mod held;

const STATUS: &str = "/v1/launch/status";
const CANCEL: &str = "/v1/launch/cancel";

/// Post to `path` what names `operation` of `launch`.
async fn name_call(
    broker: &TestBroker,
    launch: &TestLaunch,
    path: &str,
    operation: &Id,
) -> TestResponse {
    let named = json!({"generation": launch.generation, "operation": operation});
    launch.post(broker, path, &named).await
}

/// What `launch` is told of `operation` at once.
async fn told(broker: &TestBroker, launch: &TestLaunch, operation: &Id) -> Value {
    let answer = name_call(broker, launch, STATUS, operation).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    answer.json()
}

/// What `launch` is told of `operation` by a call that waits for `secs` at most.
async fn waited(
    broker: &TestBroker,
    launch: &TestLaunch,
    operation: &Id,
    secs: u8,
) -> TestResponse {
    let named = json!({"generation": launch.generation, "operation": operation, "wait": secs});
    launch.post(broker, STATUS, &named).await
}

/// Return once a client waits for `request`.
async fn until_heard(broker: &TestBroker, request: &RequestId) {
    let is_heard = "SELECT listened FROM requests WHERE id = $1";
    within_hang("a client that waits", async {
        while !sqlx::query_scalar::<_, bool>(is_heard)
            .bind(request.as_str())
            .fetch_one(&broker.state().pool)
            .await
            .unwrap()
        {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

/// Close `launch` by its credential.
async fn close(broker: &TestBroker, launch: &TestLaunch) {
    let end = json!({"generation": launch.generation});
    let answer = launch.post(broker, "/v1/launch/close", &end).await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
}

/// A new call of `launch`, and the token of the link that the owner got for it.
async fn rung(broker: &TestBroker, launch: &TestLaunch) -> (Id, RequestId, String) {
    let before = broker.capture.rung().len();
    let (operation, request, _) = waiting(&create_new(broker, launch).await);
    until_rung(broker, before + 1).await;
    let link = CapturingNotifier::token(broker.capture.rung().last().unwrap());
    (operation, request, link)
}

/// The operation of `call`, which the test kit stored.
async fn operation_of(broker: &TestBroker, call: &TestCall) -> Id {
    let slot: String = sqlx::query_scalar("SELECT dedupe_key FROM requests WHERE id = $1")
        .bind(call.request.as_str())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    slot.rsplit('|').next().unwrap().parse().unwrap()
}

#[tokio::test]
async fn a_launcher_is_told_where_its_call_stands() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let (denied, denied_request, link) = rung(&broker, &launch).await;
    let expected = json!({"status": "pending", "request": denied_request});
    assert_eq!(told(&broker, &launch, &denied).await, expected);
    assert_eq!(broker.deny(&link).await.status, StatusCode::OK);
    let expected = json!({"status": "denied", "request": denied_request,
                          "ended": {"by": "owner", "reason": "the owner denied it"}});
    assert_eq!(told(&broker, &launch, &denied).await, expected);

    let (expired, expired_request, _) = rung(&broker, &launch).await;
    broker.clock.advance(LEASE - 1);
    assert_eq!(told(&broker, &launch, &expired).await["status"], "pending");
    assert_eq!(renew(&broker, &launch).await.status, StatusCode::OK);
    broker.clock.advance(1);
    let expected = json!({"status": "expired", "request": expired_request,
                          "ended": {"by": "no answer",
                                    "reason": "the owner did not answer within 15 minutes"}});
    assert_eq!(told(&broker, &launch, &expired).await, expected);

    // It is told also when nothing more can be asked for.
    let (open, open_request, _) = rung(&broker, &launch).await;
    launcher.enrol(&json!([])).await;
    assert_eq!(told(&broker, &launch, &open).await["status"], "pending");
    close(&broker, &launch).await;
    let expected = json!({"status": "cancelled", "request": open_request,
                          "ended": {"by": "launch closed",
                                    "reason": "its launch ended before the owner decided"}});
    assert_eq!(told(&broker, &launch, &open).await, expected);
}

/// No route approves one yet. What is told of one comes from the ledger, and sends nothing.
#[tokio::test]
async fn an_approved_call_says_until_when_it_may_be_sent() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let call = launcher.ask_call(&launch, "POST", ISSUES, "issues:write");
    let call = call.await.unwrap();
    let operation = operation_of(&broker, &call).await;
    launcher.approve_call(&call).await;
    let before = told(&broker, &launch, &operation).await;
    let expected = json!({"status": "approved", "request": call.request,
                          "use_before": before["use_before"]});
    assert_eq!(before, expected);
    assert!(before["use_before"].as_i64().unwrap() > broker.clock.now());
    close(&broker, &launch).await;
    let expected = json!({"status": "revoked", "request": call.request,
                          "ended": {"by": "launch closed",
                                    "reason": "its launch ended after it was approved"}});
    assert_eq!(told(&broker, &launch, &operation).await, expected);
}

#[tokio::test]
async fn a_status_call_waits_for_a_change() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let (denied, request, link) = rung(&broker, &launch).await;
    let deny = async {
        until_heard(&broker, &request).await;
        assert_eq!(broker.deny(&link).await.status, StatusCode::OK);
    };
    // The change wakes it: nothing moves the clock on.
    let still = StillClock::new();
    let (answer, ()) = tokio::join!(waited(&broker, &launch, &denied, 30), deny);
    drop(still);
    assert_eq!(answer.json()["status"], "denied", "{}", answer.body);

    // The end of the launch is one too. The app closes it, not whoever waits.
    let (open, request, _) = rung(&broker, &launch).await;
    let end = json!({"generation": launch.generation});
    let end = async {
        until_heard(&broker, &request).await;
        let answer = launcher.post("/v1/launch/close", &end).await;
        assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
    };
    let still = StillClock::new();
    let (answer, ()) = tokio::join!(waited(&broker, &launch, &open, 30), end);
    drop(still);
    assert_eq!(answer.json()["ended"]["by"], "launch closed");
}

#[tokio::test]
async fn a_status_call_waits_no_longer_than_it_says() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let (operation, request, _) = waiting(&create_new(&broker, &launch).await);
    let answer = waited(&broker, &launch, &operation, 31).await;
    refused(&answer, StatusCode::BAD_REQUEST, "invalid");
    let _still = StillClock::new();
    let pass = async {
        until_heard(&broker, &request).await;
        // A timer rounds its end up.
        tokio::time::advance(Duration::from_secs(21)).await;
    };
    let (answer, ()) = tokio::join!(waited(&broker, &launch, &operation, 20), pass);
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.json()["status"], "pending");
}

#[tokio::test]
async fn an_app_can_have_so_many_status_calls_wait() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let (operation, _, _) = waiting(&create_new(&broker, &launch).await);
    let waits = &broker.api_load().waits;
    let _held: Vec<_> = (0..MAX_WAITS_PER_AGENT)
        .map(|_| waits.try_acquire(&"desk-app".parse().unwrap()).unwrap())
        .collect();
    let answer = waited(&broker, &launch, &operation, 30).await;
    refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
    // An answer at once takes no place.
    assert_eq!(
        told(&broker, &launch, &operation).await["status"],
        "pending"
    );
}

/// One launch leaves places to the others of its app.
#[tokio::test]
async fn a_launch_can_have_so_many_status_calls_wait() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let sibling = launcher.register(&Id::random()).await;
    let (operation, _, _) = waiting(&create_new(&broker, &launch).await);
    let (of_sibling, request, link) = rung(&broker, &sibling).await;
    let _still = StillClock::new();
    let mut answers: FuturesUnordered<_> = (0..=MAX_WAITS_PER_LAUNCH)
        .map(|_| waited(&broker, &launch, &operation, 30))
        .collect();
    let answer = within_hang("a refused status call", answers.next()).await;
    refused(&answer.unwrap(), StatusCode::TOO_MANY_REQUESTS, "busy");
    // The others still wait.
    let deny = async {
        until_heard(&broker, &request).await;
        assert_eq!(broker.deny(&link).await.status, StatusCode::OK);
    };
    let (answer, ()) = tokio::join!(waited(&broker, &sibling, &of_sibling, 30), deny);
    assert_eq!(answer.json()["status"], "denied", "{}", answer.body);
    assert_eq!(answers.len(), MAX_WAITS_PER_LAUNCH);
}

/// An app is told so with a code, as of all else. An agent is told as on every other route.
#[tokio::test]
async fn an_unusable_clock_has_a_code_for_apps() {
    let broker = TestBroker::new().await;
    let bearer = broker.add_agent(AGENT).await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let (operation, _, _) = waiting(&create_new(&broker, &launch).await);
    let asked = launch.asking(&broker, &issue("a title")).await;
    let before = left(&broker).await;
    let now = broker.clock.now();
    broker.clock.set(i64::MAX / 2);
    for answer in [
        create(&broker, &launch, &asked).await,
        name_call(&broker, &launch, STATUS, &operation).await,
    ] {
        refused(&answer, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    }
    for path in [CREATE, STATUS] {
        let answer = broker.api_post_json(&bearer, path, &json!({})).await;
        assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE, "{path}");
        assert_eq!(answer.json().get("code"), None, "{path}");
        assert!(answer.body.contains("clock"), "{path}: {}", answer.body);
    }
    broker.clock.set(now);
    assert_eq!(requests(&broker).await, before.requests);
    waiting(&create(&broker, &launch, &asked).await);
}

/// Whoever may not see a call is not told whether there is one.
#[tokio::test]
async fn an_operation_of_another_launch_is_unknown() {
    let broker = TestBroker::new().await;
    let agent = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let sibling = launcher.register(&Id::random()).await;
    let (_, other) = with_calls(&broker, "other-app").await;
    let (operation, request, _) = waiting(&create_new(&broker, &launch).await);
    // As a call of `warden launch` is stored.
    let screen = TrustedAppKey::new(&broker, "screen-app");
    let ask = screen.ask(AppRole::ApprovalScreen, Window::H1);
    let (of_agent, _) = broker.create_request(AGENT, ask).await;
    let agents = Id::random();
    sqlx::query("UPDATE requests SET dedupe_key = agent || '|operation|' || $1 WHERE id = $2")
        .bind(agents.as_str())
        .bind(of_agent.id.as_str())
        .execute(&broker.state().pool)
        .await
        .unwrap();

    for path in [STATUS, CANCEL] {
        let unknown = name_call(&broker, &launch, path, &Id::random()).await;
        refused(&unknown, StatusCode::NOT_FOUND, "not_found");
        for (what, caller, operation) in [
            ("another launch", &sibling, &operation),
            ("another app", &other, &operation),
            ("an agent's", &launch, &agents),
        ] {
            let answer = name_call(&broker, caller, path, operation).await;
            assert_eq!(answer.status, unknown.status, "{path}: {what}");
            assert_eq!(answer.body, unknown.body, "{path}: {what}");
        }
        // The credential says which launch it is, not the body.
        let named = json!({"generation": launch.generation, "operation": operation});
        let answer = sibling.post(&broker, path, &named).await;
        assert_eq!(answer.body, unknown.body, "{path}");

        let answer = broker
            .api_signed(&agent, AGENT, "POST", path, named.to_string().as_bytes())
            .await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{path}");
        let answer = launcher.post(path, &named).await;
        assert!(answer.status.is_client_error(), "{path}: {}", answer.status);
    }
    for (method, path) in [
        ("GET", format!("/v1/requests/{request}")),
        ("POST", format!("/v1/requests/{request}/cancel")),
    ] {
        let answer = broker.api_signed(&agent, AGENT, method, &path, b"").await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{path}");
    }
    assert_eq!(
        told(&broker, &launch, &operation).await["status"],
        "pending"
    );
    let left: String = sqlx::query_scalar("SELECT status FROM requests WHERE id = $1")
        .bind(of_agent.id.as_str())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(left, "pending");
}

#[tokio::test]
async fn an_app_without_its_role_is_told_nothing() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let (operation, _, _) = waiting(&create_new(&broker, &launch).await);
    let now = broker.clock.now();
    let name = "desk-app".parse().unwrap();
    let removed = remove_app(&broker.state().pool, &name, Some(AppRole::Launcher), now).await;
    removed.unwrap();
    let answer = name_call(&broker, &launch, STATUS, &operation).await;
    refused(&answer, StatusCode::GONE, "launch_over");
}
