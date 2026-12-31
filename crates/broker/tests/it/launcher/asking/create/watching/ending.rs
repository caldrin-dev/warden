//! What ends a call that waits for the owner: its launcher, one that stops listening, and the end of
//! its launch.

use super::*;

/// A time that the broker takes for a clock that is wrong.
const UNUSABLE: i64 = i64::MAX / 2;

/// Withdraw `operation` of `launch`. Returns where it stands then.
async fn cancel(broker: &TestBroker, launch: &TestLaunch, operation: &Id) -> Value {
    let answer = name_call(broker, launch, CANCEL, operation).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    answer.json()
}

fn withdrawn(request: &RequestId) -> Value {
    json!({"status": "cancelled", "request": request,
           "ended": {"by": "agent", "reason": "the launcher withdrew it"}})
}

#[tokio::test]
async fn a_cancelled_call_stays_cancelled() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let (operation, request, link) = rung(&broker, &launch).await;
    let page = format!("/approve/{link}");
    assert!(broker.holds_calls());
    let expected = withdrawn(&request);
    assert_eq!(cancel(&broker, &launch, &operation).await, expected);
    assert!(!broker.holds_calls());
    assert_eq!(cancel(&broker, &launch, &operation).await, expected);
    assert_eq!(told(&broker, &launch, &operation).await, expected);
    let entry = json!({"type": "request_cancelled", "id": request, "agent": "desk-app",
                       "app_id": launcher.id().await});
    assert_eq!(broker.audit_events("request_cancelled").await, [entry]);

    let shown = broker.get(&page).await;
    assert!(
        shown.body.contains("Cancelled by the launcher."),
        "{}",
        shown.body
    );
    let deny = broker.deny(&link).await;
    assert!(deny.status.is_client_error(), "{}", deny.body);
    // The nonce is used up, and the end of the launch changes nothing of it.
    close(&broker, &launch).await;
    assert_eq!(cancel(&broker, &launch, &operation).await, expected);
}

#[tokio::test]
async fn a_call_that_was_decided_is_not_cancelled() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let (operation, _, link) = rung(&broker, &launch).await;
    assert_eq!(broker.deny(&link).await.status, StatusCode::OK);
    let denied = told(&broker, &launch, &operation).await;
    assert_eq!(denied["status"], "denied");
    assert_eq!(cancel(&broker, &launch, &operation).await, denied);
    let none = Vec::<Value>::new();
    assert_eq!(broker.audit_events("request_cancelled").await, none);
}

/// It only ends something, so less has to hold than to ask for a call.
#[tokio::test]
async fn a_call_is_cancelled_without_a_usable_clock_and_an_enrolment() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let (operation, request, _) = waiting(&create_new(&broker, &launch).await);
    launcher.enrol(&json!([])).await;
    let now = broker.clock.now();
    broker.clock.set(UNUSABLE);
    let answer = cancel(&broker, &launch, &operation).await;
    broker.clock.set(now);
    assert_eq!(answer, withdrawn(&request));
    assert_eq!(told(&broker, &launch, &operation).await, answer);
}

#[tokio::test]
async fn a_cancelled_call_gives_its_place_back() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let (first, _, _) = waiting(&create_new(&broker, &launch).await);
    for _ in 1..WAITING {
        waiting(&create_new(&broker, &launch).await);
    }
    let answer = create_new(&broker, &launch).await;
    refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
    cancel(&broker, &launch, &first).await;
    waiting(&create_new(&broker, &launch).await);
    let answer = create_new(&broker, &launch).await;
    refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
}

#[tokio::test]
async fn a_caller_that_stops_listening_leaves_its_call() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let (operation, request, link) = rung(&broker, &launch).await;
    // Nobody ever asked for this one, so nobody stopped.
    let (unheard, _, _) = rung(&broker, &launch).await;
    assert_eq!(
        told(&broker, &launch, &operation).await["status"],
        "pending"
    );
    let waits = &broker.api_load().waits;
    let held: Vec<_> = (0..MAX_WAITS_PER_AGENT)
        .map(|_| waits.try_acquire(&"desk-app".parse().unwrap()).unwrap())
        .collect();
    let are_left = async || -> Vec<String> {
        let left = "SELECT id FROM requests WHERE left_at IS NOT NULL";
        let left = sqlx::query_scalar(left).fetch_all(&broker.state().pool);
        left.await.unwrap()
    };
    let mut first_left = None;
    let still = StillClock::new();
    for sweep in 1..=16 {
        tokio::time::advance(Duration::from_secs(15)).await;
        if sweep == 7 {
            // It is there, though it has to try again.
            let answer = waited(&broker, &launch, &operation, 30).await;
            refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
        }
        // None of them ends.
        let cancelled = broker.state().requests.cancel_unheard().await.unwrap();
        assert_eq!(cancelled, 0);
        if first_left.is_none() && !are_left().await.is_empty() {
            first_left = Some(sweep);
        }
    }
    drop((still, held));
    // 120 s after the refused call.
    assert_eq!(first_left, Some(15));
    assert_eq!(are_left().await, [request.to_string()]);
    let expected = json!({"status": "pending", "request": request});
    assert_eq!(told(&broker, &launch, &operation).await, expected);
    assert_eq!(
        broker.audit_events("request_ended").await,
        Vec::<Value>::new()
    );
    let entry = json!({"type": "launch_call_left", "app_id": launcher.id().await,
                       "request_id": request});
    assert_eq!(broker.audit_events("launch_call_left").await, [entry]);
    // The owner can still answer it.
    let denied = broker.deny(&link).await;
    assert_eq!(denied.status, StatusCode::OK, "{}", denied.body);
    assert_eq!(told(&broker, &launch, &unheard).await["status"], "pending");
    cancel(&broker, &launch, &unheard).await;
    assert!(!broker.holds_calls());
}

#[tokio::test]
async fn a_launch_that_closes_or_lapses_cancels_its_waiting_calls() {
    let broker = TestBroker::new().await;
    let (launcher, closed) = with_calls(&broker, "desk-app").await;
    let (operation, request, _) = waiting(&create_new(&broker, &closed).await);
    close(&broker, &closed).await;
    assert!(!broker.holds_calls());
    let entry = json!({"type": "request_ended", "id": request, "by": "launch closed"});
    assert_eq!(broker.audit_events("request_ended").await, [entry]);
    let answer = told(&broker, &closed, &operation).await;
    assert_eq!(answer["ended"]["by"], "launch closed");

    // A call waits until the lease ends as it was when it was asked for, so its own time is over
    // by then. One that may wait for longer, as the test kit stores it, ends with the launch.
    let lapsed = launcher.register(&Id::random()).await;
    let (operation, _, _) = waiting(&create_new(&broker, &lapsed).await);
    let longer = launcher.ask_call(&lapsed, "POST", ISSUES, "issues:write");
    let longer = operation_of(&broker, &longer.await.unwrap()).await;
    broker.clock.advance(LEASE);
    assert!(broker.holds_calls());
    assert_eq!(broker.state().requests.sweep_launches().await.unwrap(), 1);
    assert!(!broker.holds_calls());
    let answer = told(&broker, &lapsed, &operation).await;
    assert_eq!(answer["ended"]["by"], "no answer");
    let answer = told(&broker, &lapsed, &longer).await;
    assert_eq!(answer["status"], "cancelled");
    assert_eq!(answer["ended"]["by"], "launch not renewed");
}

/// The broker forgot what the app said of the calls, so the owner cannot be shown them any more.
#[tokio::test]
async fn a_restart_cancels_the_waiting_calls_of_launches_that_go_on() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let over = launcher.register(&Id::random()).await;
    let mut calls = Vec::new();
    for _ in 0..WAITING {
        calls.push(waiting(&create_new(&broker, &launch).await));
    }
    let (of_over, _, _) = waiting(&create_new(&broker, &over).await);
    let broker = broker.restart().await;
    assert!(!broker.holds_calls());
    for (operation, request, _) in &calls {
        let expected = json!({"status": "cancelled", "request": request,
                              "ended": {"by": "broker restarted",
                                        "reason": "the broker restarted before the owner decided"}});
        assert_eq!(told(&broker, &launch, operation).await, expected);
        assert_eq!(cancel(&broker, &launch, operation).await, expected);
    }
    // What ends the launch now has nothing left to end, and says nothing else of the call.
    close(&broker, &over).await;
    let answer = told(&broker, &over, &of_over).await;
    assert_eq!(answer["ended"]["by"], "broker restarted");
    // All places are free, and a new call ends with its launch.
    let (operation, _, _) = waiting(&create_new(&broker, &launch).await);
    close(&broker, &launch).await;
    let answer = told(&broker, &launch, &operation).await;
    assert_eq!(answer["ended"]["by"], "launch closed");
    assert!(!broker.holds_calls());
}

/// The command that removes an app is a process of its own. It ends the calls in the database, and
/// the broker still holds them.
#[tokio::test]
async fn the_sweep_forgets_the_calls_of_launches_that_another_process_closed() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let (_, other) = with_calls(&broker, "other-app").await;
    let pool = &broker.state().pool;
    let requests = &broker.state().requests;
    waiting(&create_new(&broker, &launch).await);
    let (operation, _, _) = waiting(&create_new(&broker, &other).await);
    let now = broker.clock.now();
    for (app, holds) in [("desk-app", true), ("other-app", false)] {
        let removed = remove_app(pool, &app.parse().unwrap(), None, now).await;
        removed.unwrap();
        assert!(broker.holds_calls(), "{app}");
        assert_eq!(requests.sweep_launches().await.unwrap(), 0, "{app}");
        assert_eq!(broker.holds_calls(), holds, "{app}");
    }
    let answer = name_call(&broker, &other, STATUS, &operation).await;
    refused(&answer, StatusCode::GONE, "launch_over");
}

#[tokio::test]
async fn refused_calls_are_counted_once_the_minute_is_over() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let launcher_id = launcher.id().await;
    let payload = github_payload("GET", ISSUES, "", "");
    for _ in 0..3 {
        let asked = launch.asking(&broker, &payload).await;
        let answer = create(&broker, &launch, &asked).await;
        assert_eq!(answer.json()["reason"], "not_enrolled", "{}", answer.body);
    }
    let requests = &broker.state().requests;
    requests.flush_refusals(false).await;
    let entry = |count: u64| {
        json!({"type": "calls_refused", "app_id": launcher_id, "app": "desk-app",
               "not_enrolled": count, "waiting": 0, "room": 0, "lookups": 0, "rate": 0})
    };
    assert_eq!(refusals(&broker).await, [entry(1)]);
    broker.clock.advance(60);
    requests.flush_refusals(false).await;
    requests.flush_refusals(false).await;
    assert_eq!(refusals(&broker).await, [entry(1), entry(2)]);
}
