//! Calls that are asked for at once: what they have the secret backend read, and what one app leaves
//! to the others.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use futures_util::future::BoxFuture;
use futures_util::stream::FuturesUnordered;
use futures_util::{FutureExt as _, StreamExt as _, stream};
use tokio::sync::Notify;
use warden_broker::load::{LOOKUPS, LOOKUPS_PER_APP, RECENT_LOOKUPS};

use super::*;
use crate::common::still::StillClock;
use crate::launcher::launches::REGISTER;

/// Wait until the GitHub App was read `count` times in all.
async fn until_read(broker: &TestBroker, count: usize) {
    within_hang("reads of the backend", async {
        while broker.backend.github_app_reads() < count {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

/// What asks for `count` calls by `launch`, each by a nonce of its own.
async fn several(broker: &TestBroker, launch: &TestLaunch, count: usize) -> Vec<CreateCall> {
    let mut asked = Vec::new();
    for _ in 0..count {
        asked.push(launch.asking(broker, &issue("one of several")).await);
    }
    asked
}

#[tokio::test]
async fn calls_at_once_read_the_backend_at_most_twice() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let several = several(&broker, &launch, 2 * WAITING).await;
    let before = left(&broker).await;
    let held = broker.backend.hold_policy_reads();
    let mut answers: FuturesUnordered<_> = several
        .iter()
        .map(|asked| create(&broker, &launch, asked))
        .collect();
    for _ in LOOKUPS_PER_APP..several.len() {
        let answer = within_hang("a call that is refused", answers.next()).await;
        refused(&answer.unwrap(), StatusCode::TOO_MANY_REQUESTS, "busy");
    }
    let reads = before.backend_reads + LOOKUPS_PER_APP;
    assert_eq!(broker.backend.github_app_reads(), reads);
    drop(held);
    while let Some(answer) = answers.next().await {
        waiting(&answer);
    }
    let stored = before.requests + i64::try_from(LOOKUPS_PER_APP).unwrap();
    assert_eq!(requests(&broker).await, stored);
    let refused = refusals(&broker).await;
    assert_eq!((&refused[0]["lookups"], refused.len()), (&json!(1), 1));

    // Those that were refused took no place of the launch.
    let mut taken = 0;
    for asked in &several {
        let again = create(&broker, &launch, asked).await;
        taken += usize::from(again.status == StatusCode::OK);
    }
    assert_eq!(taken, WAITING);
}

/// A call that is not stored yet counts, so the backend is not read for one that has no place.
#[tokio::test]
async fn a_call_under_way_has_a_place_of_its_launch() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    for _ in 1..WAITING {
        waiting(&create_new(&broker, &launch).await);
    }
    let last = launch.asking(&broker, &issue("the last one")).await;
    let reads = broker.backend.github_app_reads();
    let held = broker.backend.hold_policy_reads();
    let next = async {
        until_read(&broker, reads + 1).await;
        let answer = create_new(&broker, &launch).await;
        refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
        assert_eq!(broker.backend.github_app_reads(), reads + 1);
        drop(held);
    };
    let (answer, ()) = tokio::join!(create(&broker, &launch, &last), next);
    waiting(&answer);
    assert_eq!(refusals(&broker).await[0]["waiting"], 1);
}

/// A backend that hangs holds neither the call nor its place among the lookups of all apps.
#[tokio::test]
async fn a_call_whose_read_takes_20_seconds_is_given_up() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let (_, other) = with_calls(&broker, "other-app").await;
    let (third, _) = with_calls(&broker, "third-app").await;
    let mut asked = Vec::new();
    for launch in [&launch, &launch, &other, &other] {
        asked.push((
            launch,
            launch.asking(&broker, &issue("a slow backend")).await,
        ));
    }
    let before = left(&broker).await;
    let held = broker.backend.hold_policy_reads();
    let still = StillClock::new();
    let mut answers: FuturesUnordered<_> = asked
        .iter()
        .map(|(launch, asked)| create(&broker, launch, asked))
        .collect();
    tokio::select! {
        biased;
        _ = answers.next() => panic!("answered while the backend hangs"),
        () = until_read(&broker, before.backend_reads + LOOKUPS) => {}
    }
    let registration = third.registration(&Id::random());
    let answer = third.post(REGISTER, &registration).await;
    refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");

    // A timer rounds its end up.
    tokio::time::advance(Duration::from_secs(21)).await;
    drop(still);
    for _ in 0..LOOKUPS {
        let answer = within_hang("a call that is given up", answers.next()).await;
        let answer = answer.unwrap();
        refused(&answer, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    }
    assert_eq!(requests(&broker).await, before.requests);
    assert!(!broker.holds_calls());
    // The backend still hangs: the places are free all the same.
    let answer = third.post(REGISTER, &registration).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    drop(held);
    waiting(&create(&broker, &launch, &asked[0].1).await);
}

/// Whoever gives up a call gives its place back, though it counts for the app for a minute.
#[tokio::test]
async fn a_call_that_is_given_up_takes_no_place_of_its_launch() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let asked = launch.asking(&broker, &issue("given up")).await;
    let held = broker.backend.hold_policy_reads();
    for _ in 0..WAITING {
        let reads = broker.backend.github_app_reads();
        tokio::select! {
            answer = create(&broker, &launch, &asked) => panic!("answered: {}", answer.body),
            () = until_read(&broker, reads + 1) => {}
        }
    }
    drop(held);
    for _ in 0..WAITING {
        waiting(&create_new(&broker, &launch).await);
    }
}

#[tokio::test]
async fn an_app_has_the_backend_read_so_often_for_its_calls() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let lookups = &broker.api_load().lookups;
    let app = launcher.id().await;
    while lookups.begin(&app, broker.clock.now()).is_ok() {}
    let before = left(&broker).await;
    let answer = create_new(&broker, &launch).await;
    refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
    assert!(
        answer.body.contains(&RECENT_LOOKUPS.to_string()),
        "{}",
        answer.body
    );
    assert_eq!(left(&broker).await, before);
}

/// The enrolment that let the call in is the one that has to hold when it is stored.
#[tokio::test]
async fn a_call_is_not_stored_once_its_enrolment_was_withdrawn() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let entries = json!([may_ask(PROJECT, "example/service", "issues:write")]);
    for is_given_again in [false, true] {
        let asked = launch.asking(&broker, &issue("a title")).await;
        let before = left(&broker).await;
        let held = broker.backend.hold_policy_reads();
        let withdraw = async {
            until_read(&broker, before.backend_reads + 1).await;
            launcher.enrol(&json!([])).await;
            if is_given_again {
                launcher.enrol(&entries).await;
            }
            drop(held);
        };
        let (answer, ()) = tokio::join!(create(&broker, &launch, &asked), withdraw);
        if is_given_again {
            refused(&answer, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
        } else {
            refused(&answer, StatusCode::FORBIDDEN, "not_enrolled");
            launcher.enrol(&entries).await;
        }
        assert_eq!(requests(&broker).await, before.requests);
        assert_eq!(broker.capture.rung().len(), before.rung);
        assert!(!broker.holds_calls());
        waiting(&create(&broker, &launch, &asked).await);
        until_rung(&broker, before.rung + 1).await;
        close_calls(&broker, &launch).await;
    }
}

/// Post a body to `path` that is never sent to its end. Returns once it is read, with the answer to
/// come.
async fn unfinished<'a>(
    broker: &'a TestBroker,
    launch: &TestLaunch,
    path: &str,
) -> BoxFuture<'a, TestResponse> {
    let is_read = Arc::new(Notify::new());
    let told = Arc::clone(&is_read);
    let endless = stream::once(async move { told.notify_one() })
        .flat_map(|()| stream::pending::<Result<Bytes, Infallible>>());
    let mut request = launch.call("POST", path, &json!({}));
    *request.body_mut() = Body::from_stream(endless);
    let mut answer = broker.api_send(request).boxed();
    within_hang("a body being read", async {
        tokio::select! {
            answer = &mut answer => panic!("it was answered: {}", answer.body),
            () = is_read.notified() => {}
        }
    })
    .await;
    answer
}

/// Bodies that are never sent to their end hold only so much memory, and only that of their app.
#[tokio::test]
async fn unfinished_bodies_of_one_app_leave_room_to_others() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let (_, other) = with_calls(&broker, "other-app").await;
    let (_, third) = with_calls(&broker, "third-app").await;
    let payload = issue("a title");
    let mine = json!(launch.asking(&broker, &payload).await);
    let others = json!(other.asking(&broker, &payload).await);
    for (path, share, mine, others) in [
        (DESCRIBE, 2, &payload, &payload),
        (CREATE, 16, &mine, &others),
    ] {
        let mut reading = Vec::new();
        for _ in 0..share {
            reading.push(unfinished(&broker, &launch, path).await);
        }
        let answer = launch.post(&broker, path, mine).await;
        refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
        let answer = other.post(&broker, path, others).await;
        assert_eq!(answer.status, StatusCode::OK, "{path}: {}", answer.body);
        // Whoever gives up makes room.
        reading.pop();
        let answer = launch.post(&broker, path, mine).await;
        assert_eq!(answer.status, StatusCode::OK, "{path}: {}", answer.body);
    }

    // All of them together have a limit too.
    let mut reading = Vec::new();
    for launch in [&launch, &launch, &other, &other] {
        reading.push(unfinished(&broker, launch, DESCRIBE).await);
    }
    let answer = third.describe(&broker, &payload).await;
    refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
    reading.pop();
    let answer = third.describe(&broker, &payload).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
}

#[tokio::test]
async fn a_description_that_is_not_taken_is_not_called_a_payload() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let long = json!({"nonce": "n".repeat(64 * 1024)});
    let mut changed = json!(launch.asking(&broker, &issue("a title")).await);
    changed["call"]["right"] = json!("issues:read");
    for (body, status, code) in [
        (long, StatusCode::BAD_REQUEST, "invalid"),
        (changed, StatusCode::FORBIDDEN, "denied"),
    ] {
        let answer = launch.post(&broker, CREATE, &body).await;
        refused(&answer, status, code);
        assert!(answer.body.contains("describe"), "{}", answer.body);
        assert!(!answer.body.contains("payload"), "{}", answer.body);
    }
}

/// Withdraw every call of `launch` that waits, so that the broker holds none.
async fn close_calls(broker: &TestBroker, launch: &TestLaunch) {
    let slots: Vec<String> = sqlx::query_scalar(
        "SELECT dedupe_key FROM requests WHERE status = 'pending' AND launcher_app IS NOT NULL",
    )
    .fetch_all(&broker.state().pool)
    .await
    .unwrap();
    for slot in slots {
        let operation = slot.rsplit('|').next().unwrap();
        let named = json!({"generation": launch.generation, "operation": operation});
        let answer = launch.post(broker, "/v1/launch/cancel", &named).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    }
}
