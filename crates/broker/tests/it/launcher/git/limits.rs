//! What a fetch holds while it streams, and that it gives it back once, however it ends.

use futures_util::future::join_all;
use warden_broker::testkit::hold_write_lock;

use super::super::github::approved_for_each;
use super::super::github::busy::NO_ROOM;
use super::super::github::{approve, wait_for_owner, waiting_call};
use super::*;

/// The uses of one app at once, of fetches and of calls of GitHub together.
const AT_ONCE: usize = 4;

/// As [`fetch`], once there is a place: that of a use that just ended can be taken for a moment
/// still.
pub(super) async fn fetch_soon(
    broker: &TestBroker,
    launch: &TestLaunch,
    operation: &Id,
) -> Response {
    soon(async || fetch(broker, launch, operation, ADVERTISE).await).await
}

/// What `using` gives once there is a place for it.
pub(in crate::launcher) async fn soon(using: impl AsyncFn() -> Response) -> Response {
    within_hang("a place", async {
        loop {
            let response = using().await;
            if response.status() != StatusCode::TOO_MANY_REQUESTS {
                return response;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
}

/// Fetches whose bodies have started and do not end yet, one for each of `by`, an app and its launch.
async fn streaming(
    broker: &TestBroker,
    upstream: &HttpsUpstream,
    by: &[(&TestLauncher<'_>, &TestLaunch)],
) -> Vec<(Id, Held, Body)> {
    let operations = approved_for_each(broker, by, &fetching(by[0].1, ADVERTISE)).await;
    let mut streams = Vec::new();
    for ((_, launch), operation) in by.iter().zip(operations) {
        let held = Held::new();
        answers(broker, upstream, held.answer(START, "b"));
        let response = fetch_soon(broker, launch, &operation).await;
        streams.push((operation, held, started(response).await));
    }
    streams
}

/// That the approved fetch `operation` and a call of GitHub by `launch` find no place, and lose no approval by that.
async fn finds_no_place(broker: &TestBroker, launch: &TestLaunch, operation: &Id) {
    fetch_finds_no_place(broker, launch, operation).await;
    let payload = issue("a new one");
    let asked = launch.asking(broker, &payload).await;
    let operation = approved_as(broker, launch, &asked).await;
    call_finds_no_place(broker, launch, &operation, &payload).await;
}

/// That the approved fetch `operation` finds no place and loses no approval by that.
async fn fetch_finds_no_place(broker: &TestBroker, launch: &TestLaunch, operation: &Id) {
    let answer = fetch(broker, launch, operation, ADVERTISE).await;
    assert_eq!(answer.status(), StatusCode::TOO_MANY_REQUESTS);
    let said = answer.into_body().collect().await.unwrap().to_bytes();
    let said: Value = serde_json::from_slice(&said).unwrap();
    assert_eq!(said["error"], NO_ROOM);
    let status = told(broker, launch, operation).await;
    assert_eq!(status["status"], "approved");
}

/// That the approved call `operation` of GitHub, whose payload is `payload`, finds no place.
async fn call_finds_no_place(
    broker: &TestBroker,
    launch: &TestLaunch,
    operation: &Id,
    payload: &Value,
) {
    let answer = use_call(broker, launch, operation, payload).await;
    refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
    assert_eq!(answer.json()["error"], NO_ROOM);
}

/// Take every place of the app of `launch` with the approved `fetches`. It has them as long as it
/// keeps what this returns.
async fn takes_every_place(
    broker: &TestBroker,
    upstream: &HttpsUpstream,
    launch: &TestLaunch,
    fetches: &[Id],
) -> Vec<(Held, Body)> {
    assert_eq!(fetches.len(), AT_ONCE);
    let gates: Vec<_> = fetches.iter().map(|_| Held::new()).collect();
    for held in &gates {
        answers(broker, upstream, held.answer(START, "b"));
    }
    let streams = fetches
        .iter()
        .map(async |of| started(fetch_soon(broker, launch, of).await).await);
    let streams = join_all(streams).await;
    gates.into_iter().zip(streams).collect()
}

/// That the app of `launch` can send as many calls at once as if there never was another, and no
/// more.
pub(in crate::launcher) async fn every_place_is_free(
    broker: &TestBroker,
    upstream: &HttpsUpstream,
    launch: &TestLaunch,
) {
    let asked = fetching(launch, ADVERTISE);
    let (operation, link) = wait_for_owner(broker, launch, &asked).await;
    let original = waiting_call(broker, launch, &operation).await;
    approve(broker, &link).await;
    let more = broker.more_of_call(&original, launch, AT_ONCE + 1).await;
    let more: Vec<_> = more.into_iter().map(|of| of.operation).collect();
    let (last, fetches) = more.split_last().unwrap();
    let _streams = takes_every_place(broker, upstream, launch, fetches).await;
    finds_no_place(broker, launch, last).await;
}

/// As [`every_place_is_free`], for each app of `by`, one after another. They all ask for the same,
/// and the owner is asked once.
pub(in crate::launcher) async fn every_place_of_each_is_free(
    broker: &TestBroker,
    upstream: &HttpsUpstream,
    by: &[(&TestLauncher<'_>, &TestLaunch)],
) {
    let of_each: Vec<_> = by.iter().flat_map(|of| [*of; AT_ONCE + 1]).collect();
    let fetches = approved_for_each(broker, &of_each, &fetching(by[0].1, ADVERTISE)).await;
    let payload = issue("a new one");
    let asked = by[0].1.asking(broker, &payload).await;
    let calls = approved_for_each(broker, by, &asked).await;
    for (((_, launch), fetches), call) in by.iter().zip(fetches.chunks(AT_ONCE + 1)).zip(calls) {
        let (last, fetches) = fetches.split_last().unwrap();
        let _streams = takes_every_place(broker, upstream, launch, fetches).await;
        fetch_finds_no_place(broker, launch, last).await;
        call_finds_no_place(broker, launch, &call, &payload).await;
    }
}

#[tokio::test]
async fn a_fetch_holds_its_place_until_it_ends_and_gives_it_back_once() {
    let _sooner = warden_broker::testkit::look_at_calls_every(50);
    let (broker, upstream) = TestBroker::with_sessions(2, at_github(100)).await;
    let (launcher, launch) = fetcher(&broker, "desk-app").await;
    let by = [(&launcher, &launch); AT_ONCE];
    let mut streams = streaming(&broker, &upstream, &by).await;
    let waiting = approved(&broker, &launch, ADVERTISE).await;
    finds_no_place(&broker, &launch, &waiting).await;

    // One is completed, the app leaves one, and the owner ends one.
    let (completed, held, body) = streams.remove(0);
    held.gate.open();
    let rest = body.collect().await.unwrap().to_bytes();
    assert!(rest.ends_with(b"b"));
    let status = told(&broker, &launch, &completed).await;
    assert_eq!(status["status"], "completed");
    drop(streams.remove(0));
    let (revoked, _held, body) = streams.remove(0);
    owner_revokes(&broker, &launch, &revoked).await;
    assert!(body.collect().await.is_err());

    // These never get to a stream: other bytes, no credential, and no answer.
    let operation = approved(&broker, &launch, ADVERTISE).await;
    let answer = fetch(&broker, &launch, &operation, LIST).await;
    assert_eq!(answer.status(), StatusCode::BAD_REQUEST);
    upstream.script_github_token(Scripted::status(422));
    let answer = fetch_soon(&broker, &launch, &operation).await;
    assert_eq!(answer.status(), StatusCode::BAD_GATEWAY);
    let operation = approved(&broker, &launch, ADVERTISE).await;
    answers(&broker, &upstream, Scripted::unanswered());
    let answer = fetch_soon(&broker, &launch, &operation).await;
    assert_eq!(answer.status(), StatusCode::BAD_GATEWAY);

    drop(streams);
    every_place_is_free(&broker, &upstream, &launch).await;
}

#[tokio::test]
async fn all_apps_together_send_eight_at_once() {
    let (broker, upstream) = TestBroker::with_sessions(3, at_github(100)).await;
    let (app, one) = fetcher(&broker, "desk-app").await;
    let ((other_app, other), (third_app, third)) =
        tokio::join!(fetcher(&broker, "other-app"), fetcher(&broker, "third-app"),);
    let of_two = [[(&app, &one); AT_ONCE], [(&other_app, &other); AT_ONCE]].concat();
    let mut streams = streaming(&broker, &upstream, &of_two).await;
    let waiting = approved(&broker, &third, ADVERTISE).await;
    finds_no_place(&broker, &third, &waiting).await;
    streams.pop();
    streaming(&broker, &upstream, &[(&third_app, &third)]).await;
}

/// The app decides how fast it reads, so nothing that others need waits for it.
#[tokio::test]
async fn a_slow_reader_holds_neither_a_connection_nor_the_write_lock() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = fetcher(&broker, "desk-app").await;
    let operation = approved(&broker, &launch, ADVERTISE).await;
    let held = Held::new();
    answers(&broker, &upstream, held.answer(8 * 1024 * 1024, "b"));
    let body = started(fetch(&broker, &launch, &operation, ADVERTISE).await).await;
    let pool = &broker.state().pool;
    within_hang("every connection to be idle", async {
        while usize::try_from(pool.size()).unwrap() != pool.num_idle() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    let lock = within_hang("the write lock", hold_write_lock(broker.operator())).await;
    lock.commit().await.unwrap();
    // It goes on once the app reads.
    held.gate.open();
    assert!(body.collect().await.unwrap().to_bytes().ends_with(b"b"));
}

/// A fetch gets a token of GitHub, as every call does.
#[tokio::test]
async fn a_fetch_counts_among_the_uses_of_an_hour() {
    let (broker, upstream) = at_github(1).await;
    let (_, launch) = fetcher(&broker, "desk-app").await;
    let first = approved(&broker, &launch, ADVERTISE).await;
    let second = approved(&broker, &launch, ADVERTISE).await;
    answers(&broker, &upstream, Scripted::with_body(200, "0000"));
    let response = fetch(&broker, &launch, &first, ADVERTISE).await;
    assert_eq!(response.status(), StatusCode::OK);
    response.into_body().collect().await.unwrap();
    let response = fetch(&broker, &launch, &second, ADVERTISE).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let status = told(&broker, &launch, &second).await;
    assert_eq!(status["status"], "approved");
    assert_eq!(calls(&upstream).len(), 1);
}
