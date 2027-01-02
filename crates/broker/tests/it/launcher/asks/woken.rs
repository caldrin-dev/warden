//! When a stream reads the asks again. The clock of its ticks stands still in these, so that only a
//! message of the broker can wake it.

use super::*;

/// A moment after a stream may read again. Timers count in whole milliseconds.
const AGAIN_AFTER: Duration = Duration::from_millis(1002);

/// A moment before that.
const NOT_YET: Duration = Duration::from_millis(998);

#[tokio::test]
async fn a_new_ask_wakes_the_stream() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let first = waits(&broker, &launch, &asked).await;
    let mut asks = app.asks().await;
    expect(&mut asks, "waiting", &first.request).await;
    let _still = StillClock::new();
    let next = json!(again(&launch, &asked));
    let answer = launch.post(&broker, "/v1/launch/create", &next).await;
    let request: Id = answer.json()["request"].as_str().unwrap().parse().unwrap();
    tokio::time::advance(AGAIN_AFTER).await;
    expect(&mut asks, "waiting", &request).await;
}

#[tokio::test]
async fn a_caller_that_says_it_left_wakes_the_stream() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let call = waits(&broker, &launch, &reading(&launch).0).await;
    let mut asks = app.asks().await;
    expect(&mut asks, "waiting", &call.request).await;
    let _still = StillClock::new();
    abandon(&broker, &launch, &call.operation).await;
    tokio::time::advance(AGAIN_AFTER).await;
    let changed = expect(&mut asks, "changed", &call.request).await;
    assert_eq!(changed["left"], true);
}

#[tokio::test]
async fn a_caller_that_is_not_heard_any_more_wakes_the_stream() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let call = waits(&broker, &launch, &reading(&launch).0).await;
    let requests = &broker.state().requests;
    drop(requests.listen(&call.request).await);
    let still = StillClock::new();
    for _ in 0..7 {
        tokio::time::advance(Duration::from_secs(15)).await;
        requests.cancel_unheard().await.unwrap();
    }
    tokio::time::advance(Duration::from_secs(30)).await;
    drop(still);
    assert!(!row(&broker, &call.request).await.1);
    // A stream from now on, so that its next tick is not due yet.
    let mut asks = app.asks().await;
    expect(&mut asks, "waiting", &call.request).await;
    let _still = StillClock::new();
    requests.cancel_unheard().await.unwrap();
    assert!(row(&broker, &call.request).await.1);
    tokio::time::advance(AGAIN_AFTER).await;
    let changed = expect(&mut asks, "changed", &call.request).await;
    assert_eq!(changed["left"], true);
}

/// Anyone can cause messages, so a stream reads once for all of those that come soon after a read.
#[tokio::test]
async fn many_messages_are_one_read() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let first = waits(&broker, &launch, &asked).await;
    let second = waits(&broker, &launch, &again(&launch, &asked)).await;
    let mut asks = app.asks().await;
    // A change can arrive between subscription and the initial poll (warden-pdzg).
    wake(&broker);
    // Those of one second have no order.
    for _ in 0..2 {
        assert_eq!(asks.next().await.unwrap().name, "waiting");
    }
    let _still = StillClock::new();
    abandon(&broker, &launch, &first.operation).await;
    tokio::time::advance(AGAIN_AFTER).await;
    expect(&mut asks, "changed", &first.request).await;

    // That was a read, and no time passes after it.
    let next = tokio::spawn(async move { asks.next().await.unwrap() });
    abandon(&broker, &launch, &second.operation).await;
    let left = ("pending".to_owned(), true);
    for _ in 0..20 {
        wake(&broker);
        // A stream that did not wait would read meanwhile, and say `changed`.
        assert_eq!(row(&broker, &second.request).await, left);
    }
    assert_eq!(broker.deny(&second.link).await.status, StatusCode::OK);
    assert!(!next.is_finished());
    tokio::time::advance(NOT_YET).await;
    for _ in 0..20 {
        // As before: one that waited for less would read meanwhile, and say `ended`.
        row(&broker, &second.request).await;
    }
    assert!(!next.is_finished());
    tokio::time::advance(AGAIN_AFTER.saturating_sub(NOT_YET)).await;
    let event = next.await.unwrap();
    assert!(event.is("ended", &second.request), "{}", event.name);
}
