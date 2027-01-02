//! Who rings for a call of a trusted app that waits: its approval screen, or else the broker.

use std::time::Duration;

use serde_json::{Value, json};
use warden_broker::requests::{Clock as _, FAR_FUTURE};
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{
    HttpsUpstream, TestAsks, TestBroker, TestLaunch, TestLauncher, read_asks_again_soon,
};
use warden_broker_proto::Id;
use warden_broker_proto::launch::call::CreateCall;

use super::StatusCode;
use super::left::{again, reader, row};
use super::rules::{APP, rung_in_the_end};
use super::services::reading;
use crate::approver_decisions::{Phone, begin_shown, decide, receipt};

/// Ask for `asked`, which waits, and return its request. Unlike `rules::ask` this waits for no ring.
async fn waiting(broker: &TestBroker, launch: &TestLaunch, asked: &CreateCall) -> Id {
    let answer = launch
        .post(broker, "/v1/launch/create", &json!(asked))
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let answer = answer.json();
    assert_eq!(answer["status"], "waiting", "{answer}");
    answer["request"].as_str().unwrap().parse().unwrap()
}

/// Read the stream until it tells of `request`, and return what it says.
async fn told(asks: &mut TestAsks, name: &str, request: &Id) -> Value {
    let read = asks.until(|event| event.is(name, request)).await;
    read.last().unwrap().data.clone()
}

async fn ack(broker: &TestBroker, app: &TestLauncher<'_>, request: &Id) {
    let answer = app.app.ack(broker, request, "waiting").await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
}

/// How many asks the broker rings for now.
async fn ring(broker: &TestBroker) -> usize {
    let requests = &broker.state().requests;
    requests.ring_unacknowledged().await.unwrap()
}

#[tokio::test]
async fn an_acknowledged_ask_does_not_ring() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let before = broker.capture.rung().len();
    let mut asks = app.asks().await;
    let request = waiting(&broker, &launch, &reading(&launch).0).await;
    told(&mut asks, "waiting", &request).await;
    ack(&broker, &app, &request).await;
    ack(&broker, &app, &request).await;

    broker.clock.advance(10);
    assert_eq!(ring(&broker).await, 0);
    assert_eq!(rung_in_the_end(&broker).await, before);
    let pending = broker.state().requests.pending_requests().await.unwrap();
    assert!(pending.readable.iter().any(|one| one.id == request));
    // In the place of the entry for a notification, and once.
    assert_eq!(
        broker.audit_events("ask_acknowledged").await,
        [json!({"type": "ask_acknowledged", "id": request, "app": APP})]
    );
    let notified = broker.audit_events("notified").await;
    assert!(notified.iter().all(|entry| entry["id"] != request.as_str()));
}

#[tokio::test]
async fn warden_rings_when_nobody_acknowledges() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let before = broker.capture.rung().len();
    let mut asks = app.asks().await;
    let request = waiting(&broker, &launch, &reading(&launch).0).await;
    told(&mut asks, "waiting", &request).await;

    broker.clock.advance(9);
    assert_eq!(ring(&broker).await, 0);
    assert_eq!(broker.capture.rung().len(), before);
    broker.clock.advance(1);
    assert_eq!(ring(&broker).await, 1);
    assert_eq!(ring(&broker).await, 0);
    // A late word changes nothing about the ring.
    ack(&broker, &app, &request).await;
    assert_eq!(rung_in_the_end(&broker).await, before + 1);
    assert_eq!(
        broker.audit_events("ask_acknowledged").await,
        [] as [Value; 0]
    );
}

#[tokio::test]
async fn warden_rings_at_once_without_a_screen() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let before = broker.capture.rung().len();
    let (asked, _) = reading(&launch);
    // No stream is open.
    waiting(&broker, &launch, &asked).await;
    assert_eq!(rung_in_the_end(&broker).await, before + 1);

    // One is still open, and the app has the role no more.
    let mut asks = app.asks().await;
    asks.next().await.expect("the stream ended");
    let id = app.id().await;
    let path = format!("/apps/{id}/roles/approval_screen/remove");
    let removed = broker.post_json(&path, &json!({})).await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    waiting(&broker, &launch, &again(&launch, &asked)).await;
    assert_eq!(rung_in_the_end(&broker).await, before + 2);
    broker.clock.advance(10);
    assert_eq!(ring(&broker).await, 0);
}

#[tokio::test]
async fn an_ask_that_is_decided_in_time_does_not_ring() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let phone = Phone::enrol(&broker, &app.app).await;
    let before = rung_in_the_end(&broker).await;
    let mut asks = app.asks().await;
    let request = waiting(&broker, &launch, &reading(&launch).0).await;
    let shown = told(&mut asks, "waiting", &request).await;
    let choice = (&request, "none", "session");
    let begun = begin_shown(&broker, &app.app, &phone, &shown, choice).await;
    let answer = decide(&broker, &app.app, &phone, &begun).await;
    receipt(&phone, &begun, &answer);
    assert_eq!(row(&broker, &request).await.0, "approved");
    // With those about the rule that the answer saved.
    let decided = rung_in_the_end(&broker).await;
    assert!(
        broker.capture.rung()[before..]
            .iter()
            .all(|bell| { !bell.url.path().starts_with("/approve/") })
    );

    broker.clock.advance(10);
    assert_eq!(ring(&broker).await, 0);
    assert_eq!(rung_in_the_end(&broker).await, decided);
}

#[tokio::test]
async fn a_deferred_ring_that_fails_ends_the_request() {
    let _soon = read_asks_again_soon();
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let mut asks = app.asks().await;
    let request = waiting(&broker, &launch, &reading(&launch).0).await;
    told(&mut asks, "waiting", &request).await;
    broker.capture.set_outage(true);
    broker.clock.advance(10);
    assert_eq!(ring(&broker).await, 1);
    assert_eq!(
        told(&mut asks, "ended", &request).await,
        json!({"request": request, "status": "error", "by": "not notified"})
    );
}

#[tokio::test]
async fn an_unusable_clock_rings_at_once() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let before = broker.capture.rung().len();
    let mut asks = app.asks().await;
    let request = waiting(&broker, &launch, &reading(&launch).0).await;
    told(&mut asks, "waiting", &request).await;
    // Also for an acknowledged one, as nobody can tell whether the app still has the role.
    let taken = waiting(&broker, &launch, &again(&launch, &reading(&launch).0)).await;
    ack(&broker, &app, &taken).await;
    broker.clock.set(FAR_FUTURE);
    assert!(broker.clock.usable_now().is_none());
    assert_eq!(ring(&broker).await, 2);
    assert_eq!(rung_in_the_end(&broker).await, before + 2);
}

/// Whoever acknowledged it shows it no more, so the owner has to be told of it.
#[tokio::test]
async fn an_acknowledged_ask_rings_once_its_app_is_no_screen_any_more() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let app = app.kept();
    let mut scenes = broker.into_scenes().await;
    for is_removed in [true, false] {
        let broker = scenes.next().await;
        let app = app.on(&broker);
        let before = broker.capture.rung().len();
        let mut asks = app.asks().await;
        let request = waiting(&broker, &launch, &reading(&launch).0).await;
        told(&mut asks, "waiting", &request).await;
        ack(&broker, &app, &request).await;
        broker.clock.advance(10);
        assert_eq!(ring(&broker).await, 0);

        if is_removed {
            let id = app.id().await;
            let path = format!("/apps/{id}/roles/approval_screen/remove");
            let removed = broker.post_json(&path, &json!({})).await;
            assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
        } else {
            // It is over by itself.
            sqlx::query("UPDATE trusted_app_roles SET ends_at = $1 WHERE role = 'approval_screen'")
                .bind(broker.clock.now())
                .execute(broker.operator())
                .await
                .unwrap();
        }
        assert_eq!(ring(&broker).await, 1);
        assert_eq!(ring(&broker).await, 0);
        assert_eq!(rung_in_the_end(&broker).await, before + 1);
        assert_eq!(row(&broker, &request).await.0, "pending");
    }
}

/// The ring that is left to the sweep could come when nobody can answer any more.
#[tokio::test]
async fn an_ask_that_is_over_soon_rings_at_once() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let app = app.kept();
    let mut scenes = broker.into_scenes().await;
    for (left, later) in [(59, 0), (60, 1)] {
        let broker = scenes.next().await;
        let app = app.on(&broker);
        let _asks = app.asks().await;
        let before = broker.capture.rung().len();
        let (asked, _) = reading(&launch);
        let first = waiting(&broker, &launch, &asked).await;
        ack(&broker, &app, &first).await;
        // Both wait until the end of the lease.
        let ends: i64 = sqlx::query_scalar("SELECT expires_at FROM requests WHERE id = $1")
            .bind(first.as_str())
            .fetch_one(&broker.state().pool)
            .await
            .unwrap();
        broker.clock.advance(ends - left - broker.clock.now());
        waiting(&broker, &launch, &again(&launch, &asked)).await;
        assert_eq!(rung_in_the_end(&broker).await, before + 1 - later, "{left}");
        broker.clock.advance(10);
        assert_eq!(ring(&broker).await, later, "{left}");
        assert_eq!(rung_in_the_end(&broker).await, before + 1, "{left}");
    }
}

/// A database that fails right after the owner was rung for an ask costs no ring, and adds none.
#[tokio::test]
async fn a_ring_that_is_not_stored_is_neither_lost_nor_repeated() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let before = broker.capture.rung().len();
    let mut asks = app.asks().await;
    let request = waiting(&broker, &launch, &reading(&launch).0).await;
    told(&mut asks, "waiting", &request).await;
    broker.clock.advance(10);
    let refuses = "CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS
                       $$ BEGIN RAISE EXCEPTION 'refused'; END $$;
                   CREATE TRIGGER refuses BEFORE UPDATE ON launch_asks EXECUTE FUNCTION refuse()";
    sqlx::raw_sql(refuses)
        .execute(broker.operator())
        .await
        .unwrap();
    let requests = &broker.state().requests;
    assert!(requests.ring_unacknowledged().await.is_err());
    assert_eq!(rung_in_the_end(&broker).await, before + 1);
    sqlx::raw_sql("DROP TRIGGER refuses ON launch_asks")
        .execute(broker.operator())
        .await
        .unwrap();
    assert_eq!(ring(&broker).await, 0);
    assert_eq!(rung_in_the_end(&broker).await, before + 1);
    let rung_at: Option<i64> =
        sqlx::query_scalar("SELECT rung_at FROM launch_asks WHERE request_id = $1")
            .bind(request.as_str())
            .fetch_one(&broker.state().pool)
            .await
            .unwrap();
    assert_eq!(rung_at, Some(broker.clock.now()));
}

/// The screen is told nothing of it, so it does not acknowledge it.
#[tokio::test]
async fn an_ask_that_cannot_be_shown_rings() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let before = broker.capture.rung().len();
    let mut asks = app.asks().await;
    let (asked, _) = reading(&launch);
    let damaged = waiting(&broker, &launch, &asked).await;
    sqlx::query("UPDATE requests SET body = 'planted' WHERE id = $1")
        .bind(damaged.as_str())
        .execute(&broker.state().pool)
        .await
        .unwrap();
    // So that the stream comes to the damaged one first.
    broker.clock.advance(1);
    let next = waiting(&broker, &launch, &again(&launch, &asked)).await;
    let read = asks.until(|event| event.is("waiting", &next)).await;
    assert_eq!(read.len(), 1);
    ack(&broker, &app, &next).await;

    broker.clock.advance(10);
    assert_eq!(ring(&broker).await, 1);
    assert_eq!(rung_in_the_end(&broker).await, before + 1);
}

#[tokio::test]
async fn the_sweep_rings() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let before = broker.capture.rung().len();
    let mut asks = app.asks().await;
    let request = waiting(&broker, &launch, &reading(&launch).0).await;
    told(&mut asks, "waiting", &request).await;
    broker.clock.advance(10);

    let (stop, stopped) = tokio::sync::watch::channel(false);
    let sweeper = tokio::spawn(warden_broker::requests::sweep_loop(
        broker.state().requests.clone(),
        Duration::from_millis(10),
        stopped,
    ));
    within_hang(
        "the ring of the sweep",
        broker.capture.wait_for_rings(before + 1),
    )
    .await;
    stop.send(true).unwrap();
    within_hang("the sweeper stopping", sweeper).await.unwrap();
    assert_eq!(broker.capture.rung().len(), before + 1);
}
