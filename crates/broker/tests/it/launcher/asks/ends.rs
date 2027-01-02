//! What an approval screen is told of the calls that are over.

use serde_json::json;

use super::super::endings::{Cause, happen};
use super::super::github::{at_github, issue, launcher};
use super::super::launches::renew;
use super::super::rules::{APP, always, stop};
use super::*;

/// Most ends that a stream is told of at once, as `docs/approver-devices.md` says.
const ENDS_TOLD: usize = 256;

#[tokio::test]
async fn every_way_to_end_is_told() {
    let _soon = read_asks_again_soon();
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::with_sessions(2, TestBroker::new()).await;
    let (app, _) = reader(&broker, &upstream).await;
    let mut asks = app.asks().await;
    for (cause, status, by) in [
        (Cause::Cancelled, "cancelled", "agent"),
        (Cause::LaunchClosed, "cancelled", "launch closed"),
        (Cause::Denied, "denied", "owner"),
    ] {
        let launch = app.register(&Id::random()).await;
        let call = waits(&broker, &launch, &reading(&launch).0).await;
        expect(&mut asks, "waiting", &call.request).await;
        happen(cause, &app, &broker, (&launch, &call.operation), None).await;
        let end = expect(&mut asks, "ended", &call.request).await;
        assert_eq!(
            end,
            json!({"request": call.request, "status": status, "by": by})
        );
    }
}

/// It was told as approved, and then as taken back. What took it back is only in the ledger.
#[tokio::test]
async fn an_approval_that_is_taken_back_is_told() {
    let _soon = read_asks_again_soon();
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let mut asks = app.asks().await;
    let call = waits(&broker, &launch, &reading(&launch).0).await;
    expect(&mut asks, "waiting", &call.request).await;
    approve(&broker, &call.link).await;
    let end = expect(&mut asks, "ended", &call.request).await;
    assert_eq!(end["status"], "approved");
    let named = (&launch, &call.operation);
    happen(Cause::LaunchClosed, &app, &broker, named, None).await;
    wake(&broker);
    let end = expect(&mut asks, "ended", &call.request).await;
    assert_eq!(
        end,
        json!({"request": call.request, "status": "revoked", "by": "launch closed",
               "scope": "once"})
    );
}

/// Nobody can answer it from the moment its time is over, but it has no end until the sweep stores one.
#[tokio::test]
async fn an_ask_expires_with_the_sweep() {
    let _soon = read_asks_again_soon();
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let call = waits(&broker, &launch, &asked).await;
    // A call waits no longer than the lease lasts as it is made, so the renewal has the next end later.
    broker.clock.advance(300);
    let renewed = renew(&broker, &launch).await;
    assert_eq!(renewed.status, StatusCode::OK, "{}", renewed.body);
    let later = waits(&broker, &launch, &again(&launch, &asked)).await;
    let ends: i64 = sqlx::query_scalar("SELECT expires_at FROM requests WHERE id = $1")
        .bind(call.request.as_str())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    broker.clock.advance(ends - broker.clock.now());
    // The oldest ask comes first, so this read left out the one that is over.
    let mut asks = app.asks().await;
    expect(&mut asks, "waiting", &later.request).await;
    broker.state().requests.sweep_expired().await.unwrap();
    let end = expect(&mut asks, "ended", &call.request).await;
    assert_eq!(
        end,
        json!({"request": call.request, "status": "expired", "by": "no answer"})
    );
}

#[tokio::test]
async fn an_end_says_how_far_the_rule_reaches() {
    let _soon = read_asks_again_soon();
    let (broker, _upstream) = TestBroker::with_sessions(2, at_github(10)).await;
    let (app, launch) = launcher(&broker, APP, &["issues:write"]).await;
    for reach in ["session", "repository", "project", "all_sessions"] {
        let asked = launch.asking(&broker, &issue("a new one")).await;
        always(&broker, &launch, &asked, reach).await;
        let end = app.asks().await.next().await.unwrap();
        assert_eq!(end.name, "ended", "{reach}");
        assert_eq!(end.data["status"], "approved", "{reach}");
        assert_eq!(end.data["scope"], reach);
        let rule = the_rule(&broker).await;
        assert_eq!(end.data["rule"], json!(rule), "{reach}");
        // The next stream begins with the next end, and no rule is for that call.
        let request: Id = end.data["request"].as_str().unwrap().parse().unwrap();
        let answer = app.app.ack(&broker, &request, "ended").await;
<<<<<<< HEAD
        assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
=======
        let said = &answer.body;
        assert_eq!(answer.status, StatusCode::NO_CONTENT, "{reach}: {said}");
>>>>>>> origin/main
        stop(&broker, &rule, "delete").await;
    }
}

/// An app can leave any number of ends unacknowledged, and a stream then has the latest ones. It has
/// each ask that waits, however old.
#[tokio::test]
async fn only_ends_are_left_out_and_the_oldest_first() {
    let _soon = read_asks_again_soon();
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let still_waits = waits(&broker, &launch, &asked).await;
    broker.clock.advance(1);
    let first = waits(&broker, &launch, &again(&launch, &asked)).await;
    assert_eq!(broker.deny(&first.link).await.status, StatusCode::OK);
    // As many as fit, all after that one.
    let later: Vec<String> = sqlx::query_scalar(
        "WITH made AS (
             INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, approval_token_hash,
                 status, created_at, expires_at, decided_at, ended_by, launcher_app, call_nonce,
                 call_description)
             SELECT md5('later' || n), agent, fingerprint, 'later' || n, body, 'later' || n,
                 status, created_at + 1, expires_at, decided_at, ended_by, launcher_app,
                 md5('nonce' || n), call_description
             FROM requests, generate_series(1, $2) n WHERE id = $1
             RETURNING id, launcher_app, created_at)
         INSERT INTO launch_asks (request_id, launcher_app, ring_at)
         SELECT id, launcher_app, created_at + 60 FROM made RETURNING request_id",
    )
    .bind(first.request.as_str())
    .bind(i32::try_from(ENDS_TOLD).unwrap())
    .fetch_all(broker.operator())
    .await
    .unwrap();

    let mut asks = app.asks().await;
    let mut ended = Vec::new();
    let mut waiting = 0;
    for _ in 0..=ENDS_TOLD {
        let event = asks.next().await.unwrap();
        if event.is("waiting", &still_waits.request) {
            waiting += 1;
        } else {
            assert_eq!(event.name, "ended");
            ended.push(event.data["request"].as_str().unwrap().to_owned());
        }
    }
    assert_eq!(waiting, 1);
    ended.sort();
    let mut expected = later.clone();
    expected.sort();
    assert_eq!(ended, expected);

    // An acknowledgement makes room for the one that was left out.
    let acknowledged: Id = later[0].parse().unwrap();
    let answer = app.app.ack(&broker, &acknowledged, "ended").await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
    wake(&broker);
    expect(&mut asks, "ended", &first.request).await;
}
