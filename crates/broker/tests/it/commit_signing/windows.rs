//! How long and how much a grant signs: its windows and the daily limit.

use axum::http::StatusCode;
use warden_broker::testkit::TestBroker;
use warden_broker_proto::Window;

use super::{approve, assert_refused, entries, granted, sign};

#[tokio::test]
async fn a_grant_lasts_exactly_the_window_approved() {
    let (broker, key, grant) = granted().await;
    let list = broker.api_get(&key, "/v1/grants").await.json();
    assert_eq!(list[0]["grant_id"], grant);
    assert_eq!(list[0]["access"]["kind"], "commit_signing");
    let (not_before, not_after) = (
        list[0]["not_before"].as_i64().unwrap(),
        list[0]["not_after"].as_i64().unwrap(),
    );
    assert_eq!(not_after - not_before, 30 * 86_400);
}

#[tokio::test]
async fn the_owner_can_shorten_a_year_of_signing_to_one_minute() {
    let broker = TestBroker::new().await;
    let key = broker.add_agent("bot").await;
    let (_, token) = broker
        .create_request(
            "bot",
            TestBroker::commit_signing_request("goal", Window::MAX),
        )
        .await;
    broker.enroll_soft_passkey().await;
    let approved = broker.approve(&token, Window::MIN).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    assert_eq!(sign(&broker, &key).await.status, StatusCode::OK);
    broker.clock.advance(60);
    assert_eq!(sign(&broker, &key).await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_grant_stops_at_its_daily_limit_and_the_owner_hears_once() {
    let broker = TestBroker::with_commit_signing_per_day(2).await;
    let key = broker.add_agent("bot").await;
    let grant = approve(&broker, "bot").await;
    let other = broker.add_agent("other").await;
    approve(&broker, "other").await;
    assert_eq!(sign(&broker, &key).await.status, StatusCode::OK);
    assert_eq!(sign(&broker, &key).await.status, StatusCode::OK);

    let reads = broker.backend.commit_signing_reads();
    let resp = sign(&broker, &key).await;
    assert_refused(
        &broker,
        &resp,
        StatusCode::TOO_MANY_REQUESTS,
        "limit of signatures",
    )
    .await;
    assert_eq!(broker.backend.commit_signing_reads(), reads, "no key read");
    let bell = broker.capture.next().await;
    assert_eq!(bell.title, "warden: bot reached its commit signing limit");
    assert!(bell.url.path().ends_with("/grants"));
    assert_eq!(entries(&broker, "commit_signed").await.len(), 2);
    assert_eq!(
        sign(&broker, &key).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    // Written before the refusal returns; a repeat would be written by the
    // refusal just answered, so one read is complete.
    let reached = broker
        .wait_for_audit_kind("commit_signing_limit_reached", 1)
        .await;
    assert_eq!(reached.len(), 1, "once a day");
    assert_eq!(reached[0]["grant_id"], grant);
    assert_eq!(reached[0]["limit"], 2);

    // Per grant: another agent's goes on.
    assert_eq!(sign(&broker, &other).await.status, StatusCode::OK);

    // The next UTC day starts again, and can be told about again.
    broker.clock.advance(86_400);
    assert_eq!(sign(&broker, &key).await.status, StatusCode::OK);
    assert_eq!(sign(&broker, &key).await.status, StatusCode::OK);
    assert_eq!(
        sign(&broker, &key).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        entries(&broker, "commit_signing_limit_reached").await.len(),
        2
    );
}

#[tokio::test]
async fn the_daily_limit_holds_for_concurrent_calls() {
    let broker = TestBroker::with_commit_signing_per_day(3).await;
    let key = broker.add_agent("bot").await;
    approve(&broker, "bot").await;
    let (first, second, third, fourth, fifth) = tokio::join!(
        sign(&broker, &key),
        sign(&broker, &key),
        sign(&broker, &key),
        sign(&broker, &key),
        sign(&broker, &key),
    );
    let ok = [first, second, third, fourth, fifth]
        .iter()
        .filter(|r| r.status == StatusCode::OK)
        .count();
    assert_eq!(ok, 3);
}
