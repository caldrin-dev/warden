//! How many token calls may check an installation rule: each reads the App, so they have
//! an allowance of their own, as large as the one for requests and apart from it.

use crate::common::quiet;
use axum::http::StatusCode;
use serde_json::json;
use ssh_key::PrivateKey;
use warden_broker::requests::Clock as _;
use warden_broker::testkit::upstream::HttpsUpstream;
use warden_broker::testkit::{TestBroker, TestResponse};
use warden_broker_proto::{CreateRequest, Window};

use super::{AGENT, REPO, create, enable_review, input, parsed, resolved, start};
use crate::common::request_limits::lower_new_requests;

/// The default automatic token allowance, independent of ordinary requests.
const LIMIT: usize = 10;

/// How many requests an agent may make in a minute in the tests that make them all: more than may
/// wait at once, and another number than that of the mints.
const MAX_NEW: u32 = 8;

/// A broker with a rule for `extras` on every repository of `example-owner`.
async fn with_installation_rule(extras: &str) -> (TestBroker, HttpsUpstream, PrivateKey) {
    let (broker, upstream, key) = start().await;
    let mut form = input();
    form["rule"]["repositories"] = json!([]);
    form["rule"]["installation"] = json!("example-owner");
    form["rule"]["extras"] = json!(extras);
    let review = broker.get(&format!("/automatic/review?agent=build-agent&repositories=&installation=example-owner&extras={extras}&cap=15m&scheduled=selected")).await;
    enable_review(&broker, None, form, &review).await;
    (broker, upstream, key)
}

async fn mint(broker: &TestBroker, key: &PrivateKey, repo: &str, wanted: &str) -> TestResponse {
    let body = serde_json::to_vec(&json!({"repository":repo,"permissions":wanted})).unwrap();
    broker
        .api_signed(key, AGENT, "POST", "/v1/github-token", &body)
        .await
}

/// A request the policy refuses once the broker has read it.
fn refused_request() -> CreateRequest {
    TestBroker::api_request("absent", "read status", Window::M15)
}

#[tokio::test]
async fn a_metadata_only_mint_is_refused_without_reading_the_app() {
    let (broker, _upstream, key) = with_installation_rule("issues:read").await;
    let reads = broker.backend.github_app_reads();
    for _ in 0..=LIMIT {
        let refused = mint(&broker, &key, REPO, "metadata:read").await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    }
    assert_eq!(broker.backend.github_app_reads(), reads);
}

#[tokio::test]
async fn mints_the_rule_does_not_cover_count_before_the_app_is_read() {
    let (broker, _upstream, key) = with_installation_rule("issues:read").await;
    for asked in 0..LIMIT {
        let (repo, wanted) = if asked % 2 == 0 {
            (REPO, "contents:write")
        } else {
            ("another-owner/example-repo", "issues:read")
        };
        let refused = mint(&broker, &key, repo, wanted).await;
        assert_ne!(
            refused.status,
            StatusCode::TOO_MANY_REQUESTS,
            "{}",
            refused.body
        );
        assert!(!refused.status.is_success(), "{}", refused.body);
    }
    let reads = broker.backend.github_app_reads();
    for _ in 0..3 {
        let limited = mint(&broker, &key, REPO, "issues:read").await;
        assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(limited.header("retry-after"), "600");
        assert_eq!(
            limited.json()["error"],
            "too many GitHub token calls under an automatic approval: at most 10 every 600 s, refused and failed ones included. Try again in 600 s"
        );
    }
    assert_eq!(broker.backend.github_app_reads(), reads);
}

#[tokio::test]
async fn failed_mints_hold_back_no_request_and_survive_a_restart() {
    let (broker, _upstream, key) = quiet(with_installation_rule("issues:read")).await;
    lower_new_requests(&broker, MAX_NEW).await;
    for _ in 0..LIMIT {
        // GitHub gives no token.
        let failed = mint(&broker, &key, REPO, "issues:read").await;
        assert_eq!(
            failed.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            failed.body
        );
    }
    let limited = mint(&broker, &key, REPO, "issues:read").await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    // Requests keep their whole allowance, and taking it forgets no mint.
    for _ in 0..MAX_NEW {
        let refused = create(&broker, &key, &refused_request()).await;
        assert_eq!(refused.status, StatusCode::NOT_FOUND, "{}", refused.body);
    }
    let limited = create(&broker, &key, &refused_request()).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);

    let broker = broker.restart().await;
    let limited = mint(&broker, &key, REPO, "issues:read").await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    broker.clock.advance(600);
    let again = mint(&broker, &key, REPO, "issues:read").await;
    assert_ne!(
        again.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        again.body
    );
}

#[tokio::test]
async fn refused_and_pending_requests_hold_back_no_mint_and_a_mint_no_request() {
    let (broker, upstream, key) = quiet(with_installation_rule("issues:read")).await;
    lower_new_requests(&broker, MAX_NEW).await;
    for secret in 0..5 {
        let policy = {
            let mut policy = warden_broker::testkit::FakeBackend::example_api_secret();
            policy.name = format!("secret-{secret}").parse().unwrap();
            policy
        };
        let request = TestBroker::api_request(policy.name.as_str(), "read status", Window::M15);
        broker.backend.set_api_secret(policy, "not-a-real-secret");
        parsed(&create(&broker, &key, &request).await);
    }
    resolved(&broker, &upstream, 1001);
    upstream.script_github_token(super::super::token_answer(
        "ghs_test_0123456789",
        broker.clock.now() + 3600,
        &[(1001, REPO)],
        &[("metadata", "read"), ("issues", "read")],
        "selected",
    ));
    let minted = mint(&broker, &key, REPO, "issues:read").await;
    assert_eq!(minted.status, StatusCode::OK, "{}", minted.body);

    // The five pending ones still count after cancellation until the full minute.
    broker.clock.advance(59);
    let pending: Vec<String> = sqlx::query_scalar("SELECT id FROM requests WHERE status='pending'")
        .fetch_all(&broker.state().pool)
        .await
        .unwrap();
    for id in pending {
        let cancelled = broker
            .api_signed(
                &key,
                AGENT,
                "POST",
                &format!("/v1/requests/{id}/cancel"),
                &[],
            )
            .await;
        assert_eq!(
            cancelled.status,
            StatusCode::NO_CONTENT,
            "{}",
            cancelled.body
        );
    }
    for _ in 5..MAX_NEW {
        let refused = create(&broker, &key, &refused_request()).await;
        assert_eq!(refused.status, StatusCode::NOT_FOUND, "{}", refused.body);
    }
    let limited = create(&broker, &key, &refused_request()).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
}
