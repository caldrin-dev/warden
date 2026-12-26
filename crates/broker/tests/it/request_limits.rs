//! Per-agent request limits, through the agent API. Time only moves through
//! the broker's manual clock.

use axum::http::StatusCode;
use serde_json::{Value, json};
use ssh_key::Algorithm;
use warden_broker::notify::Doorbell;
use warden_broker::policy::ReleaseSigningKey;
use warden_broker::requests::RequestLimits;
use warden_broker::test_keys::random_key;
use warden_broker::testkit::{CapturingNotifier, TestBroker, TestResponse};
use warden_broker_proto::Window;

const LIMITS: RequestLimits = RequestLimits {
    max_pending: 2,
    max_new: 3,
    window_secs: 300,
};

/// The body of a request with a dedupe slot of its own.
fn body(slot: u32) -> Value {
    serde_json::to_value(TestBroker::api_request(
        "github",
        "triage issue 42",
        Window::M15,
    ))
    .map(|mut v| {
        v["access"]["path_prefix"] = json!(format!("/repos/{slot}"));
        v
    })
    .unwrap()
}

async fn create(broker: &TestBroker, key: &str, slot: u32) -> TestResponse {
    broker.api_post_json(key, "/v1/requests", &body(slot)).await
}

async fn created_id(broker: &TestBroker, key: &str, slot: u32) -> String {
    let resp = create(broker, key, slot).await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
    resp.json()["id"].as_str().unwrap().to_owned()
}

async fn cancel(broker: &TestBroker, key: &str, id: &str) {
    let resp = broker
        .api_post(key, &format!("/v1/requests/{id}/cancel"))
        .await;
    assert_eq!(resp.status, StatusCode::NO_CONTENT, "{}", resp.body);
}

async fn broker() -> TestBroker {
    let broker = TestBroker::with_request_limits(LIMITS).await;
    broker.backend.set_api_secret(
        warden_broker::testkit::FakeBackend::example_api_secret(),
        "not-a-real-secret",
    );
    broker
}

async fn request_count(broker: &TestBroker) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM requests")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

/// The notices that an agent is over its limit, among the doorbells rung.
fn limit_notices(broker: &TestBroker) -> Vec<Doorbell> {
    broker
        .capture
        .rung()
        .into_iter()
        .filter(|bell| bell.title == "warden: build-agent is over its request limit")
        .collect()
}

/// The `request_limited` entries of the audit log, as (agent, pending, rate).
async fn limited_entries(broker: &TestBroker) -> Vec<(String, u64, u64)> {
    broker
        .audit_events("request_limited")
        .await
        .iter()
        .map(|event| {
            (
                event["agent"].as_str().unwrap().to_owned(),
                event["pending"].as_u64().unwrap(),
                event["rate"].as_u64().unwrap(),
            )
        })
        .collect()
}

#[tokio::test]
async fn mixed_queue_retries_at_the_first_review_expiry() {
    // warden-wnic.11: one ordinary request and one reserved launcher review.
    let broker = broker().await;
    let key = broker.add_agent("build-agent").await;
    created_id(&broker, &key, 1).await;
    sqlx::query(
        "INSERT INTO automatic_checks (agent,started_at,proxy_operation,proxy_deadline)
        SELECT agent,created_at,$1,created_at+90 FROM requests",
    )
    .bind(warden_broker_proto::Id::random().as_str())
    .execute(&broker.state().pool)
    .await
    .unwrap();
    let refused = create(&broker, &key, 2).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.header("retry-after"), "90");
}

#[tokio::test]
async fn pending_limit_refuses_clearly_stores_nothing_and_audits() {
    let broker = broker().await;
    let key = broker.add_agent("build-agent").await;
    for slot in 0..2 {
        created_id(&broker, &key, slot).await;
    }
    broker.clock.advance(100);
    let refused = create(&broker, &key, 2).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    // The first of the two still at the limit expires 1700 s from now.
    assert_eq!(refused.header("retry-after"), "1700");
    assert_eq!(
        refused.json()["error"],
        "too many pending requests: at most 2 per agent. Cancel one or wait for the owner; a slot frees within 1700 s"
    );
    assert_eq!(request_count(&broker).await, 2);
    assert_eq!(
        limited_entries(&broker).await,
        [("build-agent".to_owned(), 1, 0)]
    );
}

#[tokio::test]
async fn cancelling_frees_a_pending_slot_but_still_counts_as_a_new_request() {
    let broker = broker().await;
    let key = broker.add_agent("build-agent").await;
    let first = created_id(&broker, &key, 0).await;
    let second = created_id(&broker, &key, 1).await;
    cancel(&broker, &key, &first).await;
    created_id(&broker, &key, 2).await;
    cancel(&broker, &key, &second).await;
    // Only one is pending now, but three were made in the window.
    broker.clock.advance(100);
    let refused = create(&broker, &key, 3).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.header("retry-after"), "200");
    assert_eq!(
        refused.json()["error"],
        "too many new requests: at most 3 every 300 s, cancelled, refused and failed ones included. Try again in 200 s"
    );
    assert_eq!(
        limited_entries(&broker).await,
        [("build-agent".to_owned(), 0, 1)]
    );

    // The limit ends with the window, exactly when the agent was told.
    broker.clock.advance(199);
    let refused = create(&broker, &key, 3).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.header("retry-after"), "1");
    broker.clock.advance(1);
    created_id(&broker, &key, 3).await;
}

#[tokio::test]
async fn the_limits_survive_a_restart() {
    let broker = broker().await;
    let key = broker.add_agent("build-agent").await;
    let first = created_id(&broker, &key, 0).await;
    created_id(&broker, &key, 1).await;
    cancel(&broker, &key, &first).await;
    created_id(&broker, &key, 2).await;
    let broker = broker.restart().await;
    assert_eq!(
        create(&broker, &key, 3).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn expiry_frees_pending_slots_even_before_any_sweep() {
    let broker = TestBroker::with_request_limits(RequestLimits {
        max_pending: 1,
        max_new: 100,
        window_secs: 60,
    })
    .await;
    broker.backend.set_api_secret(
        warden_broker::testkit::FakeBackend::example_api_secret(),
        "not-a-real-secret",
    );
    let key = broker.add_agent("build-agent").await;
    created_id(&broker, &key, 0).await;
    broker.clock.advance(1799);
    let refused = create(&broker, &key, 1).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.header("retry-after"), "1");
    broker.clock.advance(1);
    created_id(&broker, &key, 1).await;
}

#[tokio::test]
async fn a_duplicate_of_a_pending_request_is_answered_at_the_limit() {
    let broker = broker().await;
    let key = broker.add_agent("build-agent").await;
    let first = created_id(&broker, &key, 0).await;
    created_id(&broker, &key, 1).await;
    assert_eq!(
        create(&broker, &key, 2).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    // It stores nothing and rings nobody, so it has no limit to hit.
    assert_eq!(created_id(&broker, &key, 0).await, first);
    assert_eq!(request_count(&broker).await, 2);
}

/// With every policy lookup failing, a request that reached the backend would get 503.
fn break_the_backend(broker: &TestBroker) {
    broker.backend.set_target_outage(Some("out"));
    broker.backend.set_api_outage(Some("out"));
    broker.backend.set_commit_signing_outage(Some("out"));
    broker.backend.set_github_permissions_outage(Some("out"));
}

#[tokio::test]
async fn a_request_over_the_limit_is_refused_without_reading_the_backend() {
    let broker = broker().await;
    let key = broker.add_agent("build-agent").await;
    for slot in 0..2 {
        created_id(&broker, &key, slot).await;
    }
    // Reading a release key reads the commit signing key too, to compare them.
    broker.backend.add_release_key(ReleaseSigningKey::for_tests(
        "example-owner/repo",
        random_key(Algorithm::Ed25519),
        None,
        false,
    ));
    break_the_backend(&broker);
    let reads = broker.backend.commit_signing_reads();
    let over = [
        TestBroker::release_request(
            "release the new version",
            "example-owner/repo",
            "v1.2.3",
            &"a".repeat(40),
            Window::H1,
        ),
        TestBroker::pi_request("restart the job", Window::M15),
        TestBroker::api_request("another-secret", "read status", Window::M15),
        TestBroker::commit_signing_request("sign my commits", Window::D30),
        TestBroker::github_token_request("push a fix", Window::H1, &["example-owner/repo"]),
    ];
    for request in &over {
        let resp = broker
            .api_post_json(
                &key,
                "/v1/requests",
                &serde_json::to_value(request).unwrap(),
            )
            .await;
        assert_eq!(resp.status, StatusCode::TOO_MANY_REQUESTS, "{}", resp.body);
    }
    assert_eq!(broker.backend.commit_signing_reads(), reads);
    assert_eq!(request_count(&broker).await, 2);
    // Each refusal is counted once.
    broker.state().requests.flush_refusals(true).await;
    assert_eq!(
        limited_entries(&broker).await,
        [
            ("build-agent".to_owned(), 1, 0),
            ("build-agent".to_owned(), 4, 0)
        ]
    );
}

#[tokio::test]
async fn duplicates_of_every_kind_are_answered_at_the_limit() {
    for request in [
        TestBroker::pi_request("restart the job", Window::M15),
        TestBroker::api_request("github", "read status", Window::M15),
        TestBroker::commit_signing_request("sign my commits", Window::D30),
        TestBroker::github_token_request("push a fix", Window::H1, &["example-owner/repo"]),
    ] {
        let broker = broker().await;
        broker
            .backend
            .set_github_app(Some(warden_broker::testkit::github_app_key().0));
        let key = broker.add_agent("build-agent").await;
        let request = serde_json::to_value(&request).unwrap();
        let first = broker.api_post_json(&key, "/v1/requests", &request).await;
        assert_eq!(first.status, StatusCode::CREATED, "{}", first.body);
        created_id(&broker, &key, 1).await;
        assert_eq!(
            create(&broker, &key, 2).await.status,
            StatusCode::TOO_MANY_REQUESTS
        );
        let again = broker.api_post_json(&key, "/v1/requests", &request).await;
        assert_eq!(again.status, StatusCode::CREATED, "{}", again.body);
        assert_eq!(again.json()["id"], first.json()["id"]);
    }
}

/// Requests the policy refuses: an unknown secret, an account the target does not allow
/// and a target that does not exist.
fn refused_by_policy() -> [Value; 3] {
    let unknown_secret = TestBroker::api_request("absent", "read status", Window::M15);
    let account = TestBroker::pi_request("restart the job", Window::M15);
    let mut bodies =
        [&unknown_secret, &account, &account].map(|r| serde_json::to_value(r).unwrap());
    bodies[1]["access"]["user"] = json!("nobody");
    bodies[2]["access"]["target"] = json!("absent");
    bodies
}

#[tokio::test]
async fn requests_the_policy_refuses_count_and_survive_a_restart() {
    let broker = broker().await;
    let key = broker.add_agent("build-agent").await;
    for request in refused_by_policy() {
        let resp = broker.api_post_json(&key, "/v1/requests", &request).await;
        assert!(
            [StatusCode::BAD_REQUEST, StatusCode::NOT_FOUND].contains(&resp.status),
            "{}: {}",
            resp.status,
            resp.body
        );
    }
    assert_eq!(request_count(&broker).await, 0);
    let refused = create(&broker, &key, 0).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.header("retry-after"), "300");
    assert_eq!(
        limited_entries(&broker).await,
        [("build-agent".to_owned(), 0, 1)]
    );

    let broker = broker.restart().await;
    broker.backend.set_api_secret(
        warden_broker::testkit::FakeBackend::example_api_secret(),
        "not-a-real-secret",
    );
    assert_eq!(
        create(&broker, &key, 0).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    broker.clock.advance(300);
    created_id(&broker, &key, 0).await;
}

/// Whatever becomes of a request, it takes one place, and one that asks while the
/// backend is down reads it as much as any other.
#[tokio::test]
async fn every_request_counts_once() {
    let broker = broker().await;
    let key = broker.add_agent("build-agent").await;
    // With no App this is refused, and kept in the history.
    let github = serde_json::to_value(TestBroker::github_token_request(
        "push a fix",
        Window::H1,
        &["example-owner/repo"],
    ))
    .unwrap();
    let resp = broker.api_post_json(&key, "/v1/requests", &github).await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST, "{}", resp.body);
    assert_eq!(request_count(&broker).await, 1);
    created_id(&broker, &key, 0).await;
    broker.backend.set_api_outage(Some("out"));
    assert_eq!(
        create(&broker, &key, 1).await.status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    broker.backend.set_api_outage(None);
    assert_eq!(
        create(&broker, &key, 1).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn requests_made_at_once_cannot_read_the_backend_past_the_limit() {
    let broker = broker().await;
    let key = broker.add_agent("build-agent").await;
    let [refused, ..] = refused_by_policy();
    let ask = || broker.api_post_json(&key, "/v1/requests", &refused);
    let answers: [TestResponse; 5] = tokio::join!(ask(), ask(), ask(), ask(), ask()).into();
    let limited = answers
        .iter()
        .filter(|resp| resp.status == StatusCode::TOO_MANY_REQUESTS)
        .count();
    assert_eq!(limited, 2);
}

#[tokio::test]
async fn repeating_a_pending_request_neither_reads_the_backend_nor_counts() {
    for request in [
        TestBroker::pi_request("restart the job", Window::M15),
        TestBroker::api_request("github", "read status", Window::M15),
        TestBroker::commit_signing_request("sign my commits", Window::D30),
        TestBroker::github_token_request("push a fix", Window::H1, &["example-owner/repo"]),
    ] {
        let broker = broker().await;
        broker
            .backend
            .set_github_app(Some(warden_broker::testkit::github_app_key().0));
        let key = broker.add_agent("build-agent").await;
        let request = serde_json::to_value(&request).unwrap();
        let first = broker.api_post_json(&key, "/v1/requests", &request).await;
        assert_eq!(first.status, StatusCode::CREATED, "{}", first.body);
        break_the_backend(&broker);
        for _ in 0..5 {
            let again = broker.api_post_json(&key, "/v1/requests", &request).await;
            assert_eq!(again.status, StatusCode::CREATED, "{}", again.body);
            assert_eq!(again.json()["id"], first.json()["id"]);
        }
        broker.backend.set_api_outage(None);
        created_id(&broker, &key, 7).await;
    }
}

/// Only the policy tells that naming its default method is the same request, so asking
/// that way is counted.
#[tokio::test]
async fn a_repeat_in_other_words_finds_the_pending_request_and_counts() {
    let broker = broker().await;
    let key = broker.add_agent("build-agent").await;
    let first = created_id(&broker, &key, 0).await;
    let mut reworded = body(0);
    reworded["access"]["methods"] = json!(["GET"]);
    for _ in 0..2 {
        let again = broker.api_post_json(&key, "/v1/requests", &reworded).await;
        assert_eq!(again.status, StatusCode::CREATED, "{}", again.body);
        assert_eq!(again.json()["id"], first.as_str());
    }
    let over = broker.api_post_json(&key, "/v1/requests", &reworded).await;
    assert_eq!(over.status, StatusCode::TOO_MANY_REQUESTS, "{}", over.body);
}

/// A signing grant of `build-agent`, and that agent's key.
async fn signing_grant(broker: &TestBroker) -> (String, String) {
    let key = broker.add_agent("build-agent").await;
    broker.enroll_soft_passkey().await;
    let (_, token) = broker
        .create_request(
            "build-agent",
            TestBroker::commit_signing_request("sign my commits", Window::D30),
        )
        .await;
    let approved = broker.approve(&token, Window::D30).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    let grants = broker.api_get(&key, "/v1/grants").await.json();
    (grants[0]["grant_id"].as_str().unwrap().to_owned(), key)
}

#[tokio::test]
async fn a_renewal_refused_by_the_limit_is_not_put_on_the_agent() {
    let broker = broker().await;
    let (grant, key) = signing_grant(&broker).await;
    created_id(&broker, &key, 0).await;
    created_id(&broker, &key, 1).await;
    let renewed = broker
        .post_json(&format!("/grants/{grant}/renew"), &json!({}))
        .await;
    assert_eq!(
        renewed.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        renewed.body
    );
    broker.state().requests.flush_refusals(true).await;
    assert_eq!(limited_entries(&broker).await, []);
    assert_eq!(limit_notices(&broker).len(), 0);
}

#[tokio::test]
async fn an_agents_refused_requests_do_not_hold_back_the_owners_renewal() {
    // With no App, one for a GitHub token is refused too, and kept in the history.
    let github = serde_json::to_value(TestBroker::github_token_request(
        "push a fix",
        Window::H1,
        &["example-owner/repo"],
    ))
    .unwrap();
    for requests in [
        refused_by_policy(),
        [github.clone(), github.clone(), github],
    ] {
        let broker = broker().await;
        let (grant, key) = signing_grant(&broker).await;
        for request in requests {
            let resp = broker.api_post_json(&key, "/v1/requests", &request).await;
            assert!(resp.status.is_client_error(), "{}", resp.body);
        }
        assert_eq!(
            create(&broker, &key, 0).await.status,
            StatusCode::TOO_MANY_REQUESTS
        );
        let renewed = broker
            .post_json(&format!("/grants/{grant}/renew"), &json!({}))
            .await;
        assert_eq!(renewed.status, StatusCode::OK, "{}", renewed.body);
    }
}

/// The reuse stores nothing and reads nothing, so it has no limit to hit.
#[tokio::test]
async fn a_live_device_read_is_reused_at_the_limit() {
    let broker = TestBroker::with_request_limits(RequestLimits {
        max_pending: 1,
        max_new: 1,
        window_secs: 300,
    })
    .await;
    let policy = warden_broker::testkit::FakeBackend::example_api_secret();
    let url = format!("{}/repos/status", policy.origin.ascii_serialization());
    broker.backend.set_api_secret(policy, "not-a-real-secret");
    let state = broker.state();
    warden_broker::agents::add_device_with_reads(
        &state.pool,
        &state.audit,
        &"build-agent".parse().unwrap(),
        &[format!("github={url}").parse().unwrap()],
    )
    .await
    .unwrap();
    let mut request = body(0);
    request["access"]["path_prefix"] = json!("/repos/status");
    request["access"]["methods"] = json!(["GET"]);
    let first = device_create(&broker, &request).await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.body);
    broker.backend.set_api_outage(Some("out"));
    let again = device_create(&broker, &request).await;
    assert_eq!(again.status, StatusCode::CREATED, "{}", again.body);
    assert_eq!(again.json()["id"], first.json()["id"]);
    assert_eq!(again.json()["automatic"], "reused");
}

async fn device_create(broker: &TestBroker, body: &Value) -> TestResponse {
    broker
        .api_send(
            http::Request::post("/v1/requests")
                .header("Authorization", "WardenDevice build-agent")
                .header(
                    "Tailscale-App-Capabilities",
                    r#"{"github.com/pecheriere/warden/device":[{"agent":"build-agent"}]}"#,
                )
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .unwrap(),
        )
        .await
}

#[tokio::test]
async fn one_agent_at_its_limits_blocks_neither_another_agent_nor_the_owner() {
    let broker = broker().await;
    broker.enroll_soft_passkey().await;
    let flooding = broker.add_agent("flooding").await;
    let other = broker.add_agent("other").await;
    created_id(&broker, &flooding, 0).await;
    let first_bell = broker.capture.next().await;
    created_id(&broker, &flooding, 1).await;
    let second_bell = broker.capture.next().await;
    assert_eq!(
        create(&broker, &flooding, 2).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    let notice = broker.capture.next().await;
    assert!(notice.title.contains("flooding"), "{notice:?}");

    // The other agent has its whole allowance.
    created_id(&broker, &other, 0).await;
    let other_bell = broker.capture.next().await;
    created_id(&broker, &other, 1).await;

    // The owner can decide all of them, which also frees the flooding agent's
    // pending slots.
    let token = CapturingNotifier::token(&other_bell);
    let approved = broker.approve(&token, Window::M15).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    let token = CapturingNotifier::token(&first_bell);
    assert_eq!(
        broker.approve(&token, Window::M15).await.status,
        StatusCode::OK
    );
    assert_eq!(
        broker
            .deny(&CapturingNotifier::token(&second_bell))
            .await
            .status,
        StatusCode::OK
    );
    created_id(&broker, &flooding, 2).await;
}

#[tokio::test]
async fn the_owner_is_told_once_and_refusals_cannot_fill_the_audit_log() {
    let broker = broker().await;
    let key = broker.add_agent("build-agent").await;
    created_id(&broker, &key, 0).await;
    created_id(&broker, &key, 1).await;
    for _ in 0..5 {
        assert_eq!(
            create(&broker, &key, 2).await.status,
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    let rung = limit_notices(&broker);
    assert_eq!(rung.len(), 1, "{rung:?}");
    assert!(!rung[0].message.contains("triage"), "{rung:?}");
    assert_eq!(rung[0].url.path(), "/history");
    assert_eq!(
        limited_entries(&broker).await,
        [("build-agent".to_owned(), 1, 0)]
    );
    // The `limit_notified` entry follows the doorbell, so wait for it; a second
    // one would come from the same refusals, which have all been answered.
    let notified = broker.wait_for_audit_kind("limit_notified", 1).await;
    assert_eq!(notified.len(), 1, "{notified:?}");

    // Refusals held back come out with the next entry, a minute on.
    broker.clock.advance(60);
    assert_eq!(
        create(&broker, &key, 2).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        limited_entries(&broker).await,
        [
            ("build-agent".to_owned(), 1, 0),
            ("build-agent".to_owned(), 5, 0)
        ]
    );
    assert_eq!(limit_notices(&broker).len(), 1);
    warden_broker::audit::verify(&broker.state().pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn refusals_held_back_are_written_by_the_sweep_even_if_the_agent_stops() {
    let broker = broker().await;
    let key = broker.add_agent("build-agent").await;
    created_id(&broker, &key, 0).await;
    created_id(&broker, &key, 1).await;
    for _ in 0..2 {
        assert_eq!(
            create(&broker, &key, 2).await.status,
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    broker.state().requests.flush_refusals(false).await;
    assert_eq!(limited_entries(&broker).await.len(), 1);
    broker.clock.advance(60);
    broker.state().requests.flush_refusals(false).await;
    assert_eq!(
        limited_entries(&broker).await,
        [
            ("build-agent".to_owned(), 1, 0),
            ("build-agent".to_owned(), 1, 0)
        ]
    );
}

#[tokio::test]
async fn the_last_flush_writes_what_was_held_within_the_minute() {
    let broker = broker().await;
    let key = broker.add_agent("build-agent").await;
    created_id(&broker, &key, 0).await;
    created_id(&broker, &key, 1).await;
    for _ in 0..3 {
        assert_eq!(
            create(&broker, &key, 2).await.status,
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    broker.state().requests.flush_refusals(false).await;
    assert_eq!(limited_entries(&broker).await.len(), 1);
    // More are refused after that, and a minute has not passed.
    for _ in 0..2 {
        assert_eq!(
            create(&broker, &key, 2).await.status,
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    broker.state().requests.flush_held_at_shutdown().await;
    assert_eq!(limited_entries(&broker).await.len(), 2);
}

#[tokio::test]
async fn a_failed_audit_write_still_refuses_and_the_count_is_written_later() {
    let broker = broker().await;
    let key = broker.add_agent("build-agent").await;
    created_id(&broker, &key, 0).await;
    created_id(&broker, &key, 1).await;
    // Notifications are recorded in the background: wait for them, so that the
    // audit log stays as it is saved here.
    wait_for_audit_entries(&broker, "notified", 2).await;

    warden_broker::testkit::break_audit_log(&broker.state().pool).await;

    assert_eq!(
        create(&broker, &key, 2).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(request_count(&broker).await, 2);

    // During the outage, further refusals are counted and not retried at once.
    assert_eq!(
        create(&broker, &key, 2).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    warden_broker::testkit::repair_audit_log(&broker.state().pool).await;
    assert_eq!(limited_entries(&broker).await, []);

    broker.clock.advance(60);
    assert_eq!(
        create(&broker, &key, 2).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    // The first waited in the database, and the two after it were counted together.
    broker.state().requests.flush_waiting_entries().await;
    // warden-8v6h: the bounded flush can return while its writer finishes.
    wait_for_audit_entries(&broker, "request_limited", 2).await;
    assert_eq!(
        limited_entries(&broker).await,
        [
            ("build-agent".to_owned(), 2, 0),
            ("build-agent".to_owned(), 1, 0)
        ]
    );
}

/// Wait until the audit log holds `count` entries of `kind`.
async fn wait_for_audit_entries(broker: &TestBroker, kind: &str, count: usize) {
    broker.wait_for_audit_kind(kind, count).await;
}

#[tokio::test]
async fn a_clock_set_back_does_not_hold_the_rate_limit_past_its_window() {
    let broker = broker().await;
    let key = broker.add_agent("build-agent").await;
    let first = created_id(&broker, &key, 0).await;
    let second = created_id(&broker, &key, 1).await;
    cancel(&broker, &key, &first).await;
    let third = created_id(&broker, &key, 2).await;
    cancel(&broker, &key, &second).await;
    cancel(&broker, &key, &third).await;
    assert_eq!(
        create(&broker, &key, 3).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );

    // Requests dated ahead of the clock do not count, so nothing outlasts the
    // wait the agent is told, and requests made from here on count as usual.
    broker.clock.advance(-1000);
    for slot in 3..5 {
        let id = created_id(&broker, &key, slot).await;
        cancel(&broker, &key, &id).await;
    }
    created_id(&broker, &key, 5).await;
    let refused = create(&broker, &key, 6).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.header("retry-after"), "300");
    broker.clock.advance(300);
    created_id(&broker, &key, 6).await;
}

#[tokio::test]
async fn after_a_clock_set_back_the_pending_wait_is_stated_as_it_is() {
    let broker = broker().await;
    let key = broker.add_agent("build-agent").await;
    let first = created_id(&broker, &key, 0).await;
    created_id(&broker, &key, 1).await;
    broker.clock.advance(-1000);
    let refused = create(&broker, &key, 2).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    // They expire 1800 s after they were made, 2800 s from this clock's now.
    assert_eq!(refused.header("retry-after"), "2800");
    // Cancelling frees a slot at once, whatever the clock says.
    cancel(&broker, &key, &first).await;
    created_id(&broker, &key, 2).await;
}
