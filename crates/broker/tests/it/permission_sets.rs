//! Asking for several permissions at once, through the agent API.

use axum::http::StatusCode;
use serde_json::{Value, json};
use warden_broker::requests::RequestLimits;
use warden_broker::testkit::{FakeBackend, TestBroker, TestResponse};
use warden_broker_proto::{CreateRequest, Window};

const PATH: &str = "/v1/permissions/request";

const LIMITS: RequestLimits = RequestLimits {
    max_pending: 2,
    max_new: 2,
    window_secs: 300,
};

async fn broker(limits: RequestLimits) -> TestBroker {
    let made = TestBroker::with_request_limits(limits).await;
    let secret = FakeBackend::example_api_secret();
    made.backend.set_api_secret(secret, "not-a-real-secret");
    made
}

fn need(request: &CreateRequest) -> Value {
    json!({"access": request.access, "secs": 900})
}

fn ssh() -> Value {
    need(&TestBroker::pi_request("nightly run", Window::M15))
}

fn signing() -> Value {
    need(&TestBroker::commit_signing_request(
        "nightly run",
        Window::M15,
    ))
}

fn api(slot: usize) -> Value {
    let mut need = need(&TestBroker::api_request(
        "github",
        "nightly run",
        Window::M15,
    ));
    need["access"]["path_prefix"] = json!(format!("/repos/{slot}"));
    need
}

async fn ask(broker: &TestBroker, key: &str, needs: Vec<Value>) -> TestResponse {
    let body = json!({"goal": "nightly run", "needs": needs});
    broker.api_post_json(key, PATH, &body).await
}

/// How many requests are stored.
async fn stored(broker: &TestBroker) -> usize {
    broker.audit_events("request_created").await.len()
}

#[tokio::test]
async fn a_set_rings_once_and_takes_one_place() {
    let broker = broker(LIMITS).await;
    let key = broker.add_agent("bot").await;

    let asked = ask(&broker, &key, vec![ssh(), api(1), api(2)]).await;
    assert_eq!(asked.status, StatusCode::CREATED, "{}", asked.body);
    let answer = asked.json();
    assert!(answer["set"].is_string(), "{answer}");
    for result in answer["results"].as_array().unwrap() {
        assert_eq!(result["result"], "waiting", "{answer}");
        assert_eq!(result["created"], true, "{answer}");
        let id = result["id"].as_str().unwrap();
        let status = broker.api_get(&key, &format!("/v1/requests/{id}")).await;
        assert_eq!(status.json()["status"], "pending", "{}", status.body);
    }
    broker.capture.next().await;
    assert_eq!(broker.capture.rung().len(), 1);

    // Both limits leave room for one more, and no other.
    let second = ask(&broker, &key, vec![api(3), api(4)]).await;
    assert_eq!(second.status, StatusCode::CREATED, "{}", second.body);
    let third = ask(&broker, &key, vec![api(5)]).await;
    assert_eq!(third.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(stored(&broker).await, 5);
}

#[tokio::test]
async fn a_set_keeps_its_place_until_its_last_request_ends() {
    let limits = RequestLimits {
        max_pending: 1,
        max_new: 10,
        ..LIMITS
    };
    let broker = broker(limits).await;
    let key = broker.add_agent("bot").await;
    let asked = ask(&broker, &key, vec![api(1), api(2)]).await.json();
    for (at, then) in [(0, StatusCode::TOO_MANY_REQUESTS), (1, StatusCode::CREATED)] {
        let id = asked["results"][at]["id"].as_str().unwrap();
        let cancel = format!("/v1/requests/{id}/cancel");
        let cancelled = broker.api_post(&key, &cancel).await;
        assert_eq!(cancelled.status, StatusCode::NO_CONTENT);
        let next = ask(&broker, &key, vec![api(3)]).await;
        assert_eq!(next.status, then, "{}", next.body);
    }
}

#[tokio::test]
async fn what_waits_or_cannot_be_given_is_not_requested() {
    let broker = broker(RequestLimits::default()).await;
    let key = broker.add_agent("bot").await;
    let first = ask(&broker, &key, vec![api(1)]).await.json();
    let mut unknown = ssh();
    unknown["access"]["target"] = json!("missing");

    let answer = ask(&broker, &key, vec![api(1), unknown, api(2)])
        .await
        .json();
    assert_eq!(answer["results"][0]["id"], first["results"][0]["id"]);
    assert_eq!(answer["results"][0]["created"], false);
    assert_eq!(answer["results"][1]["result"], "impossible", "{answer}");
    assert_eq!(answer["results"][2]["created"], true, "{answer}");
    assert_eq!(stored(&broker).await, 2);

    let again = ask(&broker, &key, vec![api(1), api(2)]).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.body);
    assert!(again.json()["set"].is_null(), "{}", again.body);
}

#[tokio::test]
async fn a_set_that_cannot_be_stored_whole_stores_nothing() {
    let broker = broker(RequestLimits::default()).await;
    let key = broker.add_agent("bot").await;
    let tokens = |repositories: &[&str]| {
        need(&TestBroker::github_token_request(
            "nightly run",
            Window::M15,
            repositories,
        ))
    };

    let operation = json!({"secs": 900, "access": {
        "kind": "permission", "target": "cluster", "project": "1".repeat(32),
        "repository": "example/service",
        "provider": {"nomad": {"namespace": "default", "region": "global"}},
        "action": {"nomad": "deploy_job"},
    }});
    for (why, needs) in [
        ("none", vec![]),
        ("over 20", (0..21).map(api).collect()),
        ("the same twice", vec![api(1), api(1)]),
        (
            "tokens that replace each other",
            vec![
                tokens(&["example/one"]),
                tokens(&["example/one", "example/two"]),
            ],
        ),
        ("a call through a launch", vec![api(1), operation.clone()]),
        ("a call through a launch alone", vec![operation.clone()]),
    ] {
        let refused = ask(&broker, &key, needs).await;
        assert!(refused.status.is_client_error(), "{why}: {}", refused.body);
        assert_eq!(stored(&broker).await, 0, "{why}");
    }
    assert!(broker.capture.rung().is_empty());
}

#[tokio::test]
async fn another_agent_cannot_withdraw_a_set() {
    let broker = broker(RequestLimits::default()).await;
    let key = broker.add_agent("bot").await;
    let other = broker.add_agent("other").await;
    let asked = ask(&broker, &key, vec![api(1), signing()]).await.json();
    let cancel = format!("/v1/requests/{}/cancel", asked["set"].as_str().unwrap());

    let refused = broker.api_post(&other, &cancel).await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND);
    assert!(broker.audit_events("request_cancelled").await.is_empty());

    let withdrawn = broker.api_post(&key, &cancel).await;
    assert_eq!(withdrawn.status, StatusCode::NO_CONTENT);
    assert_eq!(broker.audit_events("request_cancelled").await.len(), 2);
    let again = broker.api_post(&key, &cancel).await;
    assert_eq!(again.status, StatusCode::CONFLICT);
}
