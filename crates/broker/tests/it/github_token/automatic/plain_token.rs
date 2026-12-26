//! GitHub rules of an agent with a bearer key (warden-49bn.8).

use axum::http::StatusCode;
use serde_json::json;
use warden_broker::requests::Clock as _;
use warden_broker::testkit::TestBroker;
use warden_broker_proto::{AutomaticApproval, RequestStatus, Window};

use super::{AGENT, REPO, enable_profile, enable_review, input, parsed, resolved, status};
use crate::common::automatic::change_agent_key;

const WARNING: &str = "This agent uses a plain token.";

/// The rule that the owner's file proposes is bound to the token like any other.
#[tokio::test]
async fn a_rule_from_the_file_works_for_a_token_until_the_key_changes() {
    let (broker, _, upstream) = super::super::configured_on_fake().await;
    let key = broker.add_agent(AGENT).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rules.toml");
    let file = "[[github]]\nagent='build-agent'\nowner='example-owner'\nmode='all'\n";
    std::fs::write(&path, file).unwrap();
    let requests = broker.state().requests.clone();
    requests.configure_github_file(Some(path)).await.unwrap();
    let review = broker.get("/automatic?review=0").await;
    assert!(review.body.contains(WARNING), "{}", review.body);
    let mut form = input();
    form["rule"]["repositories"] = json!([]);
    form["rule"]["installation"] = json!("example-owner");
    enable_review(&broker, None, form, &review).await;

    let request = TestBroker::github_token_request("Write code", Window::M15, &[REPO]);
    let request = serde_json::to_value(request).unwrap();
    resolved(&broker, &upstream, 1001);
    let asked = broker.api_post_json(&key, "/v1/requests", &request).await;
    let created = parsed(&asked);
    assert_eq!(created.automatic, Some(AutomaticApproval::Granted));

    change_agent_key(&broker, AGENT).await;
    assert_eq!(status(&broker, &created.id).await, RequestStatus::Revoked);
    let page = broker.get("/automatic").await;
    assert!(page.body.contains("Needs review"), "{}", page.body);
}

#[tokio::test]
async fn a_scheduled_read_works_with_a_token_that_has_the_rule() {
    let (broker, _, upstream) = super::super::configured_on_fake().await;
    super::super::extras::allow(&broker, super::super::extras::LEGACY, "checks:read");
    let key = broker.add_agent(AGENT).await;
    let other = broker.add_agent("other-agent").await;
    // The form offers the agent.
    let form = broker.get("/automatic").await;
    assert!(form.body.contains(r#"<option value="build-agent">"#));
    enable_profile(&broker, &upstream, Some("reviews")).await;

    let body = json!({"repository": REPO, "repository_id": 1001, "profile": "reviews"});
    let read = async |key: &str| {
        broker
            .api_post_json(key, "/v1/github-read-token", &body)
            .await
    };
    assert_eq!(read(&other).await.status, StatusCode::FORBIDDEN);
    resolved(&broker, &upstream, 1001);
    upstream.script_github_token(super::super::token_answer(
        "ghs_test_0123456789",
        broker.clock.now() + 3600,
        &[(1001, REPO)],
        &[
            ("metadata", "read"),
            ("pull_requests", "read"),
            ("checks", "read"),
        ],
        "selected",
    ));
    let minted = read(&key).await;
    assert_eq!(minted.status, StatusCode::OK, "{}", minted.body);
}
