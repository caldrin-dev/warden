//! Who may ask for a GitHub token, for how long, and what approving a second one does.

use axum::http::StatusCode;
use warden_broker::testkit::TestBroker;
use warden_broker_proto::github_token::NOT_CONFIGURED;
use warden_broker_proto::{Access, Window};

use super::{active_for, approve, configured_on_fake, entries};

/// Post a GitHub token request for `window` as the agent with `key`.
async fn ask(
    broker: &TestBroker,
    key: &str,
    window: Window,
) -> warden_broker::testkit::TestResponse {
    let request =
        TestBroker::github_token_request("push the fix", window, &["example-owner/example-repo"]);
    broker
        .api_post_json(
            key,
            "/v1/requests",
            &serde_json::to_value(&request).unwrap(),
        )
        .await
}

#[tokio::test]
async fn request_refused_when_app_not_configured() {
    let broker = TestBroker::new().await;
    let key = broker.add_agent("bot").await;
    let resp = ask(&broker, &key, Window::D7).await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST, "{}", resp.body);
    assert!(resp.body.contains(NOT_CONFIGURED), "{}", resp.body);
    assert!(broker.capture.rung().is_empty(), "nobody is rung");
}

#[tokio::test]
async fn a_grant_lasts_exactly_the_window_approved() {
    let (broker, key, upstream) = configured_on_fake().await;
    let grant = approve(&broker, &upstream, "bot", Window::MAX).await;
    let list = broker.api_get(&key, "/v1/grants").await.json();
    assert_eq!(list[0]["grant_id"], grant);
    assert_eq!(list[0]["access"]["kind"], "github_token");
    let (not_before, not_after) = (
        list[0]["not_before"].as_i64().unwrap(),
        list[0]["not_after"].as_i64().unwrap(),
    );
    assert_eq!(not_after - not_before, 365 * 86_400);
    let active = active_for(&broker, "bot", "example-owner/example-repo")
        .await
        .expect("the grant is active");
    assert_eq!(active.grant_id.as_str(), grant);
    assert_eq!(active.grant.installation_id, 7_654_321);
    assert!(
        active_for(&broker, "other", "example-owner/example-repo")
            .await
            .is_none()
    );
}

#[tokio::test]
async fn approving_new_grant_ends_previous() {
    let (broker, key, upstream) = configured_on_fake().await;
    let old = approve(&broker, &upstream, "bot", Window::D7).await;
    let other_key = broker.add_agent("other").await;
    let other = approve(&broker, &upstream, "other", Window::D7).await;
    let new = approve(&broker, &upstream, "bot", Window::D30).await;
    assert_ne!(old, new);

    let list = broker.api_get(&key, "/v1/grants").await.json();
    let list = list.as_array().unwrap();
    assert_eq!(list.len(), 1, "one grant at a time: {list:?}");
    assert_eq!(list[0]["grant_id"], new.as_str());
    // Another agent's grant is left alone.
    let theirs = broker.api_get(&other_key, "/v1/grants").await.json();
    assert_eq!(theirs[0]["grant_id"], other.as_str());

    let ended = entries(&broker, "grant_revoked").await;
    assert_eq!(ended.len(), 1, "{ended:?}");
    assert_eq!(ended[0]["grant_id"], old.as_str());
    // The new grant covers the same repository, so it replaces the old one.
    assert_eq!(ended[0]["by"], "replaced");
    let replaced = entries(&broker, "github_token_grant_replaced").await;
    assert_eq!(replaced.len(), 1, "{replaced:?}");
    assert_eq!(replaced[0]["grant_id"], old.as_str());
    assert_eq!(replaced[0]["by_grant"], new.as_str());
    let active = active_for(&broker, "bot", "example-owner/example-repo")
        .await
        .expect("the new grant is active");
    assert_eq!(active.grant_id.as_str(), new);

    // The request that held the old grant now reads as revoked.
    let history = broker.state().requests.history(10).await.unwrap();
    let revoked = history
        .iter()
        .filter(|e| e.status == "revoked")
        .collect::<Vec<_>>();
    assert_eq!(revoked.len(), 1, "{revoked:?}");
    assert!(matches!(revoked[0].request.access, Access::GithubToken(_)));
}
