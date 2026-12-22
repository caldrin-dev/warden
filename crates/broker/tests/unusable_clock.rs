//! A system clock that cannot be read as a date makes everything expired. While it
//! lasts, whatever ends access still works, and nothing that gives access does.

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::json;
use ssh_key::Algorithm;
use warden_broker::approval::passkeys::PasskeyError;
use warden_broker::requests::{self, Clock as _, FAR_FUTURE};
use warden_broker::testkit::{TestBroker, TestResponse};
use warden_broker_proto::{AgentName, CreateRequest, Id, RequestStatus, Window};

const WRONG: &str = "the server's clock is wrong";

fn bot() -> AgentName {
    "bot".parse().unwrap()
}

fn ssh() -> CreateRequest {
    TestBroker::pi_request("restart the job", Window::M15)
}

fn signing() -> CreateRequest {
    TestBroker::commit_signing_request("sign my commits", Window::D30)
}

async fn status(broker: &TestBroker, id: &Id) -> RequestStatus {
    let requests = &broker.state().requests;
    requests.status(&bot(), id, Duration::ZERO).await.unwrap()
}

async fn live_grants(broker: &TestBroker) -> usize {
    let requests = &broker.state().requests;
    requests.grants_for(&bot()).await.unwrap().len()
}

async fn count(broker: &TestBroker, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

fn assert_refused(response: &TestResponse) {
    assert_eq!(
        response.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        response.body
    );
    assert!(response.body.contains(WRONG), "{}", response.body);
}

/// A broker whose agent `bot` holds a live grant, with the agent's key and the
/// request behind the grant.
async fn with_grant() -> (TestBroker, String, Id) {
    let broker = TestBroker::new().await;
    let key = broker.add_agent("bot").await;
    let (created, token) = broker.create_request("bot", ssh()).await;
    let approved = broker.approve(&token, Window::M15).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    (broker, key, created.id)
}

#[tokio::test]
async fn revoking_an_agent_ends_its_grants() {
    for by_the_server_command in [false, true] {
        let (broker, _, request) = with_grant().await;
        let state = broker.state();
        let now = broker.clock.now();
        broker.clock.set(FAR_FUTURE);
        if by_the_server_command {
            let ended = requests::revoke_agent(&state.pool, &bot(), FAR_FUTURE)
                .await
                .unwrap();
            assert_eq!(ended, std::slice::from_ref(&request));
        } else {
            state.requests.revoke_agent(&bot()).await.unwrap();
        }
        broker.clock.set(now);
        assert_eq!(live_grants(&broker).await, 0);
        assert_eq!(status(&broker, &request).await, RequestStatus::Revoked);
    }
}

#[tokio::test]
async fn grants_can_be_revoked_and_requests_denied_or_cancelled() {
    let (broker, key, _) = with_grant().await;
    let grants = broker.state().requests.grants_for(&bot()).await.unwrap();
    let now = broker.clock.now();
    let owner = |path: String| {
        let broker = &broker;
        async move { broker.post_json(&path, &json!({})).await }
    };

    broker.clock.set(FAR_FUTURE);
    let path = format!("/v1/grants/{}/revoke", grants[0].grant.grant_id);
    let revoked = broker.api_post(&key, &path).await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT, "{}", revoked.body);
    broker.clock.set(now);
    assert_eq!(live_grants(&broker).await, 0);

    let (by_link, token) = broker.create_request("bot", signing()).await;
    broker.clock.set(FAR_FUTURE);
    let denied = owner(format!("/approve/{token}/deny")).await;
    assert_eq!(denied.status, StatusCode::OK, "{}", denied.body);
    broker.clock.set(now);
    assert_eq!(status(&broker, &by_link.id).await, RequestStatus::Denied);

    let (listed, _) = broker.create_request("bot", signing()).await;
    broker.clock.set(FAR_FUTURE);
    let denied = owner(format!("/pending/{}/deny", listed.id)).await;
    assert_eq!(denied.status, StatusCode::OK, "{}", denied.body);
    broker.clock.set(now);
    assert_eq!(status(&broker, &listed.id).await, RequestStatus::Denied);

    let (own, _) = broker.create_request("bot", signing()).await;
    broker.clock.set(FAR_FUTURE);
    let path = format!("/v1/requests/{}/cancel", own.id);
    let gone = broker.api_post(&key, &path).await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT, "{}", gone.body);
    broker.clock.set(now);
    assert_eq!(status(&broker, &own.id).await, RequestStatus::Cancelled);
}

/// A request or grant dated by it would outlive the repair.
#[tokio::test]
async fn an_agent_is_given_nothing() {
    let (broker, key, _) = with_grant().await;
    let before = count(&broker, "SELECT COUNT(*) FROM requests").await;
    let now = broker.clock.now();
    broker.clock.set(FAR_FUTURE);
    let request = serde_json::to_value(signing()).unwrap();
    for path in [
        "/v1/requests",
        "/v1/commit-signing/sign",
        "/v1/github-token",
        "/v1/release/tag",
    ] {
        assert_refused(&broker.api_post_json(&key, path, &request).await);
    }
    let read = broker.api_get(&key, "/v1/requests").await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    let after = count(&broker, "SELECT COUNT(*) FROM requests").await;
    assert_eq!(after, before);
    broker.clock.set(now);
    let created = broker.api_post_json(&key, "/v1/requests", &request).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
}

/// The status of an approved request holds what it gave, here a certificate.
#[tokio::test]
async fn an_approval_is_not_handed_over() {
    let (broker, key, request) = with_grant().await;
    let path = format!("/v1/requests/{request}");
    let now = broker.clock.now();
    broker.clock.set(FAR_FUTURE);
    let refused = broker.api_get(&key, &path).await;
    assert_refused(&refused);
    assert!(!refused.body.contains("ssh-ed25519"), "{}", refused.body);
    broker.clock.set(now);
    let given = broker.api_get(&key, &path).await;
    assert_eq!(given.status, StatusCode::OK, "{}", given.body);
    assert!(given.body.contains("ssh-ed25519"), "{}", given.body);
}

/// Its timestamp cannot be judged, and its nonce would be kept for good.
#[tokio::test]
async fn a_signed_request_is_refused_and_leaves_no_nonce() {
    let broker = TestBroker::new().await;
    let key = broker.add_signing_agent("bot", Algorithm::Ed25519).await;
    broker.clock.set(FAR_FUTURE);
    let read = broker
        .api_signed(&key, "bot", "GET", "/v1/grants", &[])
        .await;
    assert_refused(&read);
    let nonces = count(&broker, "SELECT COUNT(*) FROM agent_nonces").await;
    assert_eq!(nonces, 0);
}

#[tokio::test]
async fn the_owner_can_give_nothing() {
    let broker = TestBroker::new().await;
    broker.add_agent("bot").await;
    let mut passkey = broker.enroll_soft_passkey().await;
    let (created, token) = broker.create_request("bot", ssh()).await;
    let begun = broker.begin_approval(&token, Window::M15).await;
    let (ceremony, credential) = TestBroker::sign(&mut passkey, &begun);
    let now = broker.clock.now();
    broker.clock.set(FAR_FUTURE);
    let finished = broker.finish_approval(&token, &ceremony, &credential).await;
    assert_refused(&finished);
    for path in [
        format!("/approve/{token}/begin"),
        format!("/pending/{}/open", created.id),
        format!("/grants/{}/renew", created.id),
        "/automatic/begin".to_owned(),
        "/automatic/finish".to_owned(),
        "/enroll/begin".to_owned(),
        "/enroll/finish".to_owned(),
    ] {
        assert_refused(&broker.post_json(&path, &json!({})).await);
    }
    let page = broker.get("/grants").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    // The refusal came before the ceremony was used up.
    broker.clock.set(now);
    let approved = broker.finish_approval(&token, &ceremony, &credential).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
}

#[tokio::test]
async fn no_enrollment_code_is_made_and_others_are_kept() {
    let broker = TestBroker::new().await;
    let code = broker.enrollment_code().await;
    let now = broker.clock.now();
    broker.clock.set(FAR_FUTURE);
    let passkeys = &broker.state().passkeys;
    let made = passkeys.create_enrollment_code().await;
    assert!(matches!(made, Err(PasskeyError::ClockWrong)), "{made:?}");
    broker.clock.set(now);
    let enrollment = json!({"code": code, "label": "phone"});
    let begun = broker.post_json("/enroll/begin", &enrollment).await;
    assert_eq!(begun.status, StatusCode::OK, "{}", begun.body);
}
