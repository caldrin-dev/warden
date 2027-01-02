//! Automatic approval rules of an agent with a bearer key: bound to that key, and shown
//! with a warning (warden-49bn.8).

use crate::common::quiet;
use axum::http::StatusCode;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use ssh_key::Algorithm;
use warden_broker::testkit::{CapturingNotifier, HttpsUpstream, TestBroker, TestResponse};
use warden_broker_proto::{AutomaticApproval, CreateRequest, Id, RequestStatus, Window};

use super::{grant_count, status};
use crate::common::automatic::{
    AGENT, begin, change_agent_key, create, enable, review_edit, sign_approval_with_rule, submit,
};

const WARNING: &str = "This agent uses a plain token.";
const KEY_CHANGED: &str = "The agent's key changed, so this gives nothing to the new key.";
const REVOKED: &str = "This agent is revoked, so the rule gives nothing.";

async fn start() -> (TestBroker, String) {
    let broker = TestBroker::new().await;
    let key = broker.add_agent(AGENT).await;
    (broker, key)
}

fn request() -> CreateRequest {
    TestBroker::commit_signing_request("Sign commits", Window::M15)
}

async fn text(broker: &TestBroker, query: &'static str) -> String {
    sqlx::query_scalar(query)
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

async fn rule_state(broker: &TestBroker) -> String {
    text(broker, "SELECT state FROM automatic_rules").await
}

/// Give `AGENT` another bearer key, which is returned. No command does, so this holds what
/// the database makes of it.
async fn replace_token(broker: &TestBroker) -> String {
    replace_token_with(broker, "B").await
}

/// As [`replace_token`], with a key that is made of `letter`.
async fn replace_token_with(broker: &TestBroker, letter: &str) -> String {
    let key = format!("wdn_{}", letter.repeat(43));
    // Nothing else is named here, as the database has to notice a change of the hash alone.
    sqlx::query("UPDATE agents SET key_hash = $1 WHERE name = $2")
        .bind(hex::encode(Sha256::digest(&key)))
        .bind(AGENT)
        .execute(&broker.state().pool)
        .await
        .unwrap();
    key
}

/// Have `AGENT`, which may sign by now, use a new plain token again. Returns that.
async fn back_to_a_token(broker: &TestBroker) -> String {
    let key = format!("wdn_{}", "C".repeat(43));
    sqlx::query(
        "UPDATE agents SET key_hash = $1, auth_kind = 'bearer', public_key = NULL, \
             key_fingerprint = NULL WHERE name = $2",
    )
    .bind(hex::encode(Sha256::digest(&key)))
    .bind(AGENT)
    .execute(&broker.state().pool)
    .await
    .unwrap();
    key
}

/// Deny the request that the owner was told of last, so that a rule can answer the next.
async fn deny_next(broker: &TestBroker) {
    let token = CapturingNotifier::token(&broker.capture.next().await);
    assert_eq!(broker.deny(&token).await.status, StatusCode::OK);
}

/// The rule waits for review, and the grant of `id`, which came with it, has ended.
async fn assert_stopped(broker: &TestBroker, id: &Id) {
    assert_eq!(rule_state(broker).await, "needs_review");
    assert_eq!(status(broker, id).await, RequestStatus::Revoked);
}

async fn save(broker: &TestBroker, review: &TestResponse, input: &Value) -> TestResponse {
    let mut authenticator = broker.enroll_soft_passkey().await;
    let begun = begin(broker, input, review).await;
    let (ceremony, credential) = TestBroker::sign(&mut authenticator, &begun);
    let finish = json!({"input": input, "ceremony": ceremony, "credential": credential});
    broker.post_json("/automatic/finish", &finish).await
}

/// The review then names the old and the new identity, and warns only of a token.
#[tokio::test]
async fn a_rule_stops_when_its_token_is_replaced_until_the_owner_reviews_it() {
    let (broker, old) = start().await;
    let (id, rule) = enable(&broker, &old, &request()).await;
    let new = replace_token(&broker).await;
    assert_stopped(&broker, &id).await;
    assert_eq!(
        submit(&broker, &old, &request()).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(create(&broker, &new, &request()).await.automatic, None);
    deny_next(&broker).await;

    let (review, input) = review_edit(&broker, &rule, "15m").await;
    assert!(review.body.contains(WARNING), "{}", review.body);
    let saved = save(&broker, &review, &input).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
    let next = create(&broker, &new, &request()).await;
    assert_eq!(next.automatic, Some(AutomaticApproval::Granted));

    let signing = change_agent_key(&broker, AGENT).await;
    assert_stopped(&broker, &next.id).await;
    assert_eq!(
        submit(&broker, &new, &request()).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(create(&broker, &signing, &request()).await.automatic, None);
    deny_next(&broker).await;
    let (review, input) = review_edit(&broker, &rule, "15m").await;
    assert!(!review.body.contains(WARNING), "{}", review.body);
    for identity in ["token:", "SHA256:"] {
        assert!(review.body.contains(identity), "{}", review.body);
    }
    let saved = save(&broker, &review, &input).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
    let next = create(&broker, &signing, &request()).await;
    assert_eq!(next.automatic, Some(AutomaticApproval::Granted));
}

/// The owner approved the token that the page was about, not a later key.
#[tokio::test]
async fn a_key_that_changes_during_the_review_saves_nothing() {
    for to_signing_key in [false, true] {
        let change = async |broker: &TestBroker, letter: &str| {
            if to_signing_key {
                change_agent_key(broker, AGENT).await;
            } else {
                replace_token_with(broker, letter).await;
            }
        };

        let (broker, key) = quiet(start()).await;
        let (_, finish) = sign_approval_with_rule(&broker, &key, &request()).await;
        change(&broker, "B").await;
        let refused = broker.post_json("/automatic/finish", &finish).await;
        assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
        assert_eq!(grant_count(&broker).await, 0);
        let rules = broker.audit_events("automatic_rule_enabled").await;
        assert!(rules.is_empty(), "{rules:?}");

        // The same agent with a plain token again, and nothing that waits.
        let link = finish["input"]["approval"]["token"].as_str().unwrap();
        assert_eq!(broker.deny(link).await.status, StatusCode::OK);
        let key = back_to_a_token(&broker).await;
        let (_, rule) = enable(&broker, &key, &request()).await;
        let (review, input) = review_edit(&broker, &rule, "10m").await;
        change(&broker, "D").await;
        let refused = begin(&broker, &input, &review).await;
        assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
        assert_eq!(rule_state(&broker).await, "needs_review");
    }
}

#[tokio::test]
async fn revoking_the_agent_ends_what_its_rule_gave() {
    let (broker, key) = start().await;
    let (id, rule) = enable(&broker, &key, &request()).await;
    let state = broker.state();
    state
        .requests
        .revoke_agent(&AGENT.parse().unwrap())
        .await
        .unwrap();
    assert_eq!(status(&broker, &id).await, RequestStatus::Revoked);
    assert_eq!(
        submit(&broker, &key, &request()).await.status,
        StatusCode::UNAUTHORIZED
    );
    let (review, _) = review_edit(&broker, &rule, "10m").await;
    assert_eq!(review.status, StatusCode::BAD_REQUEST, "{}", review.body);
}

#[tokio::test]
async fn a_rule_works_for_its_token_and_warns_without_showing_the_stored_hash() {
    let (broker, key) = start().await;
    let hash = text(&broker, "SELECT key_hash FROM agents").await;
    let (id, rule) = enable(&broker, &key, &request()).await;

    let next = create(&broker, &key, &request()).await;
    assert_eq!(next.automatic, Some(AutomaticApproval::Reused));
    // The grant that came with the rule is used with the same token.
    let used = broker.api_get(&key, "/v1/commit-signing/key").await;
    assert_eq!(used.status, StatusCode::OK, "{}", used.body);

    // Another agent asks for the same with a token of its own.
    let other = broker.add_agent("other").await;
    let body = serde_json::to_value(request()).unwrap();
    let asked = broker.api_post_json(&other, "/v1/requests", &body).await;
    assert_eq!(asked.status, StatusCode::CREATED, "{}", asked.body);
    assert_eq!(asked.json().get("automatic"), None, "{}", asked.body);

    let scope = text(&broker, "SELECT scope FROM automatic_rule_versions").await;
    let bound: Value = serde_json::from_str(&scope).unwrap();
    let bound = bound["key_fingerprint"].as_str().unwrap();
    assert!(bound.starts_with("token:"), "{bound}");

    let (review, _) = review_edit(&broker, &rule, "10m").await;
    let audit = serde_json::to_string(&broker.audit_entries().await).unwrap();
    for page in [
        review.body,
        broker.get("/automatic").await.body,
        broker.get("/grants").await.body,
        broker
            .get(&format!("/automatic/{rule}/versions/1"))
            .await
            .body,
    ] {
        assert!(page.contains(WARNING), "{page}");
        assert!(page.contains(bound), "{page}");
        assert!(!page.contains(&hash) && !page.contains(&key), "{page}");
    }
    for stored in [scope, audit] {
        assert!(!stored.contains(&hash) && !stored.contains(&key));
    }
    // What the pages show is no credential.
    let refused = broker.api_get(bound, "/v1/grants").await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert!(matches!(
        status(&broker, &id).await,
        RequestStatus::Approved(_)
    ));
}

/// Every page that shows the saved `rule`: the rules, the Access page and the version.
async fn saved_pages(broker: &TestBroker, rule: &Id) -> Vec<String> {
    let mut pages = Vec::new();
    for path in [
        "/automatic".to_owned(),
        "/grants".to_owned(),
        format!("/automatic/{rule}/versions/1"),
    ] {
        let page = broker.get(&path).await;
        assert_eq!(page.status, StatusCode::OK, "{path}: {}", page.body);
        pages.push(page.body);
    }
    pages
}

/// A rule of an agent with a bearer key, or else with a signing key.
async fn rule_of(bearer: bool) -> (TestBroker, Id) {
    let broker = TestBroker::new().await;
    let (_, rule) = if bearer {
        let key = broker.add_agent(AGENT).await;
        enable(&broker, &key, &request()).await
    } else {
        let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
        enable(&broker, &key, &request()).await
    };
    (broker, rule)
}

#[tokio::test]
async fn after_a_key_change_the_saved_rule_says_that_it_gives_the_new_key_nothing() {
    for bearer in [true, false] {
        let (broker, rule) = quiet(rule_of(bearer)).await;
        for page in saved_pages(&broker, &rule).await {
            assert_eq!(page.contains(WARNING), bearer, "{page}");
            assert!(!page.contains(KEY_CHANGED), "{page}");
        }
        change_agent_key(&broker, AGENT).await;
        for page in saved_pages(&broker, &rule).await {
            assert!(!page.contains(WARNING), "{bearer}: {page}");
            assert!(page.contains(KEY_CHANGED), "{bearer}: {page}");
        }
    }
}

#[tokio::test]
async fn after_a_revoke_the_saved_rule_says_that_it_gives_nothing() {
    for bearer in [true, false] {
        let (broker, rule) = quiet(rule_of(bearer)).await;
        let edit = format!("/automatic?edit={rule}");
        assert!(broker.get("/automatic").await.body.contains(&edit));
        broker
            .state()
            .requests
            .revoke_agent(&AGENT.parse().unwrap())
            .await
            .unwrap();
        for page in saved_pages(&broker, &rule).await {
            assert!(!page.contains(WARNING), "{bearer}: {page}");
            assert!(page.contains(REVOKED), "{bearer}: {page}");
            assert!(!page.contains("This version gives nothing now."));
            assert!(!page.contains(&edit), "{bearer}: {page}");
        }
    }
}

/// The warning is of access that a copy of the token gets now, so it goes with the access.
#[tokio::test]
async fn a_rule_that_is_paused_or_removed_no_longer_warns_of_a_copy() {
    let (broker, rule) = rule_of(true).await;
    let stop = async |how: &str| {
        let path = format!("/automatic/{rule}/{how}");
        let stopped = broker.post_json(&path, &json!({})).await;
        assert_eq!(stopped.status, StatusCode::OK, "{}", stopped.body);
    };
    stop("pause").await;
    for page in saved_pages(&broker, &rule).await {
        assert!(!page.contains(WARNING), "{page}");
        assert!(!page.contains(KEY_CHANGED) && !page.contains(REVOKED));
    }
    stop("delete").await;
    let version = broker
        .get(&format!("/automatic/{rule}/versions/1"))
        .await
        .body;
    assert!(!version.contains(WARNING), "{version}");
    assert!(
        version.contains("This version gives nothing now."),
        "{version}"
    );
}

async fn grant_of(broker: &TestBroker, request: &Id) -> String {
    sqlx::query_scalar("SELECT id FROM grants WHERE request_id = $1")
        .bind(request.as_str())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

/// From the owner's approval to the call that the secret is added to.
#[tokio::test]
async fn a_rule_for_an_api_lets_its_token_call_until_the_token_is_replaced() {
    let (broker, key) = start().await;
    let upstream = HttpsUpstream::start().await;
    broker
        .backend
        .set_api_secret(upstream.policy("svc"), "not-a-real-secret");
    let request = TestBroker::api_request("svc", "call the test api", Window::M15);
    let (first, _) = enable(&broker, &key, &request).await;
    let call = async |key: &str, grant: &str| {
        let body = json!({
            "method": "GET",
            "url": upstream.url("/v1/items"),
            "headers": [],
        });
        broker
            .api_post_json(key, &format!("/v1/grants/{grant}/http"), &body)
            .await
    };
    let revoke = format!("/v1/grants/{}/revoke", grant_of(&broker, &first).await);
    let revoked = broker.api_post_json(&key, &revoke, &json!({})).await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT, "{}", revoked.body);

    let next = create(&broker, &key, &request).await;
    assert_eq!(next.automatic, Some(AutomaticApproval::Granted));
    let grant = grant_of(&broker, &next.id).await;
    let called = call(&key, &grant).await;
    assert_eq!(called.status, StatusCode::OK, "{}", called.body);
    assert_eq!(upstream.received().len(), 1);

    let new = replace_token(&broker).await;
    assert_stopped(&broker, &next.id).await;
    assert_eq!(call(&key, &grant).await.status, StatusCode::UNAUTHORIZED);
    assert_ne!(call(&new, &grant).await.status, StatusCode::OK);
    assert_eq!(upstream.received().len(), 1);
}
