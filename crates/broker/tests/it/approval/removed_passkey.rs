//! What a passkey decides about requests and rules is recorded only if that passkey is still
//! enrolled then.

use serde_json::{Value, json};
use ssh_key::Algorithm;
use warden_broker::testkit::{TestBroker, TrustedAppKey};
use warden_broker_proto::{AppRole, Window};

use super::pending;
use crate::common::automatic::{AGENT, sign_approval_with_rule};
use crate::common::removal::{assert_made_without_another, assert_refused_once_removed};

/// A signed approval of a pending request: the path and the body that finish it.
async fn signed_approval() -> (TestBroker, String, Value) {
    let (broker, _, token) = pending().await;
    // warden-8v6h: delivery returns before its audit entry. Settle that write
    // before comparing the log on either side of the passkey decision.
    broker.wait_for_audit_kind("notified", 1).await;
    let mut auth = broker.enroll_soft_passkey().await;
    let begin = broker.begin_approval(&token, Window::M15).await;
    let (ceremony, credential) = TestBroker::sign(&mut auth, &begin);
    let finish = json!({"ceremony": ceremony, "credential": credential});
    (broker, format!("/approve/{token}/finish"), finish)
}

/// A signed approval of a request together with a rule.
async fn signed_approval_with_rule() -> (TestBroker, String, Value) {
    let broker = TestBroker::new().await;
    let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    let request = TestBroker::pi_request("Check backups", Window::M15);
    let (_, finish) = sign_approval_with_rule(&broker, &key, &request).await;
    broker.wait_for_audit_kind("notified", 1).await;
    (broker, "/automatic/finish".to_owned(), finish)
}

/// A signed change of an existing rule, without a request.
async fn signed_rule() -> (TestBroker, String, Value) {
    let broker = TestBroker::new().await;
    let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    let request = TestBroker::pi_request("Check backups", Window::M15);
    let (_, rule) = crate::common::automatic::enable(&broker, &key, &request).await;
    broker.wait_for_audit_kind("notified", 1).await;
    // Only the passkey that signs the change stays.
    sqlx::query("DELETE FROM passkeys")
        .execute(&broker.state().pool)
        .await
        .unwrap();
    let mut auth = broker.enroll_soft_passkey().await;
    let page = broker
        .get(&format!(
            "/automatic/review?agent={AGENT}&repositories=&extras=&cap=10m&replace={rule}"
        ))
        .await;
    let digest = page.body.split_once("data-digest=\"").unwrap().1;
    let digest = digest.split_once('"').unwrap().0;
    let input = json!({"rule": {"agent": AGENT, "repositories": [], "cap": "10m",
        "extras": null, "expires_at": null, "replace": rule}, "approval": null});
    let begin = broker
        .post_json(
            "/automatic/begin",
            &json!({"input": input, "digest": digest}),
        )
        .await;
    let (ceremony, credential) = TestBroker::sign(&mut auth, &begin);
    let finish = json!({"input": input, "ceremony": ceremony, "credential": credential});
    (broker, "/automatic/finish".to_owned(), finish)
}

/// A signed approval of a request to trust an app.
async fn signed_app_approval() -> (TestBroker, String, Value) {
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    let app = TrustedAppKey::new(&broker, "desk-app");
    let request = app.ask(AppRole::Launcher, Window::D1);
    let (_, token) = broker.create_request(AGENT, request).await;
    broker.wait_for_audit_kind("notified", 1).await;
    let mut auth = broker.enroll_soft_passkey().await;
    let begin = broker.begin_approval(&token, Window::D1).await;
    let (ceremony, credential) = TestBroker::sign(&mut auth, &begin);
    let finish = json!({"ceremony": ceremony, "credential": credential});
    (broker, format!("/approve/{token}/finish"), finish)
}

#[tokio::test]
async fn an_app_approval_needs_its_passkey_when_it_is_recorded() {
    let (broker, path, finish) = signed_app_approval().await;
    assert_refused_once_removed(&broker, broker.post_json(&path, &finish)).await;
}

#[tokio::test]
async fn an_approval_needs_its_passkey_when_it_is_recorded() {
    let (broker, path, finish) = signed_approval().await;
    assert_refused_once_removed(&broker, broker.post_json(&path, &finish)).await;
}

#[tokio::test]
async fn an_approval_does_not_need_another_passkey() {
    let (broker, path, finish) = signed_approval().await;
    assert_made_without_another(&broker, broker.post_json(&path, &finish)).await;
}

#[tokio::test]
async fn an_approval_with_a_rule_needs_its_passkey_when_it_is_recorded() {
    let (broker, path, finish) = signed_approval_with_rule().await;
    assert_refused_once_removed(&broker, broker.post_json(&path, &finish)).await;
}

#[tokio::test]
async fn an_approval_with_a_rule_does_not_need_another_passkey() {
    let (broker, path, finish) = signed_approval_with_rule().await;
    assert_made_without_another(&broker, broker.post_json(&path, &finish)).await;
}

#[tokio::test]
async fn a_rule_needs_its_passkey_when_it_is_recorded() {
    let (broker, path, finish) = signed_rule().await;
    assert_refused_once_removed(&broker, broker.post_json(&path, &finish)).await;
}

#[tokio::test]
async fn a_rule_does_not_need_another_passkey() {
    let (broker, path, finish) = signed_rule().await;
    assert_made_without_another(&broker, broker.post_json(&path, &finish)).await;
}
