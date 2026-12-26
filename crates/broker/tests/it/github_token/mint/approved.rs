//! What a mint is held to from its approval: the permissions, the account and the
//! installation.

use std::sync::Arc;

use axum::http::StatusCode;
use serde_json::{Value, json};
use warden_broker::github_app::GithubApi;
use warden_broker::policy::GithubAppKey;
use warden_broker::requests::Clock as _;
use warden_broker::testkit::TestBroker;
use warden_broker::testkit::github_app::{APP_ID, INSTALLATION_ID, RSA2048_PKCS8, token_answer};
use warden_broker::testkit::upstream::{HttpsUpstream, Received, Scripted};
use warden_broker_proto::Window;
use warden_broker_proto::github_token::{HOURLY_LIMIT, REPOSITORY_UNREACHABLE};

use super::super::permissions::{WITH_CHECKS, set, set_default};
use super::super::{approve, approve_repositories, configured, entries, fake_github};
use super::{
    REPO_A, TOKEN, assert_refused, created, created_for, granted, held_mint, mint, mint_calls,
    mint_for,
};

/// A broker whose default is [`WITH_CHECKS`] and an agent `bot` holding a grant that
/// was approved under it. Returns the broker, GitHub and the agent's key.
async fn granted_with_checks() -> (Arc<TestBroker>, HttpsUpstream, String) {
    let upstream = fake_github().await;
    let api = GithubApi::pinned(
        upstream.origin().parse().unwrap(),
        upstream.origin().parse().unwrap(),
        upstream.ca_pem().as_bytes().to_vec(),
    );
    let (broker, key) = configured(TestBroker::with_github_api(api).await).await;
    set_default(&broker, WITH_CHECKS);
    approve(&broker, &upstream, "bot", Window::D30).await;
    (Arc::new(broker), upstream, key)
}

/// The permissions a mint call asked GitHub for, as `name:level` in name order.
fn asked_permissions(call: &Received) -> Vec<String> {
    let body: Value = serde_json::from_slice(&call.body).unwrap();
    let mut asked: Vec<String> = body["permissions"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, level)| format!("{name}:{}", level.as_str().unwrap()))
        .collect();
    asked.sort();
    asked
}

fn answer_with(broker: &TestBroker, permissions: &[(&str, &str)]) -> Scripted {
    token_answer(
        TOKEN,
        broker.clock.now() + 3600,
        &[(1001, REPO_A)],
        permissions,
        "selected",
    )
}

#[tokio::test]
async fn plain_mint_follows_the_current_default_named_mint_the_grant() {
    let (broker, upstream, key) = granted_with_checks().await;
    // The owner narrows the default after the approval: a mint that names nothing
    // gets the default as it is now, limited to what the grant holds.
    set_default(&broker, "contents:write,metadata:read");
    upstream.script_github_token(answer_with(
        &broker,
        &[("contents", "write"), ("metadata", "read")],
    ));
    let resp = mint(&broker, &key).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let calls = mint_calls(&upstream);
    assert_eq!(calls.len(), 1);
    assert_eq!(
        asked_permissions(&calls[0]).join(","),
        "contents:write,metadata:read",
        "the narrowed default, not the grant's set"
    );
    assert_eq!(resp.json()["permissions"], "contents:write,metadata:read");

    // A mint that names the grant's whole set still gets it.
    upstream.script_github_token(answer_with(
        &broker,
        &[
            ("checks", "read"),
            ("contents", "write"),
            ("issues", "write"),
            ("metadata", "read"),
            ("pull_requests", "write"),
        ],
    ));
    let resp = broker
        .api_post_json(
            &key,
            "/v1/github-token",
            &json!({"repository": REPO_A, "permissions": WITH_CHECKS}),
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let calls = mint_calls(&upstream);
    assert_eq!(asked_permissions(&calls[1]).join(","), WITH_CHECKS);
    assert_eq!(resp.json()["permissions"], WITH_CHECKS);
}

#[tokio::test]
async fn response_echoes_granted() {
    let (broker, upstream, key) = granted_with_checks().await;
    // GitHub grants less than was asked: no `checks`.
    upstream.script_github_token(answer_with(
        &broker,
        &[
            ("contents", "write"),
            ("issues", "write"),
            ("metadata", "read"),
            ("pull_requests", "write"),
        ],
    ));
    let resp = mint(&broker, &key).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let granted = set(resp.json()["permissions"].as_str().unwrap());
    assert!(!granted.to_string().contains("checks"), "{granted}");
    let minted = entries(&broker, "github_token_minted").await;
    assert_eq!(
        minted[0]["permissions"],
        json!([
            "contents:write",
            "issues:write",
            "metadata:read",
            "pull_requests:write"
        ])
    );
}

#[tokio::test]
async fn legacy_grant_mints_legacy() {
    let (broker, upstream, key, _) = granted().await;
    set_default(&broker, WITH_CHECKS);
    upstream.script_github_token(created(&broker, TOKEN));
    let resp = mint(&broker, &key).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let calls = mint_calls(&upstream);
    assert_eq!(
        asked_permissions(&calls[0]).join(","),
        "contents:write,issues:write,metadata:read,pull_requests:write"
    );
    assert_eq!(
        resp.json()["permissions"],
        "contents:write,issues:write,metadata:read,pull_requests:write"
    );
}

#[tokio::test]
async fn adding_an_account_keeps_the_old_grant_and_routes_the_same_repo_name() {
    let upstream = fake_github().await;
    let (broker, key) =
        configured(TestBroker::with_github(super::api_of(&upstream), 2).await).await;
    let old = approve(&broker, &upstream, "bot", Window::D30).await;
    let other = "example-org/example-repo";
    let second_id = INSTALLATION_ID + 1;
    broker.backend.set_github_accounts(vec![
        ("example-owner", super::github_app_key().0),
        (
            "example-org",
            GithubAppKey::new("987654".into(), second_id, RSA2048_PKCS8).unwrap(),
        ),
    ]);
    // Approval also reads this second App and its own installation.
    let mut second: Value =
        serde_json::from_slice(&super::installation_json(super::INSTALLATION)).unwrap();
    second["id"] = json!(second_id);
    second["app_id"] = json!(987_654);
    second["account"]["login"] = json!("example-org");
    upstream.answer_github_installation(Some(Scripted::with_body(200, second.to_string())));
    let new = approve_repositories(&broker, &upstream, "bot", Window::D30, &[(2001, other)]).await;
    upstream.answer_github_installation(Some(super::installation(super::INSTALLATION)));
    for (repo, id, installation, grant) in [
        (REPO_A, 1001, INSTALLATION_ID, old),
        (other, 2001, second_id, new),
    ] {
        upstream.script_github_token(created_for(&broker, TOKEN, id, repo));
        let resp = mint_for(&broker, &key, repo).await;
        assert_eq!(resp.status, StatusCode::OK);
        assert_eq!(resp.json()["grant_id"], grant);
        assert_eq!(
            upstream.received().last().unwrap().path_and_query,
            format!("/app/installations/{installation}/access_tokens")
        );
    }
    let limited = mint(&broker, &key).await;
    assert_refused(
        &broker,
        &limited,
        StatusCode::TOO_MANY_REQUESTS,
        HOURLY_LIMIT,
    )
    .await;
}

#[tokio::test]
async fn changing_installation_during_mint_withholds_the_token() {
    let (broker, upstream, key, _) = granted().await;
    let (gate, call) = held_mint(&broker, &upstream, &key).await;
    broker.backend.set_github_app(Some(
        GithubAppKey::new(APP_ID.into(), INSTALLATION_ID + 1, RSA2048_PKCS8).unwrap(),
    ));
    gate.open();
    assert_refused(
        &broker,
        &call.await.unwrap(),
        StatusCode::CONFLICT,
        "the GitHub App changed",
    )
    .await;
}

#[tokio::test]
async fn same_repository_id_under_a_new_owner_requires_new_approval() {
    let (broker, upstream, key, _) = granted().await;
    upstream.script_github_token(created_for(
        &broker,
        TOKEN,
        1001,
        "example-org/example-repo",
    ));
    assert_refused(
        &broker,
        &mint(&broker, &key).await,
        StatusCode::CONFLICT,
        REPOSITORY_UNREACHABLE,
    )
    .await;
}
