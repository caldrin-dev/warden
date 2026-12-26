//! The owner decides which permissions an agent gets, not warden: without
//! `extra_permissions` an agent may ask for whatever the installation holds, the default may
//! hold a sensitive permission, and what was approved reaches a plain token.

use axum::http::StatusCode;
use serde_json::{Value, json};
use warden_broker::policy::GithubPermissionPolicy;
use warden_broker::requests::Clock as _;
use warden_broker::testkit::github_app::token_answer;
use warden_broker::testkit::upstream::HttpsUpstream;
use warden_broker::testkit::{TestBroker, TestResponse};
use warden_broker_proto::Window;
use warden_broker_proto::github_token::INSTALLATION_LACKS;

use super::extras::{LEGACY, REPO, allow, approve_with_extras, installation_with, with_extras};
use super::permissions::set;
use super::{configured_on_fake, entries, github_calls, resolved};

/// A broker whose owner set `default`, and no limit on extras.
async fn unlimited(default: &str) -> (TestBroker, String, HttpsUpstream) {
    let (broker, key, upstream) = configured_on_fake().await;
    broker
        .backend
        .set_github_permissions(Some(GithubPermissionPolicy {
            default: set(default),
            allowed_extras: None,
        }));
    (broker, key, upstream)
}

async fn ask(broker: &TestBroker, key: &str, extras: &str) -> TestResponse {
    let request = serde_json::to_value(with_extras(Window::H1, extras)).unwrap();
    broker.api_post_json(key, "/v1/requests", &request).await
}

/// Mint for `REPO` naming no permissions, GitHub answering with `held`, and return the grant
/// that the answer names and the permissions GitHub was asked for.
async fn plain_mint(
    broker: &TestBroker,
    key: &str,
    upstream: &HttpsUpstream,
    held: &[(&str, &str)],
) -> (Value, Value) {
    upstream.script_github_token(token_answer(
        "ghs_test_0123456789",
        broker.clock.now() + 3600,
        &[(1001, REPO)],
        held,
        "selected",
    ));
    let minted = broker
        .api_post_json(key, "/v1/github-token", &json!({"repository": REPO}))
        .await;
    assert_eq!(minted.status, StatusCode::OK, "{}", minted.body);
    let asked = github_calls(upstream).last().unwrap().body.clone();
    let asked: Value = serde_json::from_slice(&asked).unwrap();
    (
        minted.json()["grant_id"].clone(),
        asked["permissions"].clone(),
    )
}

#[tokio::test]
async fn without_a_limit_an_agent_gets_any_permission_the_owner_approves() {
    let (broker, key, upstream) = unlimited(LEGACY).await;
    let more = [("administration", "write")];
    upstream.answer_github_installation(Some(installation_with(&more)));
    let grant = approve_with_extras(
        &broker,
        &upstream,
        Window::H1,
        "administration:write",
        &more,
    )
    .await;
    let held = [
        ("administration", "write"),
        ("contents", "write"),
        ("issues", "write"),
        ("metadata", "read"),
        ("pull_requests", "write"),
    ];
    let (from, asked) = plain_mint(&broker, &key, &upstream, &held).await;
    assert_eq!(from, grant);
    assert_eq!(asked, held.into_iter().collect::<Value>());
}

#[tokio::test]
async fn a_permission_the_installation_lacks_is_refused_by_name_and_nobody_is_rung() {
    let (broker, key, upstream) = unlimited(LEGACY).await;
    upstream.answer_github_installation(Some(installation_with(&[("checks", "read")])));
    let refused = ask(&broker, &key, "administration:write,checks:read").await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    let why = format!("{INSTALLATION_LACKS}administration:write");
    assert!(refused.body.contains(&why), "{}", refused.body);
    assert!(broker.capture.rung().is_empty(), "nobody is rung");
    let logged = entries(&broker, "github_token_refused").await;
    assert_eq!(logged.len(), 1, "{logged:?}");
    assert_eq!(logged[0]["reason"], why);
}

#[tokio::test]
async fn an_extra_is_not_requested_while_github_cannot_say_what_is_held() {
    let (broker, key, upstream) = unlimited(LEGACY).await;
    upstream.answer_github_installation(None);
    let refused = ask(&broker, &key, "checks:read").await;
    assert!(refused.status.is_server_error(), "{}", refused.body);
    assert!(broker.capture.rung().is_empty(), "nobody is rung");
}

#[tokio::test]
async fn a_sensitive_default_is_marked_on_the_page_and_reaches_the_token() {
    let (broker, key, upstream) = unlimited("contents:write,workflows:write").await;
    let request = TestBroker::github_token_request("Push the fix", Window::H1, &[REPO]);
    let (_, token) = broker.create_request("bot", request).await;
    upstream.answer_github_installation(Some(installation_with(&[("workflows", "write")])));
    upstream.script_github_token(resolved(&broker, &[(1001, REPO)]));
    let page = broker.get(&format!("/approve/{token}")).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    for says in [
        r#"<code class="perm sensitive">workflows: write</code>"#,
        "Sensitive permissions",
    ] {
        assert!(page.body.contains(says), "{says}: {}", page.body);
    }
    assert!(!page.body.contains("beyond the default"), "{}", page.body);

    upstream.script_github_token(resolved(&broker, &[(1001, REPO)]));
    let approved = broker.approve(&token, Window::H1).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    let held = [
        ("contents", "write"),
        ("metadata", "read"),
        ("workflows", "write"),
    ];
    let (grant, asked) = plain_mint(&broker, &key, &upstream, &held).await;
    assert_eq!(asked, held.into_iter().collect::<Value>());

    // A sensitive permission that nobody approved still refuses the grant.
    sqlx::query(
        "UPDATE grants SET view = json_set(view, '$.access.permissions', \
                 'administration:write,contents:write,metadata:read,workflows:write') \
         WHERE id = $1",
    )
    .bind(grant.as_str().unwrap())
    .execute(&broker.state().pool)
    .await
    .unwrap();
    let before = upstream.received().len();
    let refused = broker
        .api_post_json(&key, "/v1/github-token", &json!({"repository": REPO}))
        .await;
    assert_eq!(
        refused.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        refused.body
    );
    assert_eq!(upstream.received().len(), before, "GitHub was not asked");
}

#[tokio::test]
async fn a_plain_token_comes_from_the_grant_approved_last() {
    let (broker, key, upstream) = configured_on_fake().await;
    allow(&broker, "contents:write", "actions:read,checks:read");
    let mut last = String::new();
    for name in ["actions", "checks"] {
        let extra = format!("{name}:read");
        last = approve_with_extras(
            &broker,
            &upstream,
            Window::H1,
            &extra,
            &[("actions", "read"), ("checks", "read")],
        )
        .await;
        broker.clock.advance(1);
    }
    let held = [
        ("checks", "read"),
        ("contents", "write"),
        ("metadata", "read"),
    ];
    let (grant, asked) = plain_mint(&broker, &key, &upstream, &held).await;
    assert_eq!(grant, last);
    assert_eq!(asked, held.into_iter().collect::<Value>());
    let minted = entries(&broker, "github_token_minted").await;
    assert_eq!(minted[0]["grant_id"], last);
}
