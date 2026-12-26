//! A GitHub token request may name extra permissions beyond the owner's default,
//! within the owner's allowlist; a sensitive one only for a short window; and an
//! agent has one pending request per repositories and permission set.

use axum::http::StatusCode;
use serde_json::{Value, json};
use warden_broker::policy::GithubPermissionPolicy;
use warden_broker::testkit::upstream::HttpsUpstream;
use warden_broker::testkit::{CapturingNotifier, TestBroker, break_audit_log};
use warden_broker_proto::github_token::EXTRA_NOT_ALLOWED;
use warden_broker_proto::{CreateRequest, Window};

use super::permissions::{WITH_CHECKS, set};
use super::{active_for, approved_grant, configured_on_fake, entries, installation, resolved};
use crate::common::logs::Logs;

pub(super) const REPO: &str = "example-owner/example-repo";

/// The legacy set, which is the default of a broker whose owner set none.
pub(super) const LEGACY: &str = "contents:write,issues:write,metadata:read,pull_requests:write";

/// Make `default` the owner's default and `allowed` what agents may add to it.
pub(super) fn allow(broker: &TestBroker, default: &str, allowed: &str) {
    broker
        .backend
        .set_github_permissions(Some(GithubPermissionPolicy {
            default: set(default),
            allowed_extras: Some(set(allowed)),
        }));
}

pub(super) fn with_extras(window: Window, extras: &str) -> CreateRequest {
    with_extras_for(window, &[REPO], extras)
}

/// As [`with_extras`], for `repositories`.
pub(super) fn with_extras_for(
    window: Window,
    repositories: &[&str],
    extras: &str,
) -> CreateRequest {
    TestBroker::github_token_request_with_extras("push the fix", window, repositories, extras)
}

fn without_extras(window: Window) -> CreateRequest {
    TestBroker::github_token_request("push the fix", window, &[REPO])
}

async fn post(broker: &TestBroker, key: &str, request: &CreateRequest) -> (StatusCode, String) {
    let resp = broker
        .api_post_json(key, "/v1/requests", &serde_json::to_value(request).unwrap())
        .await;
    (resp.status, resp.body)
}

/// What a tool sends: no extras, `automatic` set.
async fn post_automatic(broker: &TestBroker, key: &str) -> (StatusCode, String) {
    let mut body = serde_json::to_value(without_extras(Window::D30)).unwrap();
    body["access"]["automatic"] = json!({"by": "git_credential"});
    let resp = broker.api_post_json(key, "/v1/requests", &body).await;
    (resp.status, resp.body)
}

/// What the App's installation holds when it holds the legacy set and `more`.
pub(super) fn installation_with(
    more: &[(&str, &str)],
) -> warden_broker::testkit::upstream::Scripted {
    let mut held = vec![
        ("contents", "write"),
        ("issues", "write"),
        ("metadata", "read"),
        ("pull_requests", "write"),
    ];
    held.extend_from_slice(more);
    installation(&held)
}

/// Ask for `REPO` as `bot` with `extras` for `window`, approve it, and return the
/// grant. The installation holds the legacy set and `more`, which the caller names
/// for the extras it asks.
pub(super) async fn approve_with_extras(
    broker: &TestBroker,
    upstream: &HttpsUpstream,
    window: Window,
    extras: &str,
    more: &[(&str, &str)],
) -> String {
    let (created, token) = broker
        .create_request("bot", with_extras(window, extras))
        .await;
    upstream.answer_github_installation(Some(installation_with(more)));
    upstream.script_github_token(resolved(broker, &[(1001, REPO)]));
    let approved = broker.approve(&token, window).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    // Read from the request, not the lookup: the agent may hold other grants on
    // `REPO`, and the lookup picks among them.
    approved_grant(broker, "bot", &created.id).await
}

fn created_id(body: &str) -> String {
    let value: Value = serde_json::from_str(body).unwrap();
    value["id"].as_str().unwrap().to_owned()
}

async fn pending_count(broker: &TestBroker) -> usize {
    broker
        .state()
        .requests
        .pending_requests()
        .await
        .unwrap()
        .readable
        .len()
}

#[tokio::test]
async fn extra_outside_allowlist_refused() {
    let (broker, key, _upstream) = configured_on_fake().await;
    allow(&broker, LEGACY, "metadata:read");
    let (status, body) = post(&broker, &key, &with_extras(Window::D7, "checks:read")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body.contains(&format!("{EXTRA_NOT_ALLOWED}checks:read")),
        "{body}"
    );
    assert!(broker.capture.rung().is_empty(), "nobody is rung");
    assert_eq!(pending_count(&broker).await, 0);
    // The refusal is in the audit log, with the known permission name only.
    let refused = entries(&broker, "github_token_refused").await;
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert_eq!(
        refused[0]["reason"],
        format!("{EXTRA_NOT_ALLOWED}checks:read"),
        "{refused:?}"
    );
}

/// An agent can cause refusals for as long as the log takes nothing. One that History shows
/// too counts with the others of which only so many wait.
#[tokio::test]
async fn a_refusal_kept_for_history_counts_towards_the_limit_and_is_logged_once() {
    let logs = Logs::capture();
    let (broker, key, _upstream) = configured_on_fake().await;
    allow(&broker, LEGACY, "metadata:read");
    let pool = &broker.state().pool;
    break_audit_log(pool).await;
    let (status, body) = post(&broker, &key, &with_extras(Window::D7, "checks:read")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let waiting: Vec<(String, Option<i64>)> =
        sqlx::query_as("SELECT event::jsonb ->> 'type', counted FROM unwritten_audit")
            .fetch_all(pool)
            .await
            .unwrap();
    assert_eq!(waiting, [("github_token_refused".to_owned(), Some(0))]);
    broker.state().requests.flush_waiting_entries().await;
    assert_eq!(logs.count("GithubTokenRefused"), 1);
}

#[tokio::test]
async fn extra_not_in_allowlist_refused_before_prompt() {
    let (broker, key, _upstream) = configured_on_fake().await;
    allow(&broker, LEGACY, "checks:read");
    let (status, body) = post(&broker, &key, &with_extras(Window::H1, "workflows:write")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body.contains(&format!("{EXTRA_NOT_ALLOWED}workflows:write")),
        "{body}"
    );
    assert!(broker.capture.rung().is_empty(), "nobody is rung");
    assert_eq!(pending_count(&broker).await, 0);
}

#[tokio::test]
async fn extra_above_allowed_level_refused() {
    let (broker, key, _upstream) = configured_on_fake().await;
    allow(&broker, LEGACY, "checks:read");
    let (status, body) = post(&broker, &key, &with_extras(Window::D7, "checks:write")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body.contains(&format!(
            "{EXTRA_NOT_ALLOWED}checks:write (only read is allowed)"
        )),
        "{body}"
    );
    let (status, body) = post(&broker, &key, &with_extras(Window::D7, "checks:read")).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn full_set_is_default_plus_extras() {
    let (broker, key, upstream) = configured_on_fake().await;
    allow(&broker, LEGACY, "actions:read,checks:read");
    let (status, body) = post(&broker, &key, &with_extras(Window::D7, "checks:read")).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let bell = broker.capture.next().await;
    let id = created_id(&body).parse().unwrap();
    let stored = broker
        .state()
        .requests
        .stored_permissions(&id)
        .await
        .unwrap();
    assert_eq!(stored.full, set(WITH_CHECKS));
    assert_eq!(
        stored
            .beyond_default
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["checks:read"]
    );
    upstream.script_github_token(resolved(&broker, &[(1001, REPO)]));
    let approved = broker
        .approve(&CapturingNotifier::token(&bell), Window::D7)
        .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    let grant = active_for(&broker, "bot", REPO).await.unwrap().grant;
    assert_eq!(grant.permissions.known().unwrap(), set(WITH_CHECKS));
    assert_eq!(
        grant.extra_permissions.unwrap().known().unwrap(),
        set("checks:read")
    );
}

#[tokio::test]
async fn extra_covered_by_default_not_marked() {
    let (broker, key, _upstream) = configured_on_fake().await;
    allow(&broker, WITH_CHECKS, "checks:read");
    let (status, body) = post(&broker, &key, &with_extras(Window::D7, "checks:read")).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let id = created_id(&body).parse().unwrap();
    let stored = broker
        .state()
        .requests
        .stored_permissions(&id)
        .await
        .unwrap();
    assert_eq!(stored.full, set(WITH_CHECKS));
    assert_eq!(stored.beyond_default, Vec::new());
}

#[tokio::test]
async fn requests_for_other_permissions_wait_side_by_side() {
    let (broker, key, _upstream) = configured_on_fake().await;
    allow(&broker, LEGACY, "actions:read,checks:read");
    let (status, plain) = post(&broker, &key, &without_extras(Window::D7)).await;
    assert_eq!(status, StatusCode::CREATED, "{plain}");
    let (status, checks) = post(&broker, &key, &with_extras(Window::D7, "checks:read")).await;
    assert_eq!(status, StatusCode::CREATED, "{checks}");
    assert_ne!(created_id(&plain), created_id(&checks));
    let (status, again) = post(&broker, &key, &with_extras(Window::D7, "checks:read")).await;
    assert_eq!(status, StatusCode::CREATED, "{again}");
    assert_eq!(created_id(&again), created_id(&checks));
    assert_eq!(
        serde_json::from_str::<Value>(&again).unwrap()["created"],
        false
    );
    let (status, actions) = post(&broker, &key, &with_extras(Window::D7, "actions:read")).await;
    assert_eq!(status, StatusCode::CREATED, "{actions}");
    // A tool's automatic request asks for no extras: it joins the plain one.
    let (status, automatic) = post_automatic(&broker, &key).await;
    assert_eq!(status, StatusCode::CREATED, "{automatic}");
    assert_eq!(created_id(&automatic), created_id(&plain));
    assert_eq!(pending_count(&broker).await, 3);
    assert_eq!(
        entries(&broker, "github_token_refused").await,
        [] as [Value; 0]
    );
}

#[tokio::test]
async fn pending_with_same_extras_returns_it() {
    let (broker, key, _upstream) = configured_on_fake().await;
    allow(&broker, LEGACY, "checks:read");
    let (status, first) = post(&broker, &key, &with_extras(Window::D7, "checks:read")).await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let (status, second) = post(&broker, &key, &with_extras(Window::D7, "checks:read")).await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    assert_eq!(created_id(&first), created_id(&second));
    assert_eq!(
        serde_json::from_str::<Value>(&second).unwrap()["created"],
        false
    );
    assert_eq!(pending_count(&broker).await, 1);
}

#[tokio::test]
async fn summary_names_extras() {
    let (broker, _key, _upstream) = configured_on_fake().await;
    allow(&broker, LEGACY, "actions:read,checks:read");
    broker
        .create_request("bot", with_extras(Window::D7, "checks:read,actions:read"))
        .await;
    let created = entries(&broker, "request_created").await;
    let summary = created[0]["summary"].as_str().unwrap();
    assert!(
        summary.starts_with(&format!(
            "github token for {REPO} +actions:read,checks:read for "
        )),
        "{summary}"
    );
}

#[tokio::test]
async fn requests_with_any_permission_set_can_use_the_shared_range() {
    let (broker, key, _upstream) = configured_on_fake().await;
    allow(&broker, LEGACY, "checks:read,workflows:write");
    for request in [
        without_extras(Window::MIN),
        with_extras(Window::MIN, "checks:read"),
        with_extras(Window::MAX, "workflows:write"),
    ] {
        let (status, body) = post(&broker, &key, &request).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
    assert_eq!(pending_count(&broker).await, 3);
}

#[tokio::test]
async fn approving_a_sensitive_request_can_extend_it() {
    let (broker, key, upstream) = configured_on_fake().await;
    allow(&broker, LEGACY, "workflows:write");
    let (status, body) = post(&broker, &key, &with_extras(Window::H1, "workflows:write")).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let bell = broker.capture.next().await;
    let token = CapturingNotifier::token(&bell);
    broker.enroll_soft_passkey().await;
    upstream.answer_github_installation(Some(installation(&[
        ("contents", "write"),
        ("issues", "write"),
        ("metadata", "read"),
        ("pull_requests", "write"),
        ("workflows", "write"),
    ])));
    upstream.script_github_token(resolved(&broker, &[(1001, REPO)]));
    let approved = broker.approve(&token, Window::MAX).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    let active = active_for(&broker, "bot", REPO).await.unwrap();
    assert_eq!(active.window_secs, Window::MAX.secs());
    assert_eq!(
        active.grant.extra_permissions.unwrap().known().unwrap(),
        set("workflows:write")
    );
}

/// The approval page of `request` under a policy that allows `workflows:write` and
/// `checks:read` beyond the legacy default.
async fn extras_page(request: CreateRequest) -> String {
    let (broker, _key, upstream) = configured_on_fake().await;
    allow(&broker, LEGACY, "checks:read,workflows:write");
    let (_, token) = broker.create_request("bot", request).await;
    upstream.script_github_token(resolved(&broker, &[(1001, REPO)]));
    upstream.answer_github_installation(Some(installation(&[
        ("checks", "read"),
        ("contents", "write"),
        ("issues", "write"),
        ("metadata", "read"),
        ("pull_requests", "write"),
        ("workflows", "write"),
    ])));
    let page = broker.get(&format!("/approve/{token}")).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    page.body
}

fn offered(body: &str) -> Vec<&'static str> {
    ["15m", "30m", "1h", "4h", "1d", "7d", "30d"]
        .into_iter()
        .filter(|w| body.contains(&format!("data-window=\"{w}\"")))
        .collect()
}

#[tokio::test]
async fn sensitive_request_page_offers_the_shared_presets() {
    let body = extras_page(with_extras(Window::M30, "workflows:write")).await;
    assert_eq!(offered(&body), ["15m", "1d", "30d"], "{body}");
    assert!(
        body.contains(r#"id="grant-window" type="text" value="30m""#),
        "{body}"
    );
    assert!(
        body.contains(r#"<code class="perm sensitive">workflows: write</code>"#),
        "{body}"
    );
    // Requests with other extras see the same presets.
    let body = extras_page(with_extras(Window::D7, "checks:read")).await;
    assert_eq!(offered(&body), ["15m", "1d", "30d"], "{body}");
    assert!(
        body.contains(r#"id="grant-window" type="text" value="7d""#),
        "{body}"
    );
}

#[tokio::test]
async fn extra_permissions_are_local_to_the_selected_owner() {
    let (broker, key, upstream) = configured_on_fake().await;
    let allowed =
        warden_broker::testkit::github_app::app_with_permissions(GithubPermissionPolicy {
            default: set("contents:read"),
            allowed_extras: Some(set("checks:write")),
        });
    let other =
        warden_broker::testkit::github_app::other_app_with_permissions(GithubPermissionPolicy {
            default: set(LEGACY),
            allowed_extras: Some(set("metadata:read")),
        });
    broker
        .backend
        .set_github_accounts(vec![("example-owner", allowed), ("example-org", other)]);
    let request = with_extras_for(Window::D7, &["example-org/example-repo"], "checks:write");
    let (status, body) = post(&broker, &key, &request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.contains(EXTRA_NOT_ALLOWED));
    let (status, body) = post(&broker, &key, &with_extras(Window::D7, "checks:write")).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(upstream.received().is_empty());
}
