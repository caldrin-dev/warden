//! What the approval, pending, grants and history pages say about a GitHub token.

use axum::http::StatusCode;
use serde_json::json;
use warden_broker::testkit::TestBroker;
use warden_broker_proto::Window;
use warden_broker_proto::github_token::NOT_CONFIGURED;

use warden_broker::policy::GithubPermissionPolicy;
use warden_broker_proto::github_permissions::PermissionSet;

use super::{configured_on_fake, installation, resolved};

/// The page beside a live grant that cannot be read has Deny alone, and the route it
/// posts to denies although the grant stays damaged. Once denied, the link has no button.
#[tokio::test]
async fn a_request_beside_a_damaged_grant_can_be_denied_on_its_page() {
    let (broker, _key, upstream) = configured_on_fake().await;
    let damaged = super::approve(&broker, &upstream, "bot", Window::D30).await;
    let request =
        TestBroker::github_token_request("push more", Window::D7, &["example-owner/other-repo"]);
    let (created, token) = broker.create_request("bot", request).await;
    let pool = &broker.state().pool;
    sqlx::query("UPDATE grants SET view = 'planted' WHERE id = $1")
        .bind(&damaged)
        .execute(pool)
        .await
        .unwrap();

    upstream.script_github_token(resolved(&broker, &[(1002, "example-owner/other-repo")]));
    let link = format!("/approve/{token}");
    let page = broker.get(&link).await;
    assert_eq!(page.status, StatusCode::CONFLICT, "{}", page.body);
    assert!(page.body.contains(&damaged), "{}", page.body);
    assert!(!page.body.contains("planted"), "{}", page.body);
    assert!(page.body.contains(r#"id="deny""#), "{}", page.body);
    assert_eq!(page.body.matches("<button").count(), 1, "{}", page.body);

    let denied = broker.deny(&token).await;
    assert_eq!(denied.status, StatusCode::OK, "{}", denied.body);
    assert_eq!(denied.json()["message"], "Denied.");
    let stored: String = sqlx::query_scalar("SELECT status FROM requests WHERE id = $1")
        .bind(created.id.as_str())
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(stored, "denied");
    let entries = broker.audit_events("denied").await;
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0]["id"], json!(created.id));
    let active: i64 =
        sqlx::query_scalar("SELECT count(*) FROM grants WHERE id = $1 AND revoked_at IS NULL")
            .bind(&damaged)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(active, 1, "denying leaves the damaged grant to the owner");

    let page = broker.get(&link).await;
    assert_eq!(page.status, StatusCode::NOT_FOUND, "{}", page.body);
    assert!(!page.body.contains("<button"), "{}", page.body);
}

#[tokio::test]
async fn approval_page_names_app_installation_and_permissions() {
    let (broker, _key, upstream) = configured_on_fake().await;
    let (_, token) = broker
        .create_request(
            "bot",
            TestBroker::github_token_request(
                "push the fix",
                Window::D30,
                &["example-owner/example-repo"],
            ),
        )
        .await;
    upstream.script_github_token(resolved(&broker, &[(1001, "example-owner/example-repo")]));
    let page = broker.get(&format!("/approve/{token}")).await;
    assert_eq!(page.status, StatusCode::OK);
    for says in [
        "123456",
        "7654321",
        "contents: write",
        "pull_requests: write",
        "issues: write",
        "metadata: read",
        "Can push and merge on <bdi>example-owner/example-repo</bdi>",
        "it works until it expires, at most 1 hour after it was issued",
        "30 days",
    ] {
        assert!(page.body.contains(says), "{says}: {}", page.body);
    }
    for preset in ["15m", "1d", "30d"] {
        assert!(
            page.body.contains(&format!(r#"data-window="{preset}""#)),
            "{preset}"
        );
    }
    assert!(
        page.body
            .contains(r#"id="grant-window" type="text" value="30d""#)
    );
    assert!(
        page.body
            .contains(r#"data-window="30d" aria-pressed="true""#)
    );
    let pending = broker.get("/pending").await;
    assert!(pending.body.contains("7654321"), "{}", pending.body);
    assert!(
        pending
            .body
            .contains("Review the request to see its GitHub permissions."),
        "{}",
        pending.body
    );
}

#[tokio::test]
async fn destination_changed_between_page_and_approve() {
    let (broker, _key, upstream) = configured_on_fake().await;
    let (_, token) = broker
        .create_request(
            "bot",
            TestBroker::github_token_request(
                "push the fix",
                Window::D7,
                &["example-owner/example-repo"],
            ),
        )
        .await;
    let mut auth = broker.enroll_soft_passkey().await;
    upstream.script_github_token(resolved(&broker, &[(1001, "example-owner/example-repo")]));
    let begin = broker.begin_approval(&token, Window::D7).await;
    let (ceremony, credential) = TestBroker::sign(&mut auth, &begin);
    // Another installation of the same App.
    let other = warden_broker::policy::GithubAppKey::new(
        "123456".to_owned(),
        1,
        warden_broker::testkit::github_app::RSA2048_PKCS8,
    )
    .unwrap();
    broker.backend.set_github_app(Some(other));
    let finish = broker.finish_approval(&token, &ceremony, &credential).await;
    assert_eq!(finish.status, StatusCode::CONFLICT, "{}", finish.body);
    assert_eq!(
        finish.json(),
        json!({"error": "policy changed; reload and review"})
    );
    assert!(
        broker
            .get("/grants")
            .await
            .body
            .contains("No active grants")
    );

    // The App removed altogether: a fresh ceremony cannot start, and nothing is granted.
    broker.backend.set_github_app(None);
    let begin = broker.begin_approval(&token, Window::D7).await;
    assert_eq!(begin.status, StatusCode::BAD_REQUEST, "{}", begin.body);
    assert!(
        begin.body.contains(NOT_CONFIGURED),
        "the refusal names the cause: {}",
        begin.body
    );
    assert!(
        broker
            .get("/grants")
            .await
            .body
            .contains("No active grants")
    );
}

#[tokio::test]
async fn grants_page_shows_github_token_grant_and_end() {
    let (broker, _key, upstream) = configured_on_fake().await;
    super::approve(&broker, &upstream, "bot", Window::D30).await;
    let grants = broker.get("/grants").await;
    for says in [
        "7654321",
        "(in 30 days)",
        "minted when the agent asks",
        "1 hour",
        "class=\"revoke\"",
        "data-kind=\"github-token\"",
    ] {
        assert!(grants.body.contains(says), "{says}: {}", grants.body);
    }
    assert!(
        !grants.body.contains("No calls in flight"),
        "{}",
        grants.body
    );
    assert!(grants.body.contains("class=\"renew\""), "{}", grants.body);
    let history = broker.get("/history").await;
    assert!(history.body.contains("github token"), "{}", history.body);
    assert!(history.body.contains("30d"), "{}", history.body);
}

const REPO: &str = "example-owner/example-repo";

fn set(text: &str) -> PermissionSet {
    PermissionSet::parse(text).unwrap()
}

/// A request for `REPO` made under `default`, and its approval page's body.
async fn page_under(
    default: &str,
    installation_holds: Option<&[(&str, &str)]>,
) -> (StatusCode, String) {
    let (broker, _key, upstream) = configured_on_fake().await;
    broker
        .backend
        .set_github_permissions(Some(GithubPermissionPolicy {
            default: set(default),
            allowed_extras: Some(PermissionSet::metadata_only()),
        }));
    let (_, token) = broker
        .create_request(
            "bot",
            TestBroker::github_token_request("push the fix", Window::D7, &[REPO]),
        )
        .await;
    upstream.answer_github_installation(installation_holds.map(installation));
    upstream.script_github_token(resolved(&broker, &[(1001, REPO)]));
    let page = broker.get(&format!("/approve/{token}")).await;
    (page.status, page.body)
}

#[tokio::test]
async fn page_lists_the_full_set() {
    let (status, body) = page_under(
        "checks:read,contents:write,issues:write,pull_requests:write",
        Some(&[
            ("checks", "read"),
            ("contents", "write"),
            ("issues", "write"),
            ("metadata", "read"),
            ("pull_requests", "write"),
        ]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    for says in ["checks: read", "contents: write", "metadata: read"] {
        assert!(body.contains(says), "{says}: {body}");
    }
    assert!(body.contains(r#"id="approve""#), "{body}");
}

#[tokio::test]
async fn page_says_which_permissions_the_app_lacks() {
    let (status, body) = page_under(
        "checks:read,contents:write,issues:write,pull_requests:write",
        Some(&[
            ("contents", "write"),
            ("issues", "write"),
            ("metadata", "read"),
            ("pull_requests", "write"),
        ]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("the App does not hold <code>checks:read</code> on GitHub"),
        "{body}"
    );
    assert!(!body.contains(r#"id="approve""#), "{body}");
}

#[tokio::test]
async fn page_says_when_installation_unreadable() {
    let (status, body) = page_under("contents:write,issues:write,pull_requests:write", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("could not read the App"), "{body}");
    assert!(!body.contains(r#"id="approve""#), "{body}");
}
