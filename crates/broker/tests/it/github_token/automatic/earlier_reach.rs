//! An installation rule saved before a missing `extra_permissions` meant no limit keeps the
//! reach it had: nothing but the owner's review of a new version widens it.

use crate::common::quiet;
use axum::http::StatusCode;
use serde_json::{Value, json};
use ssh_key::PrivateKey;
use warden_broker::policy::GithubPermissionPolicy;
use warden_broker::requests::Clock as _;
use warden_broker::testkit::upstream::HttpsUpstream;
use warden_broker::testkit::{TestBroker, TestResponse};
use warden_broker_proto::github_token::NO_ACTIVE_GRANT;
use warden_broker_proto::{AutomaticApproval, CreatedResponse, Id, Window};

use super::super::extras::{LEGACY, installation_with, with_extras};
use super::super::permissions::set;
use super::{AGENT, REPO, create, enable_review, input, parsed, resolved, start};
use crate::common::automatic::change_agent_key;

const WIDENS: &str = "Saving this rule lets it cover more.";
const SELECTED: &str =
    "administration:write,checks:read,contents:write,issues:write,pull_requests:write";
const FILE: &str = "[[github]]\nagent='build-agent'\nowner='example-owner'\nmode='all'\n";

/// What the App's item says; the App itself holds more.
fn item(broker: &TestBroker, default: &str, extras: Option<&str>) {
    broker
        .backend
        .set_github_permissions(Some(GithubPermissionPolicy {
            default: set(default),
            allowed_extras: extras.map(set),
        }));
}

/// Turn every saved rule into one as an earlier version stored it.
async fn age_rules(broker: &TestBroker) {
    let aged = sqlx::query(
        "UPDATE automatic_rule_versions \
         SET scope = (scope::jsonb #- '{target,installation,full_reach}')::text \
         WHERE scope LIKE '%full_reach%'",
    )
    .execute(&broker.state().pool)
    .await
    .unwrap();
    assert_eq!(aged.rows_affected(), 1);
}

/// How many stored versions of rules have the marker of the full reach.
async fn with_full_reach(broker: &TestBroker) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM automatic_rule_versions WHERE scope LIKE '%\"full_reach\":true%'",
    )
    .fetch_one(&broker.state().pool)
    .await
    .unwrap()
}

/// A broker whose App holds `administration`, `checks` and `workflows` beyond the default,
/// on an item without a limit, with a rule for the whole installation: for all permissions,
/// or for `selected`.
async fn with_rule(selected: Option<&str>) -> (TestBroker, HttpsUpstream, PrivateKey, Id) {
    let (broker, upstream, key) = start().await;
    item(&broker, LEGACY, None);
    upstream.answer_github_installation(Some(installation_with(&[
        ("administration", "write"),
        ("checks", "read"),
        ("workflows", "write"),
    ])));
    let rule = save_rule(&broker, selected).await;
    (broker, upstream, key, rule)
}

/// Save a rule for the whole installation: for all permissions, or for `selected`.
async fn save_rule(broker: &TestBroker, selected: Option<&str>) -> Id {
    let mut form = input();
    form["rule"]["repositories"] = json!([]);
    form["rule"]["installation"] = json!("example-owner");
    let (mode, extras) = selected.map_or(("all", ""), |extras| ("selected", extras));
    if selected.is_some() {
        form["rule"]["extras"] = json!(set(extras).to_string());
    }
    let review = broker
        .get(&format!(
            "/automatic/review?agent={AGENT}&repositories=&installation=example-owner\
             &extras={extras}&cap=15m&scheduled={mode}"
        ))
        .await;
    enable_review(broker, None, form, &review).await
}

/// Ask for `REPO` with `extras`. What was not approved is withdrawn again.
async fn ask(
    broker: &TestBroker,
    upstream: &HttpsUpstream,
    key: &PrivateKey,
    extras: Option<&str>,
    approved: bool,
) {
    let request = extras.map_or_else(
        || TestBroker::github_token_request("Push the fix", Window::M15, &[REPO]),
        |extras| with_extras(Window::M15, extras),
    );
    if approved {
        resolved(broker, upstream, 1001);
    }
    let created: CreatedResponse = parsed(&create(broker, key, &request).await);
    let expected = approved.then_some(AutomaticApproval::Granted);
    assert_eq!(created.automatic, expected, "{extras:?}");
    if !approved {
        let agent = AGENT.parse().unwrap();
        let requests = &broker.state().requests;
        requests.cancel(&agent, &created.id).await.unwrap();
    }
}

async fn named_mint(broker: &TestBroker, key: &PrivateKey, permissions: &str) -> TestResponse {
    let body = json!({"repository": REPO, "permissions": permissions});
    let body = serde_json::to_vec(&body).unwrap();
    broker
        .api_signed(key, AGENT, "POST", "/v1/github-token", &body)
        .await
}

#[tokio::test]
async fn an_earlier_rule_gives_no_extra_that_the_item_does_not_list() {
    for selected in [None, Some(SELECTED)] {
        let (broker, upstream, key, _) = quiet(with_rule(selected)).await;
        age_rules(&broker).await;
        for extra in ["checks:read", "administration:write"] {
            let refused = named_mint(&broker, &key, extra).await;
            assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
            assert!(refused.body.contains(NO_ACTIVE_GRANT), "{}", refused.body);
            ask(&broker, &upstream, &key, Some(extra), false).await;
        }
        // What it covered before, it still does, and what the item lists too.
        ask(&broker, &upstream, &key, None, true).await;
        item(&broker, LEGACY, Some("checks:read"));
        ask(&broker, &upstream, &key, Some("checks:read"), true).await;
    }
}

#[tokio::test]
async fn a_rule_saved_now_covers_what_the_app_holds() {
    for selected in [None, Some(SELECTED)] {
        let (broker, upstream, key, _) = quiet(with_rule(selected)).await;
        ask(&broker, &upstream, &key, Some("administration:write"), true).await;
        resolved(&broker, &upstream, 1001);
        upstream.script_github_token(super::super::token_answer(
            "ghs_test_0123456789",
            broker.clock.now() + 3600,
            &[(1001, REPO)],
            &[("checks", "read"), ("metadata", "read")],
            "selected",
        ));
        let minted = named_mint(&broker, &key, "checks:read").await;
        assert_eq!(minted.status, StatusCode::OK, "{}", minted.body);
    }
}

/// Two rules for one installation: what the earlier Allow all rule does not cover, the newer
/// Selected one does, for a request and for a mint that names its permissions.
#[tokio::test]
async fn an_earlier_allow_all_rule_does_not_hide_a_newer_selected_one() {
    let (broker, upstream, key, _) = with_rule(None).await;
    age_rules(&broker).await;
    ask(&broker, &upstream, &key, Some("checks:read"), false).await;
    save_rule(&broker, Some(SELECTED)).await;

    resolved(&broker, &upstream, 1001);
    upstream.script_github_token(super::super::token_answer(
        "ghs_test_0123456789",
        broker.clock.now() + 3600,
        &[(1001, REPO)],
        &[("checks", "read"), ("metadata", "read")],
        "selected",
    ));
    let minted = named_mint(&broker, &key, "checks:read").await;
    assert_eq!(minted.status, StatusCode::OK, "{}", minted.body);
    ask(&broker, &upstream, &key, Some("administration:write"), true).await;
    // Neither covers this one.
    ask(&broker, &upstream, &key, Some("workflows:write"), false).await;
}

/// A rule for one repository that has ended gives nothing, so it hides none either.
#[tokio::test]
async fn an_ended_rule_for_a_repository_does_not_hide_one_for_the_installation() {
    let (broker, upstream, key, _) = with_rule(None).await;
    let end = broker.clock.now() + 3600;
    resolved(&broker, &upstream, 1001);
    let review = broker
        .get(&format!(
            "/automatic/review?agent={AGENT}&repositories=example-owner%2Fexample-repo\
             &extras=&cap=15m&expires_at={end}"
        ))
        .await;
    let mut form = input();
    form["rule"]["expires_at"] = json!(end);
    enable_review(&broker, Some(&upstream), form, &review).await;
    broker.clock.advance(3600);
    ask(&broker, &upstream, &key, None, true).await;
}

/// A sensitive default made the App unusable when the rule was saved, so the owner never
/// saw the rule reach it.
#[tokio::test]
async fn an_earlier_rule_does_not_follow_a_sensitive_default() {
    for (aged, approved) in [(true, false), (false, true)] {
        let (broker, upstream, key, _) = quiet(with_rule(None)).await;
        if aged {
            age_rules(&broker).await;
        }
        item(&broker, "contents:write,workflows:write", None);
        ask(&broker, &upstream, &key, None, approved).await;
    }
}

/// Editing the limits is the only way to save a rule again: its review says that the rule
/// will cover more, and the passkey is for that.
#[tokio::test]
async fn editing_the_limits_shows_and_then_gives_the_wider_reach() {
    let (broker, upstream, key, rule) = with_rule(None).await;
    age_rules(&broker).await;
    let settings = broker.get("/automatic").await;
    assert!(
        settings.body.contains("Review wider access"),
        "{}",
        settings.body
    );
    let link =
        format!("/automatic/review?agent={AGENT}&repositories=&extras=&cap=30m&replace={rule}");
    let review = broker.get(&link).await;
    assert!(review.body.contains(WIDENS), "{}", review.body);
    // Looking changes nothing.
    ask(&broker, &upstream, &key, Some("checks:read"), false).await;

    let mut form = input();
    form["rule"]["repositories"] = json!([]);
    form["rule"]["cap"] = json!("30m");
    form["rule"]["replace"] = json!(rule);
    enable_review(&broker, None, form, &review).await;
    ask(&broker, &upstream, &key, Some("checks:read"), true).await;
    let again = broker.get(&link).await;
    assert!(!again.body.contains(WIDENS), "{}", again.body);
}

/// The review of a rule that a new agent key stopped keeps the saved access, but not the
/// earlier reach: it shows the wider one, and what the owner reviewed is what is saved.
#[tokio::test]
async fn the_review_of_a_stopped_earlier_rule_shows_and_then_gives_the_wider_reach() {
    for selected in [None, Some(SELECTED)] {
        let (broker, upstream, _, rule) = quiet(with_rule(selected)).await;
        age_rules(&broker).await;
        let key = change_agent_key(&broker, AGENT).await;
        let link =
            format!("/automatic/review?agent={AGENT}&repositories=&extras=&cap=15m&replace={rule}");
        let review = broker.get(&link).await;
        assert_eq!(review.status, StatusCode::OK, "{}", review.body);
        for says in ["not read again", WIDENS, "<bdi>Reach</bdi>"] {
            assert!(review.body.contains(says), "{says}: {}", review.body);
        }
        // Without a passkey nothing changes.
        assert_eq!(with_full_reach(&broker).await, 0);
        ask(&broker, &upstream, &key, Some("checks:read"), false).await;

        let mut form = input();
        form["rule"]["repositories"] = json!([]);
        form["rule"]["replace"] = json!(rule);
        enable_review(&broker, None, form, &review).await;
        assert_eq!(with_full_reach(&broker).await, 1);
        ask(&broker, &upstream, &key, Some("checks:read"), true).await;
    }
}

/// The file proposes the same as before, and loading it is no approval.
#[tokio::test]
async fn an_earlier_rule_from_the_file_needs_the_owners_review() {
    let (broker, upstream, key) = start().await;
    item(&broker, LEGACY, None);
    upstream.answer_github_installation(Some(installation_with(&[("checks", "read")])));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rules.toml");
    std::fs::write(&path, FILE).unwrap();
    broker
        .state()
        .requests
        .configure_github_file(Some(path.clone()))
        .await
        .unwrap();
    let mut form: Value = input();
    form["rule"]["repositories"] = json!([]);
    form["rule"]["installation"] = json!("example-owner");
    let review = broker.get("/automatic?review=0").await;
    enable_review(&broker, None, form.clone(), &review).await;
    let saved = broker.get("/automatic").await;
    assert!(saved.body.contains("GitHub · Saved"), "{}", saved.body);

    age_rules(&broker).await;
    std::fs::write(&path, FILE).unwrap();
    let page = broker.get("/automatic").await;
    assert!(
        page.body.contains("GitHub · Review needed"),
        "{}",
        page.body
    );
    ask(&broker, &upstream, &key, Some("checks:read"), false).await;
    ask(&broker, &upstream, &key, None, true).await;

    let review = broker.get("/automatic?review=0").await;
    assert!(review.body.contains(WIDENS), "{}", review.body);
    enable_review(&broker, None, form, &review).await;
    ask(&broker, &upstream, &key, Some("checks:read"), true).await;
}
