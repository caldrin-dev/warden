//! The owner approves the next releases of a repository, which saves the rule for them.

use std::time::Duration;

use crate::common::quiet;
use axum::http::StatusCode;
use serde_json::{Value, json};
use warden_broker::policy::ReleaseSigningKey;
use warden_broker::requests::Clock as _;
use warden_broker::testkit::{TestBroker, TestResponse};
use warden_broker_proto::{Id, RequestStatus, Window};

use super::super::{HEAD, Harness, MANIFEST, NOW, REPO, TAG};
use super::edit::save_edit;
use super::{
    DAY, GRANTS, HAD_ONE, NONE_LEFT, ahead, ask, assert_waits, count, deny_next, granted,
    next_token, pre_approve, random_key, ready, release_app, rule_of,
};
use crate::common::ahead::put_rules_in;
use crate::common::automatic::{AGENT, Credential, change_agent_key, create};

const RULES: &str = "SELECT count(*) FROM automatic_rules";
const REVISION: &str = "SELECT max(revision) FROM automatic_rules";
const SAVES_ITS_RULE: &str =
    "Approving this saves the rule, with the number and the end that you choose here.";
/// The page of a set has no field for the number.
const SAVES_ITS_RULE_IN_SET: &str =
    "Approving this saves the rule, for the number asked and the duration you choose here.";

async fn status(h: &Harness, id: &Id) -> RequestStatus {
    let requests = &h.broker.state().requests;
    let agent = AGENT.parse().unwrap();
    requests.status(&agent, id, Duration::ZERO).await.unwrap()
}

/// Begin to approve the request behind `token` for `window` and the number `releases`.
async fn begin(h: &Harness, token: &str, window: &str, releases: Value) -> TestResponse {
    let target = h.broker.page_target_digest(token).await;
    let body = json!({"window": window, "target": target, "releases": releases});
    let path = format!("/approve/{token}/begin");
    h.broker.post_json(&path, &body).await
}

#[tokio::test]
async fn approving_saves_the_rule_and_gives_no_grant() {
    let (h, key) = ready().await;
    let asked = create(&h.broker, &key, &ahead(2, 7)).await;
    let token = next_token(&h).await;
    let approved = h.broker.approve(&token, Window::D7).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    let until = NOW + 7 * DAY;
    assert_eq!(approved.json()["rule_ends"], until);
    let allowed = RequestStatus::Allowed { until: Some(until) };
    assert_eq!(status(&h, &asked.id).await, allowed);
    assert_eq!(count(&h, GRANTS).await, 0);

    let rule = rule_of(&h, &asked.id).await;
    let approvals = h.broker.audit_events("permission_approved").await;
    assert_eq!(approvals.len(), 1, "{approvals:?}");
    assert_eq!(approvals[0]["id"], asked.id.as_str());
    assert_eq!(approvals[0]["until"], until);
    let enabled = h.broker.audit_events("automatic_rule_enabled").await;
    assert_eq!(enabled.len(), 1, "{enabled:?}");
    for entry in [&approvals[0], &enabled[0]] {
        assert_eq!(entry["rule_id"], rule.as_str());
        assert_eq!(entry["revision"], 1);
        assert!(entry["passkey_id"].is_string(), "{entry}");
    }
    let access = h.broker.get("/grants").await;
    for shown in ["Asked ahead", "2 of 2 releases left"] {
        assert!(access.body.contains(shown), "{shown}: {}", access.body);
    }
    granted(&h, &key, TAG, HEAD).await;
}

#[tokio::test]
async fn the_owner_can_change_the_number_and_the_end() {
    let (h, key) = quiet(ready()).await;
    let mut passkey = h.broker.enroll_soft_passkey().await;
    create(&h.broker, &key, &ahead(5, 30)).await;
    let token = next_token(&h).await;
    for wrong in [json!(0), json!(21), json!(-1), json!("2")] {
        let refused = begin(&h, &token, "1d", wrong.clone()).await;
        assert!(refused.status.is_client_error(), "{wrong}: {refused:?}");
    }
    let begun = begin(&h, &token, "1d", json!(1)).await;
    let (ceremony, credential) = TestBroker::sign(&mut passkey, &begun);
    // The number is the one that the passkey prompt was for.
    let finish = json!({"ceremony": ceremony, "credential": credential, "releases": 20});
    let path = format!("/approve/{token}/finish");
    let approved = h.broker.post_json(&path, &finish).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    assert_eq!(approved.json()["rule_ends"], NOW + DAY);
    let access = h.broker.get("/grants").await;
    let left = "1 of 1 releases left";
    assert!(access.body.contains(left), "{}", access.body);
    let approved_one = format!("<code>the next release of {REPO}</code>");
    let history = h.broker.get("/history").await;
    assert!(history.body.contains(&approved_one), "{}", history.body);

    granted(&h, &key, TAG, HEAD).await;
    let second = create(&h.broker, &key, &ask("v1.2.4", HEAD)).await;
    assert_waits(&h, &second, NONE_LEFT).await;
}

/// The number asked for may not be the one approved, so it does not stand in for that.
#[tokio::test]
async fn history_names_no_number_when_the_saved_rule_cannot_be_read() {
    let (h, _) = quiet(ready()).await;
    pre_approve(&h, 5, NOW + 7 * DAY).await;
    let history = h.broker.get("/history").await;
    let five = format!("<code>the next 5 releases of {REPO}</code>");
    assert!(history.body.contains(&five), "{}", history.body);
    sqlx::query("UPDATE automatic_rule_versions SET scope = '{}'")
        .execute(&h.broker.state().pool)
        .await
        .unwrap();
    let history = h.broker.get("/history").await;
    let no_number = format!("<code>releases of {REPO}</code>");
    assert!(history.body.contains(&no_number), "{}", history.body);
}

#[tokio::test]
async fn another_kind_has_no_number_of_releases() {
    let (h, key) = ready().await;
    h.broker.enroll_soft_passkey().await;
    let ssh = TestBroker::pi_request("Check backups", Window::M15);
    for request in [ssh, ask(TAG, HEAD)] {
        create(&h.broker, &key, &request).await;
        let token = next_token(&h).await;
        let refused = begin(&h, &token, "15m", json!(1)).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
        let why = "only a permission for releases has a number of releases";
        assert_eq!(refused.json()["error"], why);
    }
}

#[tokio::test]
async fn a_new_approval_replaces_the_rule_and_nothing_carries_over() {
    let (h, key) = quiet(ready()).await;
    let mut ended = Vec::new();
    // A tag gets one grant, whichever rule gives it, so the second round has tags of its own.
    for (round, paused, tag, next) in [(1, false, TAG, "v1.2.4"), (2, true, "v2.0.0", "v2.0.1")] {
        put_rules_in(&h.broker, "deleted").await;
        let rule = pre_approve(&h, 3, NOW + 7 * DAY).await;
        let first = granted(&h, &key, tag, HEAD).await;
        if paused {
            let path = format!("/automatic/{rule}/pause");
            let done = h.broker.post_json(&path, &json!({})).await;
            assert!(done.status.is_success(), "{}", done.body);
        }
        let asked = create(&h.broker, &key, &ahead(5, 30)).await;
        let token = next_token(&h).await;
        let approved = h.broker.approve(&token, Window::D30).await;
        assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);

        assert_eq!(rule_of(&h, &asked.id).await, rule, "paused {paused}");
        assert_eq!(count(&h, RULES).await, round, "paused {paused}");
        let revision = sqlx::query_scalar("SELECT revision FROM automatic_rules WHERE id = $1")
            .bind(rule.as_str())
            .fetch_one(&h.broker.state().pool);
        let revision: i64 = revision.await.unwrap();
        assert_eq!(revision, 2, "paused {paused}");
        let access = h.broker.get("/grants").await;
        let left = "5 of 5 releases left";
        assert!(access.body.contains(left), "{}", access.body);
        let revoked = h.broker.audit_events("grant_revoked").await;
        let revoked: Vec<_> = revoked.iter().map(|entry| &entry["grant_id"]).collect();
        ended.push(json!(first.grant_id));
        assert_eq!(revoked, ended.iter().collect::<Vec<_>>(), "paused {paused}");

        let again = create(&h.broker, &key, &ask(tag, HEAD)).await;
        assert_waits(&h, &again, HAD_ONE).await;
        granted(&h, &key, next, HEAD).await;
        deny_next(&h).await;
    }
}

#[tokio::test]
async fn a_release_taken_during_the_approval_refuses_it() {
    let (h, key) = quiet(ready()).await;
    pre_approve(&h, 3, NOW + 7 * DAY).await;
    let asked = create(&h.broker, &key, &ahead(5, 30)).await;
    let token = next_token(&h).await;
    let begun = h.broker.begin_approval(&token, Window::D30).await;
    let (ceremony, credential) = h.broker.sign_with_default(&begun).await;
    granted(&h, &key, TAG, HEAD).await;
    let refused = h
        .broker
        .finish_approval(&token, &ceremony, &credential)
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    let changed = "policy changed; reload and review";
    assert_eq!(refused.json()["error"], changed);
    assert_eq!(count(&h, REVISION).await, 1);
    let status = status(&h, &asked.id).await;
    assert!(matches!(status, RequestStatus::Pending), "{status:?}");
}

/// What changes between the passkey prompt and its answer.
#[derive(Debug, Clone, Copy)]
enum Meanwhile {
    SigningKey,
    Tagger,
    App,
    RuleEdited,
    RulePaused,
    RuleRemoved,
    RuleMade,
    AgentKey,
}

impl Meanwhile {
    async fn happens(self, h: &Harness, rule: &Id) {
        let backend = &h.broker.backend;
        let signing = |key| ReleaseSigningKey::for_tests(REPO, key, Some(MANIFEST), true);
        let on_rule = async |action: &str| {
            let path = format!("/automatic/{rule}/{action}");
            let done = h.broker.post_json(&path, &json!({})).await;
            assert!(done.status.is_success(), "{}", done.body);
        };
        match self {
            Self::SigningKey => backend.replace_release_keys(signing(random_key())),
            Self::Tagger => {
                let same = signing(h.key.clone());
                backend.replace_release_keys(same.with_tagger_email("other@example.com"));
            }
            Self::App => backend.set_release_app(Some(release_app("987655"))),
            Self::RuleEdited => drop(save_edit(h, rule, 4).await),
            Self::RulePaused => on_rule("pause").await,
            Self::RuleRemoved => on_rule("delete").await,
            Self::RuleMade => put_rules_in(&h.broker, "enabled").await,
            Self::AgentKey => drop(change_agent_key(&h.broker, AGENT).await),
        }
    }
}

#[tokio::test]
async fn what_changes_during_the_approval_refuses_it() {
    let (h, key) = quiet(ready()).await;
    let backend = &h.broker.backend;
    let rule = pre_approve(&h, 3, NOW + 7 * DAY).await;
    for change in [
        Meanwhile::SigningKey,
        Meanwhile::Tagger,
        Meanwhile::App,
        Meanwhile::RuleEdited,
        Meanwhile::RulePaused,
        Meanwhile::RuleMade,
        Meanwhile::RuleRemoved,
        // The agent asks with its first key until then.
        Meanwhile::AgentKey,
    ] {
        // As it was before the change of the round before.
        let same = ReleaseSigningKey::for_tests(REPO, h.key.clone(), Some(MANIFEST), true);
        backend.replace_release_keys(same);
        backend.set_release_app(Some(release_app("987654")));
        // The limits count what was asked lately.
        h.broker.clock.advance(600);
        let github = h.upstream.github_release();
        github.end_tokens_at(h.broker.clock.now() + 3600);
        // A new key also stops a rule that is there, which would refuse the approval by itself.
        let is_there = !matches!(change, Meanwhile::RuleMade | Meanwhile::AgentKey);
        let state = if is_there { "enabled" } else { "deleted" };
        put_rules_in(&h.broker, state).await;
        let asked = create(&h.broker, &key, &ahead(5, 30)).await;
        let token = next_token(&h).await;
        let begun = h.broker.begin_approval(&token, Window::D30).await;
        let (ceremony, credential) = h.broker.sign_with_default(&begun).await;
        change.happens(&h, &rule).await;
        let before = (count(&h, RULES).await, count(&h, REVISION).await);
        let finish = h.broker.finish_approval(&token, &ceremony, &credential);
        let refused = finish.await;
        assert_eq!(
            refused.status,
            StatusCode::CONFLICT,
            "{change:?}: {}",
            refused.body
        );
        let changed = "policy changed; reload and review";
        assert_eq!(refused.json()["error"], changed, "{change:?}");
        let after = (count(&h, RULES).await, count(&h, REVISION).await);
        assert_eq!(after, before, "{change:?}");
        let status = status(&h, &asked.id).await;
        assert!(
            matches!(status, RequestStatus::Pending),
            "{change:?}: {status:?}"
        );
        assert_eq!(h.broker.deny(&token).await.status, StatusCode::OK);
    }
}

#[tokio::test]
async fn releases_ahead_can_be_one_of_a_set() {
    let (h, key) = ready().await;
    let mut passkey = h.broker.enroll_soft_passkey().await;
    let signing = TestBroker::commit_signing_request("Sign", Window::H1);
    let needs = json!({"goal": "Release this week", "needs": [
        {"access": signing.access, "secs": 3600},
        {"access": ahead(2, 7).access, "secs": 7 * DAY},
    ]});
    let made = key.post(&h.broker, "/v1/permissions/request", &needs).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
    let token = next_token(&h).await;
    let page = h.broker.get(&format!("/sets/{token}")).await;
    let why = format!("Always approve is not possible: {SAVES_ITS_RULE_IN_SET}");
    assert_eq!(page.body.matches(&why).count(), 1, "{}", page.body);
    // That of the commit signing.
    let always = page.body.matches(r#"value="always""#).count();
    assert_eq!(always, 1, "{}", page.body);

    let week = json!({"approve": {"window": "7d"}});
    let hour = json!({"approve": {"window": "1h"}});
    let choices = [hour, week];
    let mut entries = h.broker.set_entries(&token, &choices).await;
    entries[1]["choice"] = json!({"always": {"window": "7d", "rule": "0".repeat(64)}});
    let path = format!("/sets/{token}/begin");
    let refused = h
        .broker
        .post_json(&path, &json!({"entries": entries}))
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(refused.json()["error"], SAVES_ITS_RULE_IN_SET);

    let done = h.broker.decide_set(&mut passkey, &token, &choices).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert_eq!((count(&h, GRANTS).await, count(&h, RULES).await), (1, 1));
    let asked: Id = serde_json::from_value(made.json()["results"][1]["id"].clone()).unwrap();
    let until = Some(NOW + 7 * DAY);
    assert_eq!(status(&h, &asked).await, RequestStatus::Allowed { until });
    let access = h.broker.get("/grants").await;
    let left = "2 of 2 releases left";
    assert!(access.body.contains(left), "{}", access.body);
}

/// The review of a rule for a request has no number of releases to choose.
#[tokio::test]
async fn the_review_of_a_rule_does_not_take_the_request() {
    let (h, key) = ready().await;
    h.broker.enroll_soft_passkey().await;
    create(&h.broker, &key, &ahead(2, 7)).await;
    let token = next_token(&h).await;
    let review = h.broker.get(&format!("/approve/{token}/automatic")).await;
    let input = json!({
        "approval": {"token": token, "window": "7d"},
        "rule": {"agent": AGENT, "repositories": [], "cap": "15m", "extras": null,
            "expires_at": NOW + 7 * DAY, "replace": null, "releases": 20},
    });
    let body = json!({"input": input, "digest": "0".repeat(64)});
    let begun = h.broker.post_json("/automatic/begin", &body).await;
    for refused in [review, begun] {
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
        assert!(refused.body.contains(SAVES_ITS_RULE), "{}", refused.body);
    }
    assert_eq!(count(&h, RULES).await, 0);
}
