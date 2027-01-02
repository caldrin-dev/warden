//! The owner edits a rule for the next releases, and enables it again after a review.

use std::time::Duration;

use crate::common::quiet;
use axum::http::StatusCode;
use serde_json::{Value, json};
use warden_broker::audit::AuditEvent;
use warden_broker::policy::ReleaseSigningKey;
use warden_broker::testkit::{TestBroker, TestResponse};
use warden_broker_proto::{AutomaticApproval, Id, RequestStatus, Window};

use super::super::{HEAD, Harness, MANIFEST, NOW, REPO, TAG};
use super::{
    DAY, HAD_ONE, IN_REVIEW, NONE_LEFT, ask, assert_waits, count, deny_next, granted, pre_approve,
    random_key, ready,
};
use crate::common::automatic::{AGENT, begin, create, enable};

const UNTIL: i64 = NOW + 7 * DAY;
const CHANGED: &str = "the rule or its access changed after you reviewed it, so nothing was \
                       saved; reload and review it again";
const ENDS_GRANTS: &str = "Saving this ends the release grants that the rule gave. A release in \
                           progress stops, and its remaining steps need your approval.";
const REVISION: &str = "SELECT max(revision) FROM automatic_rules";

/// Open the review of `rule` with these limits. Returns the page and the input that saves it.
async fn review_edit(
    h: &Harness,
    rule: &Id,
    releases: Option<i64>,
    until: Option<i64>,
) -> (TestResponse, Value) {
    let field = |name, value: Option<i64>| value.map_or_default(|value| format!("&{name}={value}"));
    let path = format!(
        "/automatic/review?agent={AGENT}&repositories=&extras=&cap=15m&replace={rule}{}{}",
        field("releases", releases),
        field("expires_at", until)
    );
    let mut input = json!({"approval": null, "rule": {"agent": AGENT, "repositories": [],
        "cap": "15m", "extras": null, "expires_at": until, "replace": rule}});
    if let Some(releases) = releases {
        input["rule"]["releases"] = releases.into();
    }
    (h.broker.get(&path).await, input)
}

/// The reviewed page of an edit, and what the owner's passkey signs to save it.
async fn sign_edit(h: &Harness, rule: &Id, releases: i64) -> (TestResponse, Value) {
    let (review, input) = review_edit(h, rule, Some(releases), Some(UNTIL)).await;
    let mut passkey = h.broker.enroll_soft_passkey().await;
    let begun = begin(&h.broker, &input, &review).await;
    assert_eq!(begun.status, StatusCode::OK, "{}", begun.body);
    let (ceremony, credential) = TestBroker::sign(&mut passkey, &begun);
    let finish = json!({"input": input, "ceremony": ceremony, "credential": credential});
    (review, finish)
}

/// Save `rule` for `releases` more until [`UNTIL`]. Returns the page that the owner reviewed.
pub(super) async fn save_edit(h: &Harness, rule: &Id, releases: i64) -> String {
    let (review, finish) = sign_edit(h, rule, releases).await;
    let saved = h.broker.post_json("/automatic/finish", &finish).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
    review.body
}

#[tokio::test]
async fn an_edit_sets_what_is_left_from_then_on() {
    let (h, key) = quiet(ready()).await;
    let rule = pre_approve(&h, 2, UNTIL).await;
    granted(&h, &key, TAG, HEAD).await;
    let form = h.broker.get(&format!("/automatic?edit={rule}")).await;
    let field = "name=\"releases\" type=\"number\" min=\"1\" max=\"20\" required value=\"1\"";
    assert!(form.body.contains(field), "{}", form.body);
    assert!(form.body.contains(ENDS_GRANTS), "{}", form.body);

    save_edit(&h, &rule, 3).await;
    let access = h.broker.get("/grants").await;
    let left = "3 of 3 releases left";
    assert!(access.body.contains(left), "{}", access.body);
    let scope: String =
        sqlx::query_scalar("SELECT scope FROM automatic_rule_versions WHERE revision = 2")
            .fetch_one(&h.broker.state().pool)
            .await
            .unwrap();
    let scope: Value = serde_json::from_str(&scope).unwrap();
    // Whatever the form sent: the length of a grant is the request's.
    assert_eq!(scope["cap"], json!(Window::MAX));

    for tag in ["v1.2.4", "v1.2.5", "v1.2.6"] {
        let grant = granted(&h, &key, tag, HEAD).await;
        assert_eq!(grant.not_after, NOW + DAY, "{tag}");
    }
    let fourth = create(&h.broker, &key, &ask("v1.2.7", HEAD)).await;
    assert_waits(&h, &fourth, NONE_LEFT).await;
}

#[tokio::test]
async fn an_edit_ends_the_release_in_progress() {
    let (h, key) = ready().await;
    let rule = pre_approve(&h, 2, UNTIL).await;
    let first = create(&h.broker, &key, &ask(TAG, HEAD)).await;
    assert_eq!(first.automatic, Some(AutomaticApproval::Granted));

    let review = save_edit(&h, &rule, 2).await;
    assert!(review.contains(ENDS_GRANTS), "{review}");
    let agent = AGENT.parse().unwrap();
    let requests = &h.broker.state().requests;
    let status = requests.status(&agent, &first.id, Duration::ZERO).await;
    assert_eq!(status.unwrap(), RequestStatus::Revoked);
    let target = json!({"repository": REPO, "tag": TAG}).to_string();
    let tagged = h
        .broker
        .api_signed(&key, AGENT, "POST", "/v1/release/tag", target.as_bytes())
        .await;
    assert!(tagged.status.is_client_error(), "{}", tagged.body);
    let revoked = h.broker.audit_events("grant_revoked").await;
    assert_eq!(revoked.len(), 1, "{revoked:?}");
    assert_eq!(revoked[0]["by"], "automatic approval rule stopped");
}

#[tokio::test]
async fn an_edit_does_not_give_a_counted_release_again() {
    let (h, key) = quiet(ready()).await;
    let rule = pre_approve(&h, 2, UNTIL).await;
    granted(&h, &key, TAG, HEAD).await;
    save_edit(&h, &rule, 2).await;
    let again = create(&h.broker, &key, &ask(TAG, HEAD)).await;
    assert_waits(&h, &again, HAD_ONE).await;
    deny_next(&h).await;
    granted(&h, &key, "v1.2.4", HEAD).await;
}

#[tokio::test]
async fn a_release_taken_during_the_review_refuses_the_edit() {
    let (h, key) = quiet(ready()).await;
    let rule = pre_approve(&h, 2, UNTIL).await;
    let (_, finish) = sign_edit(&h, &rule, 2).await;
    granted(&h, &key, TAG, HEAD).await;
    let refused = h.broker.post_json("/automatic/finish", &finish).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(refused.json()["error"], CHANGED);
    assert_eq!(count(&h, REVISION).await, 1);
}

/// The count is read again with the change itself: a release can be taken after the signed review
/// was compared, and before anything is saved.
#[tokio::test]
async fn a_release_taken_while_the_edit_is_saved_refuses_it() {
    let (h, key) = ready().await;
    let rule = pre_approve(&h, 2, UNTIL).await;
    granted(&h, &key, TAG, HEAD).await;
    let set_reused = async |reused: i64| {
        sqlx::query("UPDATE automatic_decisions SET reused = $1")
            .bind(reused)
            .execute(&h.broker.state().pool)
            .await
            .unwrap();
    };
    // Not counted until the edit is being saved.
    set_reused(1).await;
    let (_, finish) = sign_edit(&h, &rule, 2).await;
    let stall = h
        .broker
        .state()
        .audit
        .stall_appends(|event| matches!(event, AuditEvent::AutomaticRuleEnabled(_)));
    let finishing = h.broker.post_json("/automatic/finish", &finish);
    let (refused, ()) = tokio::join!(finishing, async {
        stall.until_holding(1).await;
        set_reused(0).await;
        drop(stall);
    });
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(refused.json()["error"], CHANGED);
    assert_eq!(count(&h, REVISION).await, 1);
}

#[tokio::test]
async fn an_edit_needs_a_number_and_an_end() {
    let (h, key) = quiet(ready()).await;
    let rule = pre_approve(&h, 2, UNTIL).await;
    let out_of_range = "must be a whole number from 1 to 20";
    for (releases, until, why) in [
        (None, Some(UNTIL), "choose how many releases are left"),
        (Some(0), Some(UNTIL), out_of_range),
        (Some(21), Some(UNTIL), out_of_range),
        (Some(2), None, "a rule for releases needs an end date"),
        (Some(2), Some(NOW), "choose an end date in the future"),
    ] {
        assert_refused(&h, &rule, releases, until, why).await;
    }

    // The rule for an exact access has no number.
    let request = TestBroker::pi_request("Check backups", Window::M15);
    let (_, exact) = enable(&h.broker, &key, &request).await;
    let why = "only a rule for releases has a number of releases";
    assert_refused(&h, &exact, Some(2), Some(UNTIL), why).await;
}

/// Check that neither the page nor the ceremony takes the edit, both saying `why`.
async fn assert_refused(
    h: &Harness,
    rule: &Id,
    releases: Option<i64>,
    until: Option<i64>,
    why: &str,
) {
    let (review, input) = review_edit(h, rule, releases, until).await;
    let body = json!({"input": input, "digest": "0".repeat(64)});
    let begun = h.broker.post_json("/automatic/begin", &body).await;
    for refused in [review, begun] {
        assert!(refused.status.is_client_error(), "{why}: {}", refused.body);
        assert!(refused.body.contains(why), "{why}: {}", refused.body);
    }
    assert_eq!(count(h, REVISION).await, 1, "{why}");
}

#[tokio::test]
async fn the_owner_accepts_a_changed_key_on_the_rules_page() {
    let (h, key) = quiet(ready()).await;
    let rule = pre_approve(&h, 2, UNTIL).await;
    let new = ReleaseSigningKey::for_tests(REPO, random_key(), Some(MANIFEST), true);
    let fingerprint = new.fingerprint();
    h.broker.backend.replace_release_keys(new);
    let stopped = create(&h.broker, &key, &ask(TAG, HEAD)).await;
    assert_waits(&h, &stopped, IN_REVIEW).await;
    deny_next(&h).await;
    let rules = h.broker.get("/automatic").await;
    assert!(rules.body.contains("Review and enable"), "{}", rules.body);

    let review = save_edit(&h, &rule, 1).await;
    let (_, changed) = review.split_once("<bdi>Signing key</bdi>").unwrap();
    let shown = format!("to <code><bdi>{fingerprint}</bdi></code>");
    assert!(changed.contains(&shown), "{changed}");
    for now in ["Tagger name now", "Release App ID now"] {
        assert!(changed.contains(now), "{now}: {changed}");
    }
    granted(&h, &key, "v1.2.4", HEAD).await;
}
