//! An automatic release decision may only repeat the exact release and steps.

use crate::common::ahead::put_rules_in;
use crate::common::automatic as ceremony;
use crate::common::quiet;

use axum::http::StatusCode;
use getrandom::{SysRng, rand_core::UnwrapErr};
use serde_json::json;
use ssh_key::{Algorithm, PrivateKey};
use warden_broker::policy::ReleaseSigningKey;
use warden_broker::requests::Clock as _;
use warden_broker::testkit::{CapturingNotifier, TestBroker};
use warden_broker_proto::{AutomaticApproval, Window};

use super::{HEAD, Harness, MANIFEST, PARENT, REPO, SIDE, Shape, TAG, harness, repo};
use ceremony::{
    AGENT, begin, change_agent_key, create, enable, review_edit, revoke, sign_reviewed_rule,
};

#[tokio::test]
async fn release_rule_rechecks_the_commit_tag_and_steps() {
    let h = quiet(harness(Shape::Everything)).await;
    let broker = &h.broker;
    let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    let request = TestBroker::release_request("Release", REPO, TAG, HEAD, Window::M15);
    enable(broker, &key, &request).await;
    let agent = AGENT.parse().unwrap();
    let tag = TAG.to_owned().try_into().unwrap();
    let first = broker
        .state()
        .requests
        .active_release(&agent, &repo(REPO), &tag)
        .await
        .unwrap()
        .unwrap();
    revoke(broker, &key, first.grant_id()).await;
    let next = create(broker, &key, &request).await;
    assert_eq!(next.automatic, Some(AutomaticApproval::Granted));
    let again = broker
        .state()
        .requests
        .active_release(&agent, &repo(REPO), &tag)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(again.grant_id(), first.grant_id());
    assert_eq!(again.grant(), first.grant());
    revoke(broker, &key, again.grant_id()).await;
    for (tag, commit) in [(TAG, PARENT), ("v1.2.4", HEAD)] {
        let other = TestBroker::release_request("Another release", REPO, tag, commit, Window::M15);
        assert_eq!(create(broker, &key, &other).await.automatic, None);
    }
}

/// From the owner's approval to the tag that a grant of the rule creates (warden-49bn.8).
#[tokio::test]
async fn a_release_rule_lets_its_token_create_the_tag() {
    let h = harness(Shape::Everything).await;
    let broker = &h.broker;
    let key = broker.add_agent(AGENT).await;
    let request = TestBroker::release_request("Release", REPO, TAG, HEAD, Window::M15);
    enable(broker, &key, &request).await;
    let agent = AGENT.parse().unwrap();
    let tag = TAG.to_owned().try_into().unwrap();
    let first = broker
        .state()
        .requests
        .active_release(&agent, &repo(REPO), &tag)
        .await
        .unwrap()
        .unwrap();
    let path = format!("/v1/grants/{}/revoke", first.grant_id());
    let revoked = broker.api_post_json(&key, &path, &json!({})).await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT, "{}", revoked.body);

    let next = create(broker, &key, &request).await;
    assert_eq!(next.automatic, Some(AutomaticApproval::Granted));
    let target = json!({"repository": REPO, "tag": TAG});
    let tagged = broker.api_post_json(&key, "/v1/release/tag", &target).await;
    assert_eq!(tagged.status, StatusCode::OK, "{}", tagged.body);
    let created = h.upstream.github_release().ref_target(&repo(REPO), TAG);
    assert!(created.is_some());
}

/// A rule for a commit off the default branch repeats that, and no more once the commit
/// was merged: the owner approved another page.
#[tokio::test]
async fn release_rule_covers_a_commit_off_the_default_branch_as_long_as_it_is() {
    let h = harness(Shape::Everything).await;
    let broker = &h.broker;
    let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    // The first letter is Cyrillic.
    let name = "\u{455}table";
    let request = TestBroker::release_request("Release", REPO, name, SIDE, Window::M15);
    enable(broker, &key, &request).await;
    let page = broker.get("/automatic").await;
    for note in [
        "This code was not merged into the default branch",
        "Some look like others",
    ] {
        assert!(page.body.contains(note), "{note}: {}", page.body);
    }
    let at = |text: &str| page.body.find(text).unwrap();
    assert!(at("This code was not merged") < at(name), "{}", page.body);
    let repo_name = repo(REPO);
    let agent = AGENT.parse().unwrap();
    let tag = name.to_owned().try_into().unwrap();
    let requests = &broker.state().requests;
    let active = || requests.active_release(&agent, &repo_name, &tag);
    let first = active().await.unwrap().unwrap();
    revoke(broker, &key, first.grant_id()).await;
    let next = create(broker, &key, &request).await;
    assert_eq!(next.automatic, Some(AutomaticApproval::Granted));
    let again = active().await.unwrap().unwrap();
    assert!(again.grant().off_default_branch);
    revoke(broker, &key, again.grant_id()).await;

    h.upstream
        .github_release()
        .set_default_branch(&repo_name, "main", SIDE);
    assert_eq!(create(broker, &key, &request).await.automatic, None);
}

/// What an edit of the signing key's item changes.
#[derive(Debug, Clone, Copy)]
enum ItemChange {
    SigningKey,
    TaggerEmail,
}

/// The facts of a release belong to the request that the owner approved, so there is
/// nothing to read again: the owner is sent to a new request (warden-49bn.7). The review of
/// that request names what can have changed and shows what it is now.
#[tokio::test]
async fn a_release_rule_in_review_needs_a_new_request() {
    let h = quiet(harness(Shape::Everything)).await;
    let mut key = h.broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    for change in [ItemChange::SigningKey, ItemChange::TaggerEmail] {
        // The release item as it was, no rule, and no grant that one gave.
        let item = ReleaseSigningKey::for_tests(REPO, h.key.clone(), Some(MANIFEST), true);
        h.broker.backend.replace_release_keys(item);
        put_rules_in(&h.broker, "deleted").await;
        h.broker.clock.advance(900);
        let github = h.upstream.github_release();
        github.end_tokens_at(h.broker.clock.now() + 3600);
        key = check_release_rule_in_review(&h, key, change).await;
    }
}

/// Returns the key that the agent has then.
async fn check_release_rule_in_review(
    h: &Harness,
    key: PrivateKey,
    change: ItemChange,
) -> PrivateKey {
    let broker = &h.broker;
    let before = broker.audit_events("automatic_rule_enabled").await.len();
    let request = TestBroker::release_request("Release", REPO, TAG, HEAD, Window::M15);
    let (_, rule) = enable(broker, &key, &request).await;
    let edit = format!("/automatic?edit={rule}");
    assert!(broker.get("/automatic").await.body.contains(&edit));

    let agent = AGENT.parse().unwrap();
    let tag = TAG.to_owned().try_into().unwrap();
    let requests = &broker.state().requests;
    let live = requests
        .active_release(&agent, &repo(REPO), &tag)
        .await
        .unwrap()
        .unwrap();
    revoke(broker, &key, live.grant_id()).await;
    let signing_key = match change {
        ItemChange::SigningKey => {
            PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap()
        }
        ItemChange::TaggerEmail => h.key.clone(),
    };
    let fingerprint = signing_key
        .fingerprint(ssh_key::HashAlg::Sha256)
        .to_string();
    let mut item = ReleaseSigningKey::for_tests(REPO, signing_key, Some(MANIFEST), true);
    let email = match change {
        ItemChange::SigningKey => "release@example.com",
        ItemChange::TaggerEmail => {
            item = item.with_tagger_email("new-release@example.com");
            "new-release@example.com"
        }
    };
    broker.backend.replace_release_keys(item);
    assert_eq!(create(broker, &key, &request).await.automatic, None);
    let token = CapturingNotifier::token(&broker.capture.next().await);
    assert_eq!(broker.deny(&token).await.status, StatusCode::OK);

    let page = broker.get("/automatic").await;
    assert!(!page.body.contains(&edit), "{}", page.body);
    assert!(page.body.contains("new request"), "{}", page.body);
    let (review, _) = review_edit(broker, &rule, "15m").await;
    assert_eq!(review.status, StatusCode::BAD_REQUEST, "{}", review.body);

    // A new agent key as well does not hide that the signing key changed.
    let new_key = change_agent_key(broker, AGENT).await;
    let (review, _) = review_edit(broker, &rule, "15m").await;
    assert_eq!(review.status, StatusCode::BAD_REQUEST, "{}", review.body);

    let (_, finish, review) = sign_reviewed_rule(broker, &new_key, &request).await;
    for text in [
        "the tagger name or email",
        "manifest file pattern or namespace",
        &fingerprint,
        "Release Bot",
        email,
        MANIFEST.0,
        MANIFEST.1,
        "987654",
    ] {
        assert!(
            review.body.contains(text),
            "{change:?}: {text}: {}",
            review.body
        );
    }
    let saved = broker.post_json("/automatic/finish", &finish).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
    let enabled = broker.audit_events("automatic_rule_enabled").await;
    assert_eq!(enabled.len(), before + 2, "{change:?}: {enabled:?}");
    assert_eq!(enabled[before + 1]["rule_id"], rule.as_str());
    new_key
}

/// The owner can accept the agent's new key for the same release, and is told that the
/// release itself was not read again.
#[tokio::test]
async fn a_release_rule_stopped_by_a_new_agent_key_can_be_enabled_again() {
    let h = quiet(harness(Shape::Everything)).await;
    let broker = &h.broker;
    let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    let request = TestBroker::release_request("Release", REPO, TAG, HEAD, Window::M15);
    let (_, rule) = enable(broker, &key, &request).await;
    let new_key = change_agent_key(broker, AGENT).await;

    let page = broker.get("/automatic").await;
    let edit = format!("/automatic?edit={rule}");
    assert!(page.body.contains(&edit), "{}", page.body);
    let (review, input) = review_edit(broker, &rule, "15m").await;
    for key in [&key, &new_key] {
        let shown = key.fingerprint(ssh_key::HashAlg::Sha256).to_string();
        assert!(review.body.contains(&shown), "{shown}: {}", review.body);
    }
    assert!(review.body.contains("not read again"), "{}", review.body);

    let mut authenticator = broker.enroll_soft_passkey().await;
    let begun = begin(broker, &input, &review).await;
    let (ceremony, credential) = TestBroker::sign(&mut authenticator, &begun);
    let finish = json!({"input": input, "ceremony": ceremony, "credential": credential});
    let saved = broker.post_json("/automatic/finish", &finish).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
    let next = create(broker, &new_key, &request).await;
    assert_eq!(next.automatic, Some(AutomaticApproval::Granted));
}
