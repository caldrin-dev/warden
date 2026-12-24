//! The release App's installations, the manifest's namespace, and tag rulesets that work
//! together or are too many.

use serde_json::{Value, json};
use ssh_key::Algorithm;
use warden_broker_proto::doctor::{Check, Status};

use super::super::access;
use super::{
    RELEASE_APP, REVOKE, RULESETS, SIGNERS, find, github, integration, one_tag_ruleset, printed,
    release, release_installation, release_keys, ruleset, script, script_release,
    script_release_app, signers_line,
};
use crate::policy::ReleaseSigningKey;
use crate::test_keys::random_key;
use crate::testkit::upstream::Scripted;

/// The check of a release App whose item names `owner`, with these installations.
async fn release_app(owner: Option<&str>, installations: &[Value]) -> Check {
    let (upstream, api) = github().await;
    script_release_app(&upstream, installations);
    let mut keys = release_keys(&random_key(Algorithm::Ed25519));
    keys.signing = Ok(Vec::new());
    for (named, _) in keys.release_apps.as_mut().unwrap() {
        *named = owner.map(str::to_owned);
    }
    let found = access(keys, &api).await;
    printed(&found);
    find(&found, "github.release-app").clone()
}

#[tokio::test]
async fn a_release_app_must_be_limited_to_selected_repositories() {
    for (selection, expected, says) in [
        ("selected", Status::Pass, "limited to selected"),
        ("all", Status::Fail, "covers all repositories"),
        ("some-new-kind", Status::CouldNotCheck, "not understood"),
    ] {
        let installed = release_installation("example-owner", selection);
        let check = release_app(Some("example-owner"), &[installed]).await;
        assert_eq!(check.status, expected, "{check:?}");
        assert!(check.detail.contains(says), "{check:?}");
    }
    // One that covers everything counts, wherever it is in the list.
    let mixed = [
        release_installation("example-owner", "some-new-kind"),
        release_installation("other-owner", "all"),
    ];
    assert_eq!(release_app(None, &mixed).await.status, Status::Fail);
    // Another account's installation is not this item's.
    let elsewhere = [
        release_installation("other-owner", "all"),
        release_installation("example-owner", "selected"),
    ];
    let check = release_app(Some("example-owner"), &elsewhere).await;
    assert_eq!(check.status, Status::Pass, "{check:?}");
}

#[tokio::test]
async fn installations_left_unread_are_not_a_pass() {
    let mut page = vec![release_installation("other-owner", "selected"); 99];
    let check = release_app(None, &page).await;
    assert_eq!(check.status, Status::Pass, "{check:?}");
    page.push(release_installation("other-owner", "selected"));
    for owner in [None, Some("example-owner")] {
        let check = release_app(owner, &page).await;
        assert_eq!(check.status, Status::CouldNotCheck, "{check:?}");
        assert!(check.detail.contains("more installations"), "{check:?}");
    }
    // The owner's own installation is all that such an item is about.
    page[99] = release_installation("example-owner", "selected");
    let check = release_app(Some("example-owner"), &page).await;
    assert_eq!(check.status, Status::Pass, "{check:?}");
    // What was read and is wrong is still a failure.
    page[99] = release_installation("example-owner", "all");
    assert_eq!(release_app(None, &page).await.status, Status::Fail);
}

#[tokio::test]
async fn the_signers_file_must_list_the_key_for_the_manifest_too() {
    let key = random_key(Algorithm::Ed25519);
    let tags_only = signers_line(&key);
    let both = tags_only.replacen("\"git\"", "\"git,example-release\"", 1);
    let with_a_space = tags_only.replacen("\"git\"", "\"git, example-release\"", 1);
    let unquoted = tags_only.replacen("\"git\"", "git", 1);
    for (signers, expected) in [
        (both, Status::Pass),
        (tags_only, Status::Fail),
        (with_a_space, Status::Fail),
        (unquoted, Status::CouldNotCheck),
    ] {
        let (upstream, api) = github().await;
        script_release(&upstream);
        upstream.script_route(SIGNERS, Scripted::with_body(200, signers.as_str()));
        script(&upstream, RULESETS, 200, &json!([]));
        upstream.script_route(REVOKE, Scripted::status(204));
        let mut keys = release_keys(&key);
        keys.signing = Ok(vec![ReleaseSigningKey::for_tests(
            "example-owner/example-repo",
            key.clone(),
            Some(("example-{version}.json", "example-release")),
            false,
        )]);
        let found = access(keys, &api).await;
        printed(&found);
        let check = find(&found, "github.release-signers");
        assert_eq!(check.status, expected, "{signers} {check:?}");
        if expected != Status::CouldNotCheck {
            assert!(check.detail.contains("git, example-release"), "{check:?}");
        }
    }
}

/// The ruleset check when GitHub lists `listed` and `details` are read in turn.
async fn rulesets(listed: Value, details: &[Value]) -> Check {
    let key = random_key(Algorithm::Ed25519);
    let (upstream, api) = github().await;
    script_release(&upstream);
    upstream.script_route(SIGNERS, Scripted::with_body(200, signers_line(&key)));
    script(&upstream, RULESETS, 200, &listed);
    for detail in details {
        let path = format!(
            "/repos/example-owner/example-repo/rulesets/{}",
            detail["id"]
        );
        script(&upstream, &path, 200, detail);
    }
    upstream.script_route(REVOKE, Scripted::status(204));
    let found = access(release_keys(&key), &api).await;
    printed(&found);
    assert!(found.effects.contains("revoked 1"), "{}", found.effects);
    find(&found, "github.release-ruleset").clone()
}

/// The ruleset `id` that restricts `rules`, with this bypass list.
fn restricting(id: u64, rules: &[&str], bypass_actors: Value) -> Value {
    let mut detail = ruleset(Some(bypass_actors));
    detail["id"] = json!(id);
    detail["rules"] = rules.iter().map(|rule| json!({"type": rule})).collect();
    detail
}

#[tokio::test]
async fn a_ruleset_nobody_may_bypass_is_right_unless_it_stops_the_app_creating_tags() {
    let listed = json!([
        {"id": 7, "target": "tag", "enforcement": "active"},
        {"id": 8, "target": "tag", "enforcement": "active"},
    ]);
    let app = json!([integration(RELEASE_APP)]);
    let creation = restricting(7, &["creation"], app.clone());
    let others = |actors| restricting(8, &["update", "deletion"], actors);
    let role = json!([{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}]);
    for (first, second, expected) in [
        (creation.clone(), others(json!([])), Status::Pass),
        (creation.clone(), others(app.clone()), Status::Pass),
        (creation, others(role), Status::Fail),
        (
            restricting(7, &["creation"], json!([])),
            others(app),
            Status::Fail,
        ),
    ] {
        let check = rulesets(listed.clone(), &[first, second]).await;
        assert_eq!(check.status, expected, "{check:?}");
    }
}

#[tokio::test]
async fn more_rulesets_than_doctor_reads_is_said() {
    let many = |count: u64, target: &str| -> Value {
        (1..=count)
            .map(|id| json!({"id": id, "target": target, "enforcement": "active"}))
            .collect()
    };
    for listed in [many(100, "branch"), many(11, "tag")] {
        let check = rulesets(listed, &[]).await;
        assert_eq!(check.status, Status::CouldNotCheck, "{check:?}");
        assert!(
            check.detail.contains("more rulesets than doctor reads"),
            "{check:?}"
        );
    }
}

#[tokio::test]
async fn a_ruleset_that_is_only_evaluated_protects_nothing() {
    let key = random_key(Algorithm::Ed25519);
    let (code, mut listed) = one_tag_ruleset();
    listed[0]["enforcement"] = json!("evaluate");
    let signers = Scripted::with_body(200, signers_line(&key));
    let found = release(&key, signers, (code, listed), None).await;
    let check = find(&found, "github.release-ruleset");
    assert_eq!(check.status, Status::Fail, "{check:?}");
    assert!(check.detail.contains("no active tag ruleset"), "{check:?}");
}
