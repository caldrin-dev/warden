//! What becomes of doctor's tokens, and the time limits. No test waits for a limit: the
//! clock is moved past it once the call it is about has reached the fake GitHub.

use std::time::Duration;

use serde_json::{Value, json};
use ssh_key::Algorithm;
use warden_broker_proto::doctor::Status;

use super::super::{CALL_LIMIT, GithubAccess, Keys, RUN_LIMIT, access};
use super::{
    APP, COVERED, MINT, REVOKE, SIGNERS, agents_installation, agents_keys, find, github, legacy,
    printed, release_keys, script, script_agents, script_release_token, status, token,
};
use crate::github_app::GithubApi;
use crate::test_keys::random_key;
use crate::testkit::upstream::{Gate, HttpsUpstream, Scripted};

const REPOSITORIES: &str = "github.agents-app.repositories";

/// Hold the answer for `path` until the clock has moved by `limit`, and give what
/// [`access`] found.
async fn access_held(
    keys: Keys,
    upstream: &HttpsUpstream,
    api: &GithubApi,
    path: &str,
    limit: Duration,
) -> GithubAccess {
    let past_the_limit = async {
        while !upstream
            .received()
            .iter()
            .any(|call| call.path_and_query == path)
        {
            tokio::task::yield_now().await;
        }
        tokio::time::pause();
        tokio::time::advance(limit).await;
        tokio::time::resume();
    };
    let (found, ()) = tokio::join!(access(keys, api), past_the_limit);
    found
}

fn script_held(upstream: &HttpsUpstream, path: &str) {
    upstream.script_route(path, Scripted::status(200).held_by(&Gate::new()));
}

fn script_good_agents(upstream: &HttpsUpstream) {
    script_agents(
        upstream,
        &agents_installation("selected", &Value::Null, &legacy()),
    );
}

fn revocations(upstream: &HttpsUpstream) -> usize {
    upstream
        .received()
        .iter()
        .filter(|call| call.method == "DELETE" && call.path_and_query == REVOKE)
        .count()
}

#[tokio::test]
async fn a_github_that_does_not_answer_in_time_is_not_a_pass() {
    let (upstream, api) = github().await;
    script_held(&upstream, APP);
    let found = access_held(agents_keys(), &upstream, &api, APP, CALL_LIMIT).await;
    assert!(
        found
            .checks
            .iter()
            .all(|c| c.status == Status::CouldNotCheck),
        "{found:#?}"
    );
    assert!(printed(&found).contains("did not answer in time"));
}

#[tokio::test]
async fn a_time_limit_after_a_mint_still_revokes_the_token() {
    for (limit, says) in [
        (CALL_LIMIT, "did not answer in time"),
        (RUN_LIMIT, "120 seconds"),
    ] {
        let (upstream, api) = github().await;
        script_good_agents(&upstream);
        let given = token(&json!({"metadata": "read"}), &json!([]));
        script(&upstream, MINT, 201, &given);
        script_held(&upstream, COVERED);
        upstream.script_route(REVOKE, Scripted::status(204));
        let found = access_held(agents_keys(), &upstream, &api, COVERED, limit).await;
        printed(&found);
        let repositories = find(&found, REPOSITORIES);
        assert_eq!(repositories.status, Status::CouldNotCheck);
        assert!(repositories.detail.contains(says), "{repositories:?}");
        assert!(found.effects.contains("revoked 1"), "{}", found.effects);
        assert_eq!(revocations(&upstream), 1);
    }
}

#[tokio::test]
async fn once_the_time_for_all_checks_is_up_nothing_more_is_asked() {
    let (upstream, api) = github().await;
    script_held(&upstream, APP);
    let mut keys = release_keys(&random_key(Algorithm::Ed25519));
    keys.agents = agents_keys().agents;
    let found = access_held(keys, &upstream, &api, APP, RUN_LIMIT).await;
    printed(&found);
    assert_eq!(found.checks.len(), 7, "{found:#?}");
    assert!(
        found
            .checks
            .iter()
            .all(|c| c.status == Status::CouldNotCheck),
        "{found:#?}"
    );
    for name in ["github.agents-app", "github.release-app"] {
        let check = find(&found, name);
        assert!(check.detail.contains("120 seconds"), "{check:?}");
    }
    assert_eq!(upstream.received().len(), 1);
}

#[tokio::test]
async fn a_mint_without_a_usable_answer_is_said_and_is_not_a_pass() {
    let unusable = "1 request(s) for a token got no usable answer";
    for body in [json!([]), json!({"permissions": {"metadata": "read"}})] {
        let (upstream, api) = github().await;
        script_good_agents(&upstream);
        script(&upstream, MINT, 201, &body);
        let found = access(agents_keys(), &api).await;
        printed(&found);
        assert_eq!(status(&found, REPOSITORIES), Status::CouldNotCheck);
        assert!(found.effects.contains(unusable), "{}", found.effects);
    }
    // A server error may come after the token was made, a refusal does not.
    for (code, may_exist) in [(502, true), (403, false)] {
        let (upstream, api) = github().await;
        script_good_agents(&upstream);
        script(&upstream, MINT, code, &json!({}));
        let found = access(agents_keys(), &api).await;
        printed(&found);
        assert_eq!(status(&found, REPOSITORIES), Status::CouldNotCheck);
        assert_eq!(found.effects.contains(unusable), may_exist, "{code}");
    }
    for limit in [CALL_LIMIT, RUN_LIMIT] {
        let (upstream, api) = github().await;
        script_good_agents(&upstream);
        script_held(&upstream, MINT);
        let found = access_held(agents_keys(), &upstream, &api, MINT, limit).await;
        printed(&found);
        assert_eq!(status(&found, REPOSITORIES), Status::CouldNotCheck);
        assert!(found.effects.contains(unusable), "{}", found.effects);
    }
}

#[tokio::test]
async fn a_token_whose_permissions_are_not_told_is_revoked_unused() {
    let mut silent = token(&Value::Null, &json!([]));
    silent.as_object_mut().unwrap().remove("permissions");
    for given in [
        silent,
        token(&Value::Null, &json!([])),
        token(&json!({}), &json!([])),
        token(&json!(["metadata"]), &Value::Null),
    ] {
        let (upstream, api) = github().await;
        script_good_agents(&upstream);
        script(&upstream, MINT, 201, &given);
        upstream.script_route(REVOKE, Scripted::status(204));
        let found = access(agents_keys(), &api).await;
        printed(&found);
        assert_eq!(status(&found, REPOSITORIES), Status::CouldNotCheck);
        assert!(found.effects.contains("revoked 1"), "{}", found.effects);
        assert_eq!(revocations(&upstream), 1);
        let calls = upstream.received();
        assert!(calls.iter().all(|call| call.path_and_query != COVERED));
    }
}

#[tokio::test]
async fn a_release_token_for_other_repositories_is_revoked_unused() {
    let ours = json!({"full_name": "example-owner/example-repo"});
    let other = json!({"full_name": "example-owner/other-repo"});
    for repositories in [
        json!([other]),
        json!([ours, other]),
        json!([]),
        json!([{}]),
        Value::Null,
    ] {
        let (upstream, api) = github().await;
        script_release_token(&upstream, &repositories);
        upstream.script_route(REVOKE, Scripted::status(204));
        let found = access(release_keys(&random_key(Algorithm::Ed25519)), &api).await;
        printed(&found);
        for name in ["github.release-signers", "github.release-ruleset"] {
            assert_eq!(status(&found, name), Status::CouldNotCheck, "{name}");
        }
        assert!(found.effects.contains("revoked 1"), "{}", found.effects);
        assert_eq!(revocations(&upstream), 1);
        let calls = upstream.received();
        assert!(calls.iter().all(|call| call.path_and_query != SIGNERS));
    }
}
