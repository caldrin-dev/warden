//! Each verdict of the GitHub checks, against a fake GitHub that answers over HTTPS in
//! the order the checks ask.

use std::time::Duration;

use serde_json::{Value, json};
use ssh_key::{Algorithm, PrivateKey};
use warden_broker_proto::doctor::{Check, Report, Status};

use super::{GithubAccess, Keys, access, access_within};
use crate::github_app::GithubApi;
use crate::policy::{GithubAppKey, PolicyError, ReleaseAppKey, ReleaseSigningKey};
use crate::test_keys::random_key;
use crate::testkit::github_app::{RSA2048_PKCS8, github_app_key};
use crate::testkit::upstream::{Gate, HttpsUpstream, Scripted};

const TOKEN: &str = "ghs_doctor_token_do_not_leak";
/// Text a failing GitHub might say; it must never show up in the report.
const MARKER: &str = "marker-github-said-this";
const RELEASE_APP: u64 = 987_654;

const APP: &str = "/app";
const INSTALLATION: &str = "/app/installations/7654321";
const MINT: &str = "/app/installations/7654321/access_tokens";
const COVERED: &str = "/installation/repositories?per_page=10";
const REVOKE: &str = "/installation/token";
const INSTALLATIONS: &str = "/app/installations?per_page=100";
const REPO_INSTALLATION: &str = "/repos/example-owner/example-repo/installation";
const RELEASE_MINT: &str = "/app/installations/424242/access_tokens";
const SIGNERS: &str = "/repos/example-owner/example-repo/contents/docs/release-signers";
const RULESETS: &str = "/repos/example-owner/example-repo/rulesets?per_page=100";
const RULESET: &str = "/repos/example-owner/example-repo/rulesets/7";

async fn github() -> (HttpsUpstream, GithubApi) {
    let upstream = HttpsUpstream::start().await;
    let origin: url::Url = upstream.origin().parse().unwrap();
    let api = GithubApi::pinned(
        origin.clone(),
        origin,
        upstream.ca_pem().as_bytes().to_vec(),
    );
    (upstream, api)
}

fn script(upstream: &HttpsUpstream, path: &str, status: u16, body: &Value) {
    upstream.script_route(path, Scripted::with_body(status, body.to_string()));
}

fn agents_app() -> GithubAppKey {
    let mut app = github_app_key().0;
    app.owner = Some("example-owner".to_owned());
    app
}

fn agents_keys() -> Keys {
    Keys {
        agents: Ok(vec![agents_app()]),
        release_apps: Err(PolicyError::NoReleaseApp),
        signing: Ok(Vec::new()),
    }
}

fn release_keys(key: &PrivateKey) -> Keys {
    let app = ReleaseAppKey::new(
        RELEASE_APP.to_string(),
        std::str::from_utf8(RSA2048_PKCS8).unwrap(),
    )
    .unwrap();
    let signing =
        ReleaseSigningKey::for_tests("example-owner/example-repo", key.clone(), None, false);
    Keys {
        agents: Err(PolicyError::NoGithubApp),
        release_apps: Ok(vec![(Some("example-owner".to_owned()), app)]),
        signing: Ok(vec![signing]),
    }
}

/// The four permissions of an App item that names none.
fn legacy() -> Value {
    json!({"contents": "write", "issues": "write", "metadata": "read", "pull_requests": "write"})
}

fn agents_registration() -> Value {
    json!({"id": 123_456, "client_id": null, "permissions": legacy()})
}

fn agents_installation(selection: &str, suspended_at: &Value, permissions: &Value) -> Value {
    json!({
        "id": 7_654_321,
        "app_id": 123_456,
        "account": {"login": "Example-Owner"},
        "repository_selection": selection,
        "suspended_at": suspended_at,
        "permissions": permissions,
    })
}

/// Script an agents' App that GitHub accepts, with this installation.
fn script_agents(upstream: &HttpsUpstream, installation: &Value) {
    script(upstream, APP, 200, &agents_registration());
    script(upstream, INSTALLATION, 200, installation);
}

fn token(permissions: &Value, repositories: &Value) -> Value {
    json!({
        "token": TOKEN,
        "expires_at": "2026-11-08T13:00:00Z",
        "permissions": permissions,
        "repositories": repositories,
    })
}

/// Script the listing of `count` repositories, of which a page holds ten.
fn script_covered(upstream: &HttpsUpstream, count: usize) {
    let page: Vec<Value> = (0..count.min(10))
        .map(|n| json!({"full_name": format!("example-owner/repo-{n}")}))
        .collect();
    script(
        upstream,
        MINT,
        201,
        &token(&json!({"metadata": "read"}), &json!([])),
    );
    script(
        upstream,
        COVERED,
        200,
        &json!({"total_count": count, "repositories": page}),
    );
    upstream.script_route(REVOKE, Scripted::status(204));
}

fn find<'a>(found: &'a GithubAccess, name: &str) -> &'a Check {
    found
        .checks
        .iter()
        .find(|check| check.name == name)
        .unwrap_or_else(|| panic!("no check {name} in {found:#?}"))
}

fn status(found: &GithubAccess, name: &str) -> Status {
    find(found, name).status
}

/// The report as printed, which must hold neither the token nor GitHub's own text.
fn printed(found: &GithubAccess) -> String {
    let text = Report {
        title: "doctor".to_owned(),
        checks: found.checks.clone(),
        effects: found.effects.clone(),
    }
    .render(false);
    assert!(!text.contains(TOKEN), "the output contains the token");
    assert!(!text.contains(MARKER), "{text}");
    for check in &found.checks {
        assert_eq!(check.action.is_some(), check.status != Status::Pass);
    }
    text
}

#[tokio::test]
async fn a_good_agents_app_passes_and_its_token_only_reads_and_is_revoked() {
    let (upstream, api) = github().await;
    script_agents(
        &upstream,
        &agents_installation("selected", &Value::Null, &legacy()),
    );
    script_covered(&upstream, 12);
    let found = access(agents_keys(), &api).await;
    let text = printed(&found);
    assert!(
        found.checks.iter().all(|c| c.status == Status::Pass),
        "{text}"
    );
    let repositories = &find(&found, "github.agents-app.repositories").detail;
    assert!(repositories.contains("12 selected"), "{repositories}");
    assert!(
        repositories.contains("example-owner/repo-9 and 2 more"),
        "{repositories}"
    );
    assert!(
        found.effects.contains("Minted 1 read-only") && found.effects.contains("revoked 1"),
        "{}",
        found.effects
    );

    let calls = upstream.received();
    let mint = calls.iter().find(|c| c.path_and_query == MINT).unwrap();
    let asked: Value = serde_json::from_slice(&mint.body).unwrap();
    assert_eq!(asked, json!({"permissions": {"metadata": "read"}}));
    let last = calls.last().unwrap();
    assert_eq!(
        (last.method.as_str(), last.path_and_query.as_str()),
        ("DELETE", REVOKE)
    );
    assert_eq!(last.headers["authorization"], format!("Bearer {TOKEN}"));
}

#[tokio::test]
async fn an_app_github_refuses_fails_and_nothing_below_counts_as_checked() {
    for refusal in [401, 404] {
        let (upstream, api) = github().await;
        script(&upstream, APP, refusal, &json!({"message": MARKER}));
        let found = access(agents_keys(), &api).await;
        printed(&found);
        assert_eq!(status(&found, "github.agents-app"), Status::Fail);
        for name in [
            "github.agents-app.permissions",
            "github.agents-app.repositories",
        ] {
            assert_eq!(status(&found, name), Status::CouldNotCheck, "{name}");
        }
        assert_eq!(upstream.received().len(), 1);
    }
}

#[tokio::test]
async fn an_answer_that_is_not_understood_is_not_a_pass() {
    for (code, body) in [
        (500, json!({"message": MARKER})),
        (200, json!([MARKER])),
        (
            200,
            json!({"id": 1, "client_id": MARKER, "permissions": {}}),
        ),
    ] {
        let (upstream, api) = github().await;
        script(&upstream, APP, code, &body);
        let found = access(agents_keys(), &api).await;
        printed(&found);
        assert!(
            found
                .checks
                .iter()
                .all(|c| c.status == Status::CouldNotCheck),
            "{found:#?}"
        );
    }
}

#[tokio::test]
async fn an_installation_that_is_missing_suspended_or_elsewhere_fails() {
    let suspended = agents_installation("selected", &json!("2026-11-01T00:00:00Z"), &legacy());
    let mut elsewhere = agents_installation("selected", &Value::Null, &legacy());
    elsewhere["account"]["login"] = json!("other-owner");
    for (code, body, says) in [
        (404, json!({"message": MARKER}), "no such installation"),
        (200, suspended, "suspended"),
        (200, elsewhere, "another account"),
    ] {
        let (upstream, api) = github().await;
        script(&upstream, APP, 200, &agents_registration());
        script(&upstream, INSTALLATION, code, &body);
        let found = access(agents_keys(), &api).await;
        printed(&found);
        let app = find(&found, "github.agents-app");
        assert_eq!(app.status, Status::Fail, "{app:?}");
        assert!(app.detail.contains(says), "{app:?}");
    }
}

#[tokio::test]
async fn an_installation_that_does_not_say_whether_it_is_suspended_is_not_a_pass() {
    let (upstream, api) = github().await;
    let mut silent = agents_installation("selected", &Value::Null, &legacy());
    silent.as_object_mut().unwrap().remove("suspended_at");
    script_agents(&upstream, &silent);
    let found = access(agents_keys(), &api).await;
    assert_eq!(status(&found, "github.agents-app"), Status::CouldNotCheck);
}

#[tokio::test]
async fn all_repositories_fails_without_a_token() {
    let (upstream, api) = github().await;
    script_agents(
        &upstream,
        &agents_installation("all", &Value::Null, &legacy()),
    );
    let found = access(agents_keys(), &api).await;
    printed(&found);
    assert_eq!(status(&found, "github.agents-app"), Status::Pass);
    assert_eq!(
        status(&found, "github.agents-app.repositories"),
        Status::Fail
    );
    assert!(upstream.received().iter().all(|c| c.method == "GET"));
}

#[tokio::test]
async fn a_permission_the_installation_lacks_is_named() {
    let (upstream, api) = github().await;
    let held = json!({"contents": "write", "issues": "read", "metadata": "read"});
    script_agents(
        &upstream,
        &agents_installation("selected", &Value::Null, &held),
    );
    script_covered(&upstream, 1);
    let found = access(agents_keys(), &api).await;
    printed(&found);
    let permissions = find(&found, "github.agents-app.permissions");
    assert_eq!(permissions.status, Status::Fail);
    for name in ["issues:write", "pull_requests:write"] {
        assert!(permissions.detail.contains(name), "{permissions:?}");
    }
    assert!(!permissions.detail.contains("contents"), "{permissions:?}");
    // The App itself has them, so the owner only has to accept.
    assert!(
        permissions.action.as_deref().unwrap().contains("accept"),
        "{permissions:?}"
    );
}

#[tokio::test]
async fn a_token_wider_than_asked_is_revoked_unused() {
    let (upstream, api) = github().await;
    script_agents(
        &upstream,
        &agents_installation("selected", &Value::Null, &legacy()),
    );
    script(&upstream, MINT, 201, &token(&legacy(), &json!([])));
    upstream.script_route(REVOKE, Scripted::status(204));
    let found = access(agents_keys(), &api).await;
    printed(&found);
    assert_eq!(
        status(&found, "github.agents-app.repositories"),
        Status::CouldNotCheck
    );
    assert!(found.effects.contains("revoked 1"), "{}", found.effects);
    assert!(
        !upstream
            .received()
            .iter()
            .any(|c| c.path_and_query == COVERED)
    );
}

#[tokio::test]
async fn a_token_that_could_not_be_revoked_is_said() {
    let (upstream, api) = github().await;
    script_agents(
        &upstream,
        &agents_installation("selected", &Value::Null, &legacy()),
    );
    script(
        &upstream,
        MINT,
        201,
        &token(&json!({"metadata": "read"}), &json!([])),
    );
    script(&upstream, COVERED, 403, &json!({"message": MARKER}));
    script(&upstream, REVOKE, 500, &json!({"message": MARKER}));
    let found = access(agents_keys(), &api).await;
    printed(&found);
    assert!(
        found.effects.contains("1 could not be revoked"),
        "{}",
        found.effects
    );
}

#[tokio::test]
async fn a_github_that_does_not_answer_in_time_is_not_a_pass() {
    let (upstream, api) = github().await;
    let never = Gate::new();
    upstream.script_route(APP, Scripted::status(200).held_by(&never));
    let found = access_within(agents_keys(), &api, Duration::from_millis(50)).await;
    assert!(
        found
            .checks
            .iter()
            .all(|c| c.status == Status::CouldNotCheck),
        "{found:#?}"
    );
    assert!(printed(&found).contains("did not answer in time"));
}

/// Script GitHub up to the token for the release repository.
fn script_release(upstream: &HttpsUpstream) {
    let permissions = json!({"contents": "write", "metadata": "read"});
    script(
        upstream,
        APP,
        200,
        &json!({"id": RELEASE_APP, "client_id": null, "permissions": permissions}),
    );
    script(
        upstream,
        INSTALLATIONS,
        200,
        &json!([{
            "id": 424_242,
            "app_id": RELEASE_APP,
            "account": {"login": "example-owner"},
            "repository_selection": "selected",
            "suspended_at": null,
            "permissions": permissions,
        }]),
    );
    script(upstream, REPO_INSTALLATION, 200, &json!({"id": 424_242}));
    script(
        upstream,
        RELEASE_MINT,
        201,
        &token(
            &json!({"contents": "read", "metadata": "read"}),
            &json!([{"full_name": "example-owner/example-repo"}]),
        ),
    );
}

fn signers_line(key: &PrivateKey) -> String {
    format!(
        "release-bot namespaces=\"git\" {}\n",
        key.public_key().to_openssh().unwrap()
    )
}

/// A tag ruleset for `v*`, with `bypass_actors` as given, or without the field.
fn ruleset(bypass_actors: Option<Value>) -> Value {
    let mut ruleset = json!({
        "id": 7,
        "conditions": {"ref_name": {"include": ["refs/tags/v*"], "exclude": []}},
        "rules": [{"type": "creation"}, {"type": "update"}, {"type": "deletion"}],
    });
    if let Some(actors) = bypass_actors {
        ruleset["bypass_actors"] = actors;
    }
    ruleset
}

fn integration(id: u64) -> Value {
    json!({"actor_id": id, "actor_type": "Integration", "bypass_mode": "always"})
}

/// The checks of a release repository with this signers file and these rulesets.
async fn release(
    key: &PrivateKey,
    signers: Scripted,
    listed: (u16, Value),
    detail: Option<Value>,
) -> GithubAccess {
    let (upstream, api) = github().await;
    script_release(&upstream);
    upstream.script_route(SIGNERS, signers);
    script(&upstream, RULESETS, listed.0, &listed.1);
    if let Some(detail) = detail {
        script(&upstream, RULESET, 200, &detail);
    }
    upstream.script_route(REVOKE, Scripted::status(204));
    let found = access(release_keys(key), &api).await;
    printed(&found);
    assert!(found.effects.contains("revoked 1"), "{}", found.effects);
    let calls = upstream.received();
    let mint = calls
        .iter()
        .find(|c| c.path_and_query == RELEASE_MINT)
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&mint.body).unwrap(),
        json!({
            "permissions": {"contents": "read", "metadata": "read"},
            "repositories": ["example-repo"],
        })
    );
    found
}

fn one_tag_ruleset() -> (u16, Value) {
    (
        200,
        json!([
            {"id": 7, "target": "tag", "enforcement": "active"},
            {"id": 8, "target": "branch", "enforcement": "active"},
            {"id": 9, "target": "tag", "enforcement": "disabled"},
        ]),
    )
}

#[tokio::test]
async fn a_release_repository_that_is_set_up_passes() {
    let key = random_key(Algorithm::Ed25519);
    let found = release(
        &key,
        Scripted::with_body(200, signers_line(&key)),
        one_tag_ruleset(),
        Some(ruleset(Some(json!([integration(RELEASE_APP)])))),
    )
    .await;
    assert_eq!(found.checks.len(), 4);
    assert!(
        found.checks.iter().all(|c| c.status == Status::Pass),
        "{found:#?}"
    );
}

#[tokio::test]
async fn the_signers_file_must_list_the_key() {
    let key = random_key(Algorithm::Ed25519);
    let other = signers_line(&random_key(Algorithm::Ed25519));
    let cases = [
        (Scripted::with_body(200, other), Status::Fail),
        (
            Scripted::with_body(200, vec![0xff, 0xfe]),
            Status::CouldNotCheck,
        ),
        (Scripted::with_body(404, MARKER), Status::CouldNotCheck),
        (Scripted::with_body(500, MARKER), Status::CouldNotCheck),
    ];
    for (signers, expected) in cases {
        let detail = ruleset(Some(json!([integration(RELEASE_APP)])));
        let found = release(&key, signers, one_tag_ruleset(), Some(detail)).await;
        assert_eq!(status(&found, "github.release-signers"), expected);
        assert_eq!(status(&found, "github.release-ruleset"), Status::Pass);
    }
}

#[tokio::test]
async fn the_tag_ruleset_must_leave_release_tags_to_the_app() {
    let key = random_key(Algorithm::Ed25519);
    let role = json!({"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"});
    let mut only_creation = ruleset(Some(json!([integration(RELEASE_APP)])));
    only_creation["rules"] = json!([{"type": "creation"}]);
    // As GitHub answers for a ruleset that leaves pre-release tags out.
    let without_pre_releases = |bypass_actors| {
        let mut ruleset = ruleset(bypass_actors);
        ruleset["conditions"]["ref_name"]["exclude"] =
            json!(["refs/tags/v*-rc*", "refs/tags/v*-beta*"]);
        ruleset["rules"] = json!([
            {"type": "creation"},
            {"type": "update"},
            {"type": "deletion"},
            {"type": "non_fast_forward"},
        ]);
        ruleset
    };
    let refused = (403, json!({"message": MARKER}));
    let cases = [
        // GitHub does not show the bypass list to an App that cannot change it.
        (
            one_tag_ruleset(),
            Some(ruleset(None)),
            Status::CouldNotCheck,
        ),
        (
            one_tag_ruleset(),
            Some(ruleset(Some(json!([])))),
            Status::Fail,
        ),
        (
            one_tag_ruleset(),
            Some(ruleset(Some(json!([integration(RELEASE_APP), role])))),
            Status::Fail,
        ),
        (
            one_tag_ruleset(),
            Some(ruleset(Some(json!([integration(1)])))),
            Status::Fail,
        ),
        (
            one_tag_ruleset(),
            Some(without_pre_releases(None)),
            Status::CouldNotCheck,
        ),
        (
            one_tag_ruleset(),
            Some(without_pre_releases(Some(json!([integration(
                RELEASE_APP
            )])))),
            Status::CouldNotCheck,
        ),
        (one_tag_ruleset(), Some(only_creation), Status::Fail),
        ((200, json!([])), None, Status::Fail),
        (refused, None, Status::CouldNotCheck),
    ];
    for (listed, detail, expected) in cases {
        let signers = Scripted::with_body(200, signers_line(&key));
        let found = release(&key, signers, listed, detail).await;
        let check = find(&found, "github.release-ruleset");
        assert_eq!(check.status, expected, "{check:?}");
        // Doctor never asks for a wider App.
        let action = check.action.as_deref().unwrap();
        assert!(!action.contains("dministration"), "{action}");
    }
}

#[tokio::test]
async fn a_repository_without_the_release_app_fails_and_mints_nothing() {
    let (upstream, api) = github().await;
    let permissions = json!({"contents": "write", "metadata": "read"});
    script(
        &upstream,
        APP,
        200,
        &json!({"id": RELEASE_APP, "client_id": null, "permissions": permissions}),
    );
    script(&upstream, INSTALLATIONS, 200, &json!([]));
    script(
        &upstream,
        REPO_INSTALLATION,
        404,
        &json!({"message": MARKER}),
    );
    let found = access(release_keys(&random_key(Algorithm::Ed25519)), &api).await;
    printed(&found);
    for name in ["github.release-app", "github.release-repository"] {
        assert_eq!(status(&found, name), Status::Fail, "{name}");
    }
    for name in ["github.release-signers", "github.release-ruleset"] {
        assert_eq!(status(&found, name), Status::CouldNotCheck, "{name}");
    }
    assert!(upstream.received().iter().all(|c| c.method == "GET"));
}

#[tokio::test]
async fn unusable_items_are_not_a_pass_and_no_item_asks_nothing() {
    let (upstream, api) = github().await;
    let unusable = Keys {
        agents: Err(PolicyError::GithubApp("bad".to_owned())),
        release_apps: Err(PolicyError::ReleaseApp("bad".to_owned())),
        signing: Err(PolicyError::ReleaseKey("bad".to_owned())),
    };
    let found = access(unusable, &api).await;
    assert_eq!(found.checks.len(), 3);
    assert_eq!(found.effects, "Did not call GitHub.");
    assert!(
        found
            .checks
            .iter()
            .all(|c| c.status == Status::CouldNotCheck)
    );

    let none = Keys {
        agents: Err(PolicyError::NoGithubApp),
        release_apps: Err(PolicyError::NoReleaseApp),
        signing: Ok(Vec::new()),
    };
    let found = access(none, &api).await;
    assert_eq!(status(&found, "github"), Status::Pass);
    assert!(upstream.received().is_empty());
}
