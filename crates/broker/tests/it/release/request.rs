//! Creating a release request: what is checked against GitHub, and what is stored.

use sqlx::Row as _;
use warden_broker::requests::{Destination, ReleaseFacts, RequestError};
use warden_broker::testkit::github_release::{signed_tag_object, unsigned_tag_object};
use warden_broker::testkit::upstream::Scripted;
use warden_broker_proto::release::{NOT_CONFIGURED, ReleaseSteps, ReleaseTag};
use warden_broker_proto::{AgentName, CreateRequest, Window};

use super::{HEAD, PARENT, REPO, SIDE, Shape, harness, repo};

const OTHER_KEY_OR_COMMIT: &str = "the tag exists on another commit or under another key";
const TAG: &str = "v1.2.3";

fn agent() -> AgentName {
    AgentName::try_from("build-agent".to_owned()).unwrap()
}

fn request(repository: &str, tag: &str, commit: &str, window: Window) -> CreateRequest {
    warden_broker::testkit::TestBroker::release_request(
        "release the new version",
        repository,
        tag,
        commit,
        window,
    )
}

fn release(commit: &str) -> CreateRequest {
    request(REPO, TAG, commit, Window::D1)
}

fn rejected(result: Result<warden_broker_proto::CreatedResponse, RequestError>) -> String {
    match result {
        Err(RequestError::Rejected(message)) => message,
        other => panic!("expected a rejection, got {other:?}"),
    }
}

/// The agent is told to try again, which no refusal for good says.
fn unavailable(result: Result<warden_broker_proto::CreatedResponse, RequestError>) -> String {
    match result {
        Err(error @ RequestError::ReleaseUnavailable) => error.to_string(),
        other => panic!("expected an outage, got {other:?}"),
    }
}

async fn count(h: &super::Harness, table: &str) -> i64 {
    let sql = match table {
        "requests" => "SELECT COUNT(*) AS n FROM requests",
        "release_facts" => "SELECT COUNT(*) AS n FROM release_facts",
        "grants" => "SELECT COUNT(*) AS n FROM grants",
        other => panic!("no count for {other}"),
    };
    sqlx::query(sql)
        .fetch_one(&h.broker.state().pool)
        .await
        .unwrap()
        .get("n")
}

#[tokio::test]
async fn creates_a_pending_release_request() {
    let h = harness(Shape::Everything).await;
    let github = h.upstream.github_release();
    let repository = repo(REPO);
    github.add_file(
        &repository,
        HEAD,
        "CHANGELOG.md",
        b"# Changelog\n\n## [Unreleased]\n\n## [1.2.3] - 2026-11-07\n\n- Added a thing.\n\n## [1.2.2]\n\n- Older.\n",
    );
    github.add_lightweight_tag(&repository, "v1.2.2", PARENT);
    github.add_lightweight_tag(&repository, "v1.0.0", PARENT);
    github.add_lightweight_tag(&repository, "v1.3.0", PARENT);
    github.add_lightweight_tag(&repository, "not-a-release", PARENT);

    let (created, token) = h.broker.create_request("build-agent", release(HEAD)).await;
    assert_eq!(created.created, Some(true));

    let view = h
        .broker
        .state()
        .requests
        .pending_for_token(&token)
        .await
        .unwrap();
    let Destination::Release(policy) = &view.destination else {
        panic!("expected a release destination, got {:?}", view.destination);
    };
    assert_eq!(policy.repository.as_str(), REPO);
    assert_eq!(
        policy.key_fingerprint,
        h.key
            .public_key()
            .fingerprint(ssh_key::HashAlg::Sha256)
            .to_string()
    );
    assert_eq!(
        policy.steps(false),
        ReleaseSteps {
            tag: true,
            manifest: Some("warden-1.2.3-SHA256SUMS".to_owned()),
            publish: true,
        }
    );
    assert!(!policy.steps(true).tag);
    assert_eq!(view.destination.digest(), policy.digest());

    let stored: String = sqlx::query("SELECT facts FROM release_facts WHERE request_id = $1")
        .bind(created.id.as_str())
        .fetch_one(&h.broker.state().pool)
        .await
        .unwrap()
        .get("facts");
    let facts: ReleaseFacts = serde_json::from_str(&stored).unwrap();
    assert_eq!(facts.commit_title, "Add the release workflow");
    assert_eq!(facts.commit_date, "2026-11-07T10:30:00Z");
    assert!(facts.on_default_branch);
    assert!(!facts.tag_in_place);
    assert!(!facts.changelog_cut);
    assert_eq!(
        facts.changelog.as_deref().map(str::trim),
        Some("- Added a thing.")
    );
    assert_eq!(
        facts.previous_tag,
        Some(ReleaseTag::try_from("v1.2.2".to_owned()).unwrap())
    );

    let (key, subject): (String, String) = {
        let row = sqlx::query("SELECT dedupe_key, body FROM requests WHERE id = $1")
            .bind(created.id.as_str())
            .fetch_one(&h.broker.state().pool)
            .await
            .unwrap();
        (row.get("dedupe_key"), row.get("body"))
    };
    assert_eq!(key, format!("build-agent|release|{REPO}|{TAG}"));
    assert!(subject.contains(r#""kind":"release""#));
    let summaries = h.broker.audit_summaries().await;
    assert!(
        summaries
            .iter()
            .any(|s| s.starts_with(&format!("release {REPO} {TAG} for 1d: "))),
        "{summaries:?}"
    );
}

#[tokio::test]
async fn refuses_unconfigured_repository() {
    let h = harness(Shape::Everything).await;
    let other = request("example-owner/other-repo", TAG, HEAD, Window::D1);
    let message = rejected(h.broker.state().requests.create(&agent(), other).await);
    assert_eq!(message, NOT_CONFIGURED);
    assert_eq!(count(&h, "requests").await, 0);

    h.broker.backend.set_release_app(None);
    let message = rejected(
        h.broker
            .state()
            .requests
            .create(&agent(), release(HEAD))
            .await,
    );
    assert_eq!(message, NOT_CONFIGURED);
    assert_eq!(count(&h, "requests").await, 0);
}

#[tokio::test]
async fn asks_for_a_commit_off_the_default_branch_and_says_so() {
    let h = harness(Shape::Everything).await;
    // It shares no history with the default branch, so GitHub does not compare them.
    let orphan = "3333333333333333333333333333333333333333";
    h.upstream.github_release().add_commit(
        &repo(REPO),
        orphan,
        "Start again\n",
        "2026-11-06T10:30:00Z",
        &[],
    );
    for (commit, tag) in [(SIDE, "v1.2.3"), (orphan, "v1.2.4")] {
        let asked = request(REPO, tag, commit, Window::D1);
        let (_, token) = h.broker.create_request("build-agent", asked).await;
        let view = h
            .broker
            .state()
            .requests
            .pending_for_token(&token)
            .await
            .unwrap();
        assert!(!view.release.unwrap().on_default_branch, "{commit}");
        let page = h.broker.get(&format!("/approve/{token}")).await;
        assert!(
            page.body
                .contains("This code was not merged into the default branch"),
            "{}",
            page.body
        );
    }
}

/// The owner could not be shown the truth, so there is nothing to approve.
#[tokio::test]
async fn refuses_when_github_does_not_say_whether_the_commit_is_merged() {
    let h = harness(Shape::Everything).await;
    for (status, body) in [
        (500, "{}"),
        (403, "{}"),
        (200, r#"{"status":"unheard-of"}"#),
    ] {
        h.upstream.github_release().answer_path_with(
            &format!("/compare/{SIDE}...{HEAD}"),
            Scripted::with_body(status, body.to_owned()),
        );
        let message = unavailable(
            h.broker
                .state()
                .requests
                .create(&agent(), release(SIDE))
                .await,
        );
        assert_eq!(
            message, "GitHub could not be asked about this release; try again",
            "{status}"
        );
        h.upstream.github_release().answer_normally();
    }
    assert_eq!(count(&h, "requests").await, 0);
    assert_eq!(count(&h, "release_facts").await, 0);
}

#[tokio::test]
async fn refuses_tag_on_other_commit() {
    let h = harness(Shape::Everything).await;
    let raw = signed_tag_object(&h.key, "git", TAG, PARENT, 1_794_000_000);
    h.annotate(TAG, &raw);
    let message = rejected(
        h.broker
            .state()
            .requests
            .create(&agent(), release(HEAD))
            .await,
    );
    assert_eq!(message, OTHER_KEY_OR_COMMIT);
    assert_eq!(count(&h, "requests").await, 0);
}

#[tokio::test]
async fn refuses_tag_signed_by_other_key() {
    let h = harness(Shape::Everything).await;
    let other = ssh_key::PrivateKey::random(
        &mut getrandom::rand_core::UnwrapErr(getrandom::SysRng),
        ssh_key::Algorithm::Ed25519,
    )
    .unwrap();
    for (key, namespace) in [(&other, "git"), (&h.key, "file")] {
        let tag = if namespace == "git" {
            "v1.2.3"
        } else {
            "v1.2.4"
        };
        let raw = signed_tag_object(key, namespace, tag, HEAD, 1_794_000_000);
        h.annotate(tag, &raw);
        let message = rejected(
            h.broker
                .state()
                .requests
                .create(&agent(), request(REPO, tag, HEAD, Window::D1))
                .await,
        );
        assert_eq!(message, OTHER_KEY_OR_COMMIT, "{namespace}");
    }
    let raw = unsigned_tag_object("v1.2.5", HEAD, 1_794_000_000);
    h.annotate("v1.2.5", &raw);
    let message = rejected(
        h.broker
            .state()
            .requests
            .create(&agent(), request(REPO, "v1.2.5", HEAD, Window::D1))
            .await,
    );
    assert_eq!(message, OTHER_KEY_OR_COMMIT);
    assert_eq!(count(&h, "requests").await, 0);
}

#[tokio::test]
async fn refuses_lightweight_tag() {
    let h = harness(Shape::Everything).await;
    h.upstream
        .github_release()
        .add_lightweight_tag(&repo(REPO), TAG, HEAD);
    let message = rejected(
        h.broker
            .state()
            .requests
            .create(&agent(), release(HEAD))
            .await,
    );
    assert_eq!(message, OTHER_KEY_OR_COMMIT);
    assert_eq!(count(&h, "requests").await, 0);
}

#[tokio::test]
async fn accepts_tag_in_place_and_drops_tag_step() {
    let h = harness(Shape::Everything).await;
    let raw = signed_tag_object(&h.key, "git", TAG, HEAD, 1_794_000_000);
    h.annotate(TAG, &raw);
    let (created, token) = h.broker.create_request("build-agent", release(HEAD)).await;
    let view = h
        .broker
        .state()
        .requests
        .pending_for_token(&token)
        .await
        .unwrap();
    let Destination::Release(policy) = &view.destination else {
        panic!("expected a release destination");
    };
    assert!(policy.steps(true).manifest.is_some());
    let stored: String = sqlx::query("SELECT facts FROM release_facts WHERE request_id = $1")
        .bind(created.id.as_str())
        .fetch_one(&h.broker.state().pool)
        .await
        .unwrap()
        .get("facts");
    let facts: ReleaseFacts = serde_json::from_str(&stored).unwrap();
    assert!(facts.tag_in_place);
}

#[test]
fn facts_stored_before_the_cut_flag_read_as_not_cut() {
    let stored = r#"{"commit_title":"t","commit_date":"2026-11-07T10:30:00Z","on_default_branch":true,"changelog":"- x","tag_in_place":false,"previous_tag":null}"#;
    let facts: ReleaseFacts = serde_json::from_str(stored).unwrap();
    assert!(!facts.changelog_cut);
}

#[tokio::test]
async fn refuses_when_nothing_left() {
    let h = harness(Shape::TagOnly).await;
    let raw = signed_tag_object(&h.key, "git", TAG, HEAD, 1_794_000_000);
    h.annotate(TAG, &raw);
    let message = rejected(
        h.broker
            .state()
            .requests
            .create(&agent(), release(HEAD))
            .await,
    );
    assert_eq!(
        message,
        "nothing left to do: the tag exists and this repository signs no manifest and publishes nothing"
    );
    assert_eq!(count(&h, "requests").await, 0);
}

#[tokio::test]
async fn refuses_when_github_unreachable() {
    let h = harness(Shape::Everything).await;
    for answer in [
        Scripted::with_body(500, r#"{"message":"marker-github-said-this"}"#),
        Scripted::with_body(200, "marker-github-said-this, not JSON"),
    ] {
        h.upstream.github_release().answer_everything_with(answer);
        let message = unavailable(
            h.broker
                .state()
                .requests
                .create(&agent(), release(HEAD))
                .await,
        );
        assert_eq!(
            message,
            "GitHub could not be asked about this release; try again"
        );
        assert!(!message.contains("marker"));
    }
    assert_eq!(count(&h, "requests").await, 0);
    assert_eq!(count(&h, "release_facts").await, 0);
    h.upstream.github_release().answer_normally();
    h.broker.create_request("build-agent", release(HEAD)).await;
}

/// GitHub answers the first calls and then fails: the request is refused with the
/// fixed message, quoting nothing, and nothing is stored.
#[tokio::test]
async fn refuses_when_github_fails_midway() {
    let h = harness(Shape::Everything).await;
    for suffix in ["/tags", "/contents/CHANGELOG.md"] {
        h.upstream.github_release().answer_path_with(
            suffix,
            Scripted::with_body(500, r#"{"message":"marker-github-said-this"}"#),
        );
        let message = unavailable(
            h.broker
                .state()
                .requests
                .create(&agent(), release(HEAD))
                .await,
        );
        assert_eq!(
            message, "GitHub could not be asked about this release; try again",
            "{suffix}"
        );
        h.upstream.github_release().answer_normally();
    }
    assert_eq!(count(&h, "requests").await, 0);
    assert_eq!(count(&h, "release_facts").await, 0);
}

#[tokio::test]
async fn refuses_a_commit_github_does_not_have() {
    let h = harness(Shape::Everything).await;
    let message = rejected(
        h.broker
            .state()
            .requests
            .create(
                &agent(),
                release("3333333333333333333333333333333333333333"),
            )
            .await,
    );
    assert_eq!(
        message,
        "GitHub has no such commit, or the release App is not installed on this repository"
    );
    assert_eq!(count(&h, "requests").await, 0);
    assert_eq!(count(&h, "release_facts").await, 0);
}

#[tokio::test]
async fn second_request_for_same_release_is_deduplicated() {
    let h = harness(Shape::Everything).await;
    let (first, _) = h.broker.create_request("build-agent", release(HEAD)).await;
    let second = h
        .broker
        .state()
        .requests
        .create(&agent(), release(HEAD))
        .await
        .unwrap();
    assert_eq!(second.id, first.id);
    assert_eq!(second.created, Some(false));
    assert_eq!(count(&h, "requests").await, 1);
    assert_eq!(count(&h, "release_facts").await, 1);
}

/// A duplicate is answered from the stored request: neither GitHub nor the backend is
/// asked, so an outage does not turn a retry into a refusal and a looping agent costs
/// the App nothing. Reading a release key reads the commit signing key too.
#[tokio::test]
async fn duplicate_release_request_asks_neither_github_nor_the_backend() {
    let h = harness(Shape::Everything).await;
    let (first, _) = h.broker.create_request("build-agent", release(HEAD)).await;
    let reads = h.broker.backend.commit_signing_reads();
    assert!(reads > 0);
    let github = h.upstream.github_release();
    let asked = github.record().len();
    github.answer_everything_with(Scripted::with_body(500, "down"));
    let second = h
        .broker
        .state()
        .requests
        .create(&agent(), release(HEAD))
        .await
        .unwrap();
    assert_eq!(second.id, first.id);
    assert_eq!(second.created, Some(false));
    assert_eq!(github.record().len(), asked);
    assert_eq!(h.broker.backend.commit_signing_reads(), reads);
}

/// The slot is the same for a repository spelled in another case.
#[tokio::test]
async fn release_slot_ignores_the_case_of_the_repository() {
    let h = harness(Shape::Everything).await;
    let (first, _) = h.broker.create_request("build-agent", release(HEAD)).await;
    let second = h
        .broker
        .state()
        .requests
        .create(
            &agent(),
            request("Example-Owner/Example-Repo", TAG, HEAD, Window::D1),
        )
        .await
        .unwrap();
    assert_eq!(second.id, first.id);
    assert_eq!(second.created, Some(false));
    assert_eq!(count(&h, "requests").await, 1);
}

/// An agent at its pending limit is refused before GitHub is asked.
#[tokio::test]
async fn agent_over_its_limit_makes_no_github_call() {
    let h = harness(Shape::Everything).await;
    let max = warden_broker::requests::RequestLimits::default().max_pending;
    for n in 0..max {
        let tag = format!("v1.2.{}", n + 10);
        h.broker
            .state()
            .requests
            .create(&agent(), request(REPO, &tag, HEAD, Window::D1))
            .await
            .unwrap();
    }
    let github = h.upstream.github_release();
    let asked = github.record().len();
    let result = h
        .broker
        .state()
        .requests
        .create(&agent(), request(REPO, "v1.2.99", HEAD, Window::D1))
        .await;
    assert!(
        matches!(result, Err(RequestError::Limited(_))),
        "{result:?}"
    );
    assert_eq!(github.record().len(), asked);
}
