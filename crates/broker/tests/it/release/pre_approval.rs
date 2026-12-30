//! A rule for the next releases of a repository approves ordinary release requests, one grant for
//! each tag at a commit, until none is left.

use axum::http::StatusCode;
use getrandom::{SysRng, rand_core::UnwrapErr};
use serde_json::{Value, json};
use ssh_key::{Algorithm, PrivateKey};
use warden_broker::policy::{ReleaseAppKey, ReleaseSigningKey};
use warden_broker::requests::ReleasePolicy;
use warden_broker::testkit::github_app::RSA2048_PKCS8;
use warden_broker::testkit::{CapturingNotifier, TestBroker};
use warden_broker_proto::permissions::Answer;
use warden_broker_proto::{
    AutomaticApproval, CreateRequest, CreatedResponse, GrantAccess, GrantView, Id, Window,
};

use super::{HEAD, Harness, MANIFEST, NOW, PARENT, REPO, SIDE, Shape, TAG, harness, repo};
use crate::common::ahead::{PATH, answer, need, put_rules_in, stored};
use crate::common::automatic::{
    AGENT, Credential, change_agent_key, create, enable, revoke, submit,
};

mod edit;

const DAY: i64 = 86400;
const NOT_COVERED: &str = "the owner's rule for releases of this repository does not cover this: ";
const HAD_ONE: &str = "it gives one grant for each release, and this one had it";
const NONE_LEFT: &str = "no release is left on it";
const IN_REVIEW: &str = "it waits for the owner's review";
const ANOTHER_LIVE: &str = "another grant for this tag is live, and only the owner replaces it";

/// A rule for the next `count` releases of [`REPO`] by [`AGENT`] until `until`, stored as an
/// approval stores it.
pub(super) async fn pre_approve(h: &Harness, count: u8, until: i64) -> Id {
    let pool = &h.broker.state().pool;
    let identity: String =
        sqlx::query_scalar("SELECT rule_identity FROM agent_identities WHERE name = $1")
            .bind(AGENT)
            .fetch_one(pool)
            .await
            .unwrap();
    let key = ReleaseSigningKey::for_tests(REPO, h.key.clone(), Some(MANIFEST), true);
    let app = ReleaseAppKey::new(
        "987654".to_owned(),
        std::str::from_utf8(RSA2048_PKCS8).unwrap(),
    )
    .unwrap();
    let policy = ReleasePolicy::new(&key, &app, &TAG.to_owned().try_into().unwrap());
    let scope = json!({
        "agent": AGENT,
        "key_fingerprint": identity,
        "target": {"releases": {
            "repository": REPO,
            "count": count,
            "destination_digest": policy.digest(),
            "key_fingerprint": key.fingerprint(),
            "manifest": MANIFEST.0,
            "publish": true,
        }},
        "cap": Window::MAX,
        "expires_at": until,
    });
    let id = Id::random();
    sqlx::query(
        "INSERT INTO automatic_rules (id, agent, repository, extras, revision, state, generation)
         VALUES ($1, $2, 'releases:example-owner/example-repo', 'none', 1, 'enabled', 1)",
    )
    .bind(id.as_str())
    .bind(AGENT)
    .execute(pool)
    .await
    .unwrap();
    add_version(h, &id, 1, &scope.to_string()).await;
    id
}

async fn add_version(h: &Harness, rule: &Id, revision: i64, scope: &str) {
    sqlx::query(
        "INSERT INTO automatic_rule_versions (rule_id, revision, scope, passkey_id, created_at)
         VALUES ($1, $2, $3, 'seeded', $4)",
    )
    .bind(rule.as_str())
    .bind(revision)
    .bind(scope)
    .bind(NOW)
    .execute(&h.broker.state().pool)
    .await
    .unwrap();
}

/// A broker that can release [`REPO`], and the key of its agent [`AGENT`].
async fn ready() -> (Harness, PrivateKey) {
    let h = harness(Shape::Everything).await;
    let key = h.broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    (h, key)
}

fn random_key() -> PrivateKey {
    PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap()
}

fn ask(tag: &str, commit: &str) -> CreateRequest {
    TestBroker::release_request("Release", REPO, tag, commit, Window::D1)
}

/// The grant that a rule gave the request `id`.
async fn grant_of(h: &Harness, id: &Id) -> GrantView {
    let view: String = sqlx::query_scalar(
        "SELECT g.view FROM grants g JOIN automatic_decisions d ON d.grant_id = g.id
         WHERE d.request_id = $1",
    )
    .bind(id.as_str())
    .fetch_one(&h.broker.state().pool)
    .await
    .unwrap();
    serde_json::from_str(&view).unwrap()
}

/// Ask for `tag` at `commit`, which the rule approves with a new grant.
async fn granted(h: &Harness, key: &PrivateKey, tag: &str, commit: &str) -> GrantView {
    let created = create(&h.broker, key, &ask(tag, commit)).await;
    assert_eq!(created.automatic, Some(AutomaticApproval::Granted), "{tag}");
    assert_eq!(created.rule_note, None, "{tag}");
    grant_of(h, &created.id).await
}

/// Check that `created` waits for the owner, and that its note gives `why`.
async fn assert_waits(h: &Harness, created: &CreatedResponse, why: &str) {
    assert_eq!(created.automatic, None, "{why}");
    assert_eq!(
        created.rule_note.as_deref(),
        Some(&*format!("{NOT_COVERED}{why}"))
    );
    let status: String = sqlx::query_scalar("SELECT status FROM requests WHERE id = $1")
        .bind(created.id.as_str())
        .fetch_one(&h.broker.state().pool)
        .await
        .unwrap();
    assert_eq!(status, "pending", "{why}");
}

/// Deny the next request that the owner was asked about. The notices of releases that the
/// rule approved are passed over.
async fn deny_next(h: &Harness) {
    let mut bell = h.broker.capture.next().await;
    while bell.url.path() == "/history" {
        bell = h.broker.capture.next().await;
    }
    let token = CapturingNotifier::token(&bell);
    assert_eq!(h.broker.deny(&token).await.status, StatusCode::OK);
}

async fn count(h: &Harness, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(&h.broker.state().pool)
        .await
        .unwrap()
}

const GRANTS: &str = "SELECT count(*) FROM grants";

#[tokio::test]
async fn a_rule_approves_the_next_releases_and_then_the_owner_is_asked() {
    let (h, key) = ready().await;
    // What the owner's own approval of the same request gives.
    let by_hand = create(&h.broker, &key, &ask(TAG, HEAD)).await;
    assert_eq!((by_hand.automatic, by_hand.rule_note), (None, None));
    let token = CapturingNotifier::token(&h.broker.capture.next().await);
    let approved = h.broker.approve(&token, Window::D1).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    let view: String = sqlx::query_scalar("SELECT view FROM grants WHERE request_id = $1")
        .bind(by_hand.id.as_str())
        .fetch_one(&h.broker.state().pool)
        .await
        .unwrap();
    let mut expected: GrantView = serde_json::from_str(&view).unwrap();
    revoke(&h.broker, &key, &expected.grant_id).await;

    let rule = pre_approve(&h, 2, NOW + 7 * DAY).await;
    let first = granted(&h, &key, TAG, HEAD).await;
    assert_ne!(first.grant_id, expected.grant_id);
    expected.grant_id = first.grant_id.clone();
    assert_eq!(first, expected);
    assert_eq!(first.not_after, NOW + DAY);
    let GrantAccess::Release(release) = &first.access else {
        panic!("{first:?}")
    };
    assert!(release.steps.tag && release.steps.publish);
    assert_eq!(
        release.steps.manifest.as_deref(),
        Some("warden-1.2.3-SHA256SUMS")
    );
    granted(&h, &key, "v1.2.4", PARENT).await;

    let third = create(&h.broker, &key, &ask("v1.2.5", HEAD)).await;
    assert_waits(&h, &third, NONE_LEFT).await;
    let used = h.broker.audit_events("automatically_approved").await;
    assert_eq!(used.len(), 2, "{used:?}");
    for entry in used {
        assert_eq!(entry["rule_id"], rule.as_str());
        assert_eq!(entry["revision"], 1);
    }
}

#[tokio::test]
async fn two_requests_at_once_share_one_last_release() {
    let (h, key) = ready().await;
    pre_approve(&h, 1, NOW + 7 * DAY).await;
    let (one, other) = (ask(TAG, HEAD), ask("v1.2.4", HEAD));
    let (one, other) = tokio::join!(
        create(&h.broker, &key, &one),
        create(&h.broker, &key, &other)
    );
    let (given, waits) = if one.automatic.is_some() {
        (one, other)
    } else {
        (other, one)
    };
    assert_eq!(given.automatic, Some(AutomaticApproval::Granted));
    assert_waits(&h, &waits, NONE_LEFT).await;
    assert_eq!(count(&h, GRANTS).await, 1);
}

#[tokio::test]
async fn the_rule_gives_one_grant_for_a_release() {
    let (h, key) = ready().await;
    pre_approve(&h, 3, NOW + 7 * DAY).await;
    let first = granted(&h, &key, TAG, HEAD).await;
    let again = create(&h.broker, &key, &ask(TAG, HEAD)).await;
    assert_eq!(again.automatic, Some(AutomaticApproval::Reused));
    assert_eq!(grant_of(&h, &again.id).await, first);

    let target = json!({"repository": REPO, "tag": TAG});
    let tagged = key.post(&h.broker, "/v1/release/tag", &target).await;
    assert_eq!(tagged.status, StatusCode::OK, "{}", tagged.body);
    // The steps left are other ones.
    let other_steps = create(&h.broker, &key, &ask(TAG, HEAD)).await;
    assert_waits(&h, &other_steps, HAD_ONE).await;
    deny_next(&h).await;

    revoke(&h.broker, &key, &first.grant_id).await;
    let after = create(&h.broker, &key, &ask(TAG, HEAD)).await;
    assert_waits(&h, &after, HAD_ONE).await;
    deny_next(&h).await;

    // The repeats took none of the count.
    granted(&h, &key, "v1.2.4", HEAD).await;
    granted(&h, &key, "v1.2.5", HEAD).await;
}

#[tokio::test]
async fn the_same_tag_at_another_commit_is_another_release() {
    let (h, key) = ready().await;
    pre_approve(&h, 2, NOW + 7 * DAY).await;
    let first = granted(&h, &key, TAG, PARENT).await;
    let beside = create(&h.broker, &key, &ask(TAG, HEAD)).await;
    assert_waits(&h, &beside, ANOTHER_LIVE).await;
    deny_next(&h).await;

    revoke(&h.broker, &key, &first.grant_id).await;
    granted(&h, &key, TAG, HEAD).await;
    let third = create(&h.broker, &key, &ask("v1.2.4", HEAD)).await;
    assert_waits(&h, &third, NONE_LEFT).await;
}

/// What keeps a request from the rule.
#[derive(Debug, Clone, Copy)]
enum Outside {
    OffTheDefaultBranch,
    Ended,
    Paused,
    NewAgentKey,
}

#[tokio::test]
async fn what_the_rule_does_not_cover_asks_the_owner() {
    for (outside, why) in [
        (
            Outside::OffTheDefaultBranch,
            "the commit is not on the default branch",
        ),
        (Outside::Ended, "it has ended"),
        (Outside::Paused, "the owner paused it"),
        (Outside::NewAgentKey, IN_REVIEW),
    ] {
        let (h, mut key) = ready().await;
        let until = NOW + 1800;
        let rule = pre_approve(&h, 2, until).await;
        let mut commit = HEAD;
        match outside {
            Outside::OffTheDefaultBranch => commit = SIDE,
            Outside::Ended => h.broker.clock.set(until),
            Outside::Paused => {
                let path = format!("/automatic/{rule}/pause");
                let paused = h.broker.post_json(&path, &json!({})).await;
                assert!(paused.status.is_success(), "{}", paused.body);
            }
            Outside::NewAgentKey => key = change_agent_key(&h.broker, AGENT).await,
        }
        let created = create(&h.broker, &key, &ask(TAG, commit)).await;
        assert_waits(&h, &created, why).await;
        let bell = h.broker.capture.next().await;
        assert_eq!(
            (bell.title, bell.message),
            (
                format!("warden: {AGENT} wants release {REPO} {TAG}"),
                "Release".to_owned()
            ),
            "{outside:?}"
        );
        let decisions = count(&h, "SELECT count(*) FROM automatic_decisions").await;
        assert_eq!(decisions, 0, "{outside:?}");
    }
}

#[tokio::test]
async fn the_rule_is_for_one_agent_and_one_repository() {
    let (h, key) = ready().await;
    pre_approve(&h, 2, NOW + 7 * DAY).await;
    let other_agent = h.broker.add_agent("other").await;
    let by_other = create(&h.broker, &other_agent, &ask(TAG, HEAD)).await;
    assert_eq!((by_other.automatic, by_other.rule_note), (None, None));

    let name = "example-owner/other-repo";
    let other = repo(name);
    let github = h.upstream.github_release();
    github.install(&other);
    github.add_commit(&other, HEAD, "Start\n", "2026-11-01T09:00:00Z", &[]);
    github.set_default_branch(&other, "main", HEAD);
    h.broker
        .backend
        .add_release_key(ReleaseSigningKey::for_tests(
            name,
            random_key(),
            Some(MANIFEST),
            true,
        ));
    let elsewhere = TestBroker::release_request("Release", name, TAG, HEAD, Window::D1);
    let elsewhere = create(&h.broker, &key, &elsewhere).await;
    assert_eq!((elsewhere.automatic, elsewhere.rule_note), (None, None));
}

#[tokio::test]
async fn a_changed_release_key_stops_the_rule() {
    let (h, key) = ready().await;
    let rule = pre_approve(&h, 2, NOW + 7 * DAY).await;
    h.broker
        .backend
        .replace_release_keys(ReleaseSigningKey::for_tests(
            REPO,
            random_key(),
            Some(MANIFEST),
            true,
        ));
    let created = create(&h.broker, &key, &ask(TAG, HEAD)).await;
    assert_waits(&h, &created, IN_REVIEW).await;
    let state: String = sqlx::query_scalar("SELECT state FROM automatic_rules WHERE id = $1")
        .bind(rule.as_str())
        .fetch_one(&h.broker.state().pool)
        .await
        .unwrap();
    assert_eq!(state, "needs_review");
    let stopped = h.broker.audit_events("automatic_rule_stopped").await;
    assert_eq!(stopped.len(), 1, "{stopped:?}");
    assert_eq!(stopped[0]["needs_review"], true);
}

#[tokio::test]
async fn a_grant_ends_with_the_rule() {
    let (h, key) = ready().await;
    pre_approve(&h, 1, NOW + 3 * 3600).await;
    let grant = granted(&h, &key, TAG, HEAD).await;
    assert_eq!(grant.not_after, NOW + 3 * 3600);
}

/// A rule for one exact release that no longer fits does not stand in the way.
#[tokio::test]
async fn the_rule_approves_what_an_exact_rule_no_longer_does() {
    let (h, key) = ready().await;
    enable(&h.broker, &key, &ask(TAG, HEAD)).await;
    pre_approve(&h, 1, NOW + 7 * DAY).await;
    // Among the facts that the exact rule is for.
    h.upstream
        .github_release()
        .add_lightweight_tag(&repo(REPO), "v1.2.2", PARENT);
    granted(&h, &key, TAG, HEAD).await;
}

/// A new version starts a new count, and a release that had its grant gets no other.
#[tokio::test]
async fn a_new_version_counts_from_none_but_repeats_no_release() {
    let (h, key) = ready().await;
    let rule = pre_approve(&h, 1, NOW + 7 * DAY).await;
    let first = granted(&h, &key, TAG, HEAD).await;
    revoke(&h.broker, &key, &first.grant_id).await;
    let pool = &h.broker.state().pool;
    let scope: String =
        sqlx::query_scalar("SELECT scope FROM automatic_rule_versions WHERE rule_id = $1")
            .bind(rule.as_str())
            .fetch_one(pool)
            .await
            .unwrap();
    add_version(&h, &rule, 2, &scope).await;
    sqlx::query("UPDATE automatic_rules SET revision = 2, generation = 2 WHERE id = $1")
        .bind(rule.as_str())
        .execute(pool)
        .await
        .unwrap();
    let again = create(&h.broker, &key, &ask(TAG, HEAD)).await;
    assert_waits(&h, &again, HAD_ONE).await;
    granted(&h, &key, "v1.2.4", HEAD).await;
}

/// The request that asked for the rule is decided under it too, and is no release.
#[tokio::test]
async fn the_request_for_the_rule_takes_none_of_the_count() {
    let (h, key) = ready().await;
    let rule = pre_approve(&h, 2, NOW + 7 * DAY).await;
    let pool = &h.broker.state().pool;
    let asked = Id::random();
    sqlx::query(
        "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, approval_token_hash,
             status, created_at, expires_at, decided_at)
         VALUES ($1, $2, 'f', $2 || '|permission|releases', '{}', 'asked-ahead',
             'approved', $3, $3, $3)",
    )
    .bind(asked.as_str())
    .bind(AGENT)
    .bind(NOW)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO automatic_decisions (request_id, rule_id, revision, grant_id, reused)
         VALUES ($1, $2, 1, NULL, 0)",
    )
    .bind(asked.as_str())
    .bind(rule.as_str())
    .execute(pool)
    .await
    .unwrap();
    for (tag, left) in [(TAG, 1), ("v1.2.4", 0)] {
        granted(&h, &key, tag, HEAD).await;
        let page = h.broker.get("/automatic").await;
        let left = format!("{left} of 2 releases left");
        assert!(page.body.contains(&left), "{left}: {}", page.body);
    }
}

/// Change what is stored of the only release there is with `sql`.
async fn damage(h: &Harness, sql: &'static str, value: Option<&str>) {
    let changed = sqlx::query(sql)
        .bind(value)
        .execute(&h.broker.state().pool)
        .await
        .unwrap();
    assert_eq!(changed.rows_affected(), 1);
}

#[tokio::test]
async fn a_damaged_count_approves_nothing() {
    let (h, key) = ready().await;
    pre_approve(&h, 3, NOW + 7 * DAY).await;
    let first = granted(&h, &key, TAG, HEAD).await;
    revoke(&h.broker, &key, &first.grant_id).await;
    let body: String = sqlx::query_scalar("SELECT body FROM requests")
        .fetch_one(&h.broker.state().pool)
        .await
        .unwrap();
    damage(&h, "UPDATE requests SET body = $1", Some("{}")).await;
    let refused = submit(&h.broker, &key, &ask(TAG, HEAD)).await;
    assert!(refused.status.is_server_error(), "{}", refused.body);
    assert_eq!(count(&h, GRANTS).await, 1);
    let errors = h.broker.wait_for_audit_kind("error", 1).await;
    assert_eq!(errors[0]["context"], "automatic approval");

    damage(&h, "UPDATE requests SET body = $1", Some(&body)).await;
    damage(&h, "UPDATE automatic_decisions SET grant_id = $1", None).await;
    granted(&h, &key, "v1.2.4", HEAD).await;
    granted(&h, &key, "v1.2.5", HEAD).await;
    // The one that lost its grant counts all the same.
    let last = create(&h.broker, &key, &ask("v1.2.6", HEAD)).await;
    assert_waits(&h, &last, NONE_LEFT).await;
}

#[tokio::test]
async fn a_set_of_releases_takes_only_what_is_left() {
    let (h, key) = ready().await;
    pre_approve(&h, 1, NOW + 7 * DAY).await;
    let need = |tag| json!({"access": ask(tag, HEAD).access, "secs": 900});
    let asked = json!({"goal": "Two releases", "needs": [need(TAG), need("v1.2.4")]});
    let answer = key.post(&h.broker, "/v1/permissions/request", &asked).await;
    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.body);
    let results: Vec<Value> = serde_json::from_value(answer.json()["results"].clone()).unwrap();
    assert_eq!(results[0]["result"], "approved", "{results:?}");
    assert_eq!(results[1]["result"], "waiting", "{results:?}");
    assert_eq!(results[1]["rule_note"], format!("{NOT_COVERED}{NONE_LEFT}"));
}

#[tokio::test]
async fn the_owner_is_told_once_of_each_release() {
    let (h, key) = ready().await;
    pre_approve(&h, 2, NOW + 7 * DAY).await;
    let first = create(&h.broker, &key, &ask(TAG, HEAD)).await;
    let bell = h.broker.capture.next().await;
    assert_eq!(
        (bell.title, bell.message),
        (
            format!("warden: {AGENT} can release {TAG}"),
            format!(
                "Your rule approved {REPO} {TAG} at {}. 1 more release is left on it.",
                &HEAD[..7]
            )
        )
    );
    let query = format!("request={}", first.id);
    assert_eq!(
        (bell.url.path(), bell.url.query()),
        ("/history", Some(&*query))
    );
    let page = h.broker.get(&format!("/history?{query}")).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert!(page.body.contains(TAG), "{}", page.body);

    let again = create(&h.broker, &key, &ask(TAG, HEAD)).await;
    assert_eq!(again.automatic, Some(AutomaticApproval::Reused));
    granted(&h, &key, "v1.2.4", HEAD).await;
    let bell = h.broker.capture.next().await;
    assert_eq!(bell.title, format!("warden: {AGENT} can release v1.2.4"));
    assert!(
        bell.message.ends_with(". No release is left on it."),
        "{}",
        bell.message
    );
    assert_eq!(h.broker.capture.rung().len(), 2);
}

#[tokio::test]
async fn a_failed_notification_does_not_stop_the_release() {
    let (h, key) = ready().await;
    pre_approve(&h, 1, NOW + 7 * DAY).await;
    h.broker.capture.set_outage(true);
    let created = create(&h.broker, &key, &ask(TAG, HEAD)).await;
    assert_eq!(created.automatic, Some(AutomaticApproval::Granted));
    let failed = h.broker.wait_for_audit_kind("notify_failed", 1).await;
    assert_eq!(failed[0]["id"], created.id.as_str());
    let status: String = sqlx::query_scalar("SELECT status FROM requests WHERE id = $1")
        .bind(created.id.as_str())
        .fetch_one(&h.broker.state().pool)
        .await
        .unwrap();
    assert_eq!(status, "approved");
    let target = json!({"repository": REPO, "tag": TAG});
    let tagged = key.post(&h.broker, "/v1/release/tag", &target).await;
    assert_eq!(tagged.status, StatusCode::OK, "{}", tagged.body);
}

/// What a check says of releasing `tag` at `commit` for `secs`.
async fn check(h: &Harness, key: &PrivateKey, tag: &str, commit: &str, secs: i64) -> Answer {
    let access = serde_json::to_value(ask(tag, commit).access).unwrap();
    answer(&key.post(&h.broker, PATH, &need(&access, secs)).await)
}

fn allowed_until(until: i64) -> Answer {
    Answer::Allowed { until: Some(until) }
}

#[tokio::test]
async fn check_agrees_with_the_rule() {
    let (h, key) = ready().await;
    pre_approve(&h, 1, NOW + 7 * DAY).await;
    let before = stored(&h.broker).await;
    assert_eq!(
        check(&h, &key, TAG, HEAD, DAY).await,
        allowed_until(NOW + 7 * DAY)
    );
    assert_eq!(
        check(&h, &key, TAG, HEAD, 8 * DAY).await,
        Answer::NeedsApproval
    );
    assert_eq!(stored(&h.broker).await, before);

    let grant = granted(&h, &key, TAG, HEAD).await;
    assert_eq!(
        check(&h, &key, TAG, HEAD, DAY).await,
        allowed_until(NOW + DAY)
    );
    assert_eq!(
        check(&h, &key, "v1.2.4", HEAD, DAY).await,
        Answer::NeedsApproval
    );
    revoke(&h.broker, &key, &grant.grant_id).await;
    assert_eq!(check(&h, &key, TAG, HEAD, DAY).await, Answer::NeedsApproval);
}

#[tokio::test]
async fn check_knows_which_releases_the_rule_gave() {
    let (h, key) = ready().await;
    pre_approve(&h, 2, NOW + 7 * DAY).await;
    let ruled = allowed_until(NOW + 7 * DAY);
    let grant = granted(&h, &key, TAG, PARENT).await;
    // Only the owner replaces a live grant for the tag.
    assert_eq!(check(&h, &key, TAG, HEAD, DAY).await, Answer::NeedsApproval);
    revoke(&h.broker, &key, &grant.grant_id).await;
    assert_eq!(
        check(&h, &key, TAG, PARENT, DAY).await,
        Answer::NeedsApproval
    );
    assert_eq!(check(&h, &key, TAG, HEAD, DAY).await, ruled);
    assert_eq!(check(&h, &key, "v1.2.4", PARENT, DAY).await, ruled);
    put_rules_in(&h.broker, "paused").await;
    assert_eq!(
        check(&h, &key, "v1.2.4", PARENT, DAY).await,
        Answer::NeedsApproval
    );
}

#[tokio::test]
async fn check_answers_from_the_rule_when_an_exact_rule_ends_too_soon() {
    let (h, key) = ready().await;
    let (_, exact) = enable(&h.broker, &key, &ask(TAG, HEAD)).await;
    let live: Id = sqlx::query_scalar::<_, String>("SELECT id FROM grants")
        .fetch_one(&h.broker.state().pool)
        .await
        .unwrap()
        .parse()
        .unwrap();
    revoke(&h.broker, &key, &live).await;
    let pool = &h.broker.state().pool;
    let scope: String =
        sqlx::query_scalar("SELECT scope FROM automatic_rule_versions WHERE rule_id = $1")
            .bind(exact.as_str())
            .fetch_one(pool)
            .await
            .unwrap();
    let mut scope: Value = serde_json::from_str(&scope).unwrap();
    scope["expires_at"] = (NOW + 3600).into();
    add_version(&h, &exact, 2, &scope.to_string()).await;
    sqlx::query("UPDATE automatic_rules SET revision = 2")
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(check(&h, &key, TAG, HEAD, DAY).await, Answer::NeedsApproval);

    pre_approve(&h, 1, NOW + 7 * DAY).await;
    assert_eq!(
        check(&h, &key, TAG, HEAD, DAY).await,
        allowed_until(NOW + 7 * DAY)
    );
}
