//! A rule for the next releases of a repository approves ordinary release requests, one grant for
//! each tag at a commit, until none is left.

use crate::common::quiet;
use axum::http::StatusCode;
use getrandom::{SysRng, rand_core::UnwrapErr};
use serde_json::{Value, json};
use ssh_key::{Algorithm, PrivateKey};
use warden_broker::policy::{ReleaseAppKey, ReleaseSigningKey};
use warden_broker::requests::Clock as _;
use warden_broker::testkit::github_app::RSA2048_PKCS8;
use warden_broker::testkit::{CapturingNotifier, TestBroker};
use warden_broker_proto::permissions::Answer;
use warden_broker_proto::{
    AutomaticApproval, CreateRequest, CreatedResponse, GrantAccess, GrantView, Id, Window,
};

use super::{
    HEAD, Harness, MANIFEST, NOW, PARENT, REPO, SIDE, Shape, TAG, asked_ahead, harness, repo,
};
use crate::common::ahead::{PATH, answer, need, put_rules_in, stored};
use crate::common::automatic::{AGENT, Credential, change_agent_key, create, revoke, submit};

mod approve;
mod ask;
mod edit;
mod fail_closed;
mod had_grant;

const DAY: i64 = 86400;
const NOT_COVERED: &str = "the owner's rule for releases of this repository does not cover this: ";
const HAD_ONE: &str = "it gives one grant for each release, and this one had it";
const TAG_IN_PLACE: &str = "the tag is already in place";
const NONE_LEFT: &str = "no release is left on it";
const IN_REVIEW: &str = "it waits for the owner's review";
const ANOTHER_LIVE: &str = "another grant for this tag is live, and only the owner replaces it";

/// The request for the next `count` releases of [`REPO`] for `days` days.
fn ahead(count: u8, days: i64) -> CreateRequest {
    asked_ahead("Release this week", REPO, count, days)
}

/// Let [`AGENT`] ask for the next `count` releases of [`REPO`], and approve that with the passkey
/// until `until`. Returns the rule that this saved.
pub(super) async fn pre_approve(h: &Harness, count: u8, until: i64) -> Id {
    let requests = &h.broker.state().requests;
    let agent = AGENT.parse().unwrap();
    let created = requests.create(&agent, ahead(count, 7)).await.unwrap();
    assert_eq!(created.automatic, None);
    let token = next_token(h).await;
    let window = Window::from_secs(until - h.broker.clock.now()).unwrap();
    let approved = h.broker.approve(&token, window).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    rule_of(h, &created.id).await
}

/// The rule that approving the request `asked` saved.
async fn rule_of(h: &Harness, asked: &Id) -> Id {
    let rule: String =
        sqlx::query_scalar("SELECT rule_id FROM automatic_decisions WHERE request_id = $1")
            .bind(asked.as_str())
            .fetch_one(&h.broker.state().pool)
            .await
            .unwrap();
    rule.parse().unwrap()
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

/// The release App with this `id`.
fn release_app(id: &str) -> ReleaseAppKey {
    let pem = std::str::from_utf8(RSA2048_PKCS8).unwrap();
    ReleaseAppKey::new(id.to_owned(), pem).unwrap()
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

/// Ask for `request`, which no rule covers, and approve it as the owner. Returns the grant.
async fn by_hand(h: &Harness, key: &PrivateKey, request: &CreateRequest) -> GrantView {
    let created = create(&h.broker, key, request).await;
    assert_eq!((created.automatic, created.rule_note), (None, None));
    let token = CapturingNotifier::token(&h.broker.capture.next().await);
    let approved = h.broker.approve(&token, request.window).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    let view: String = sqlx::query_scalar("SELECT view FROM grants WHERE request_id = $1")
        .bind(created.id.as_str())
        .fetch_one(&h.broker.state().pool)
        .await
        .unwrap();
    serde_json::from_str(&view).unwrap()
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

/// The token of the next request that the owner was asked about. The notices of releases that the
/// rule approved are passed over.
async fn next_token(h: &Harness) -> String {
    let mut bell = h.broker.capture.next().await;
    while bell.url.path() == "/history" {
        bell = h.broker.capture.next().await;
    }
    CapturingNotifier::token(&bell)
}

/// Deny the request of [`next_token`].
async fn deny_next(h: &Harness) {
    let token = next_token(h).await;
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
    let (h, key) = quiet(ready()).await;
    // What the owner's own approval gives, for the same tag at another commit.
    let mut expected = by_hand(&h, &key, &ask(TAG, PARENT)).await;
    revoke(&h.broker, &key, &expected.grant_id).await;
    let GrantAccess::Release(release) = &mut expected.access else {
        panic!("{expected:?}")
    };
    release.commit = HEAD.parse().unwrap();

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
    let (h, key) = quiet(ready()).await;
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
    assert_waits(&h, &other_steps, TAG_IN_PLACE).await;
    deny_next(&h).await;

    revoke(&h.broker, &key, &first.grant_id).await;
    let after = create(&h.broker, &key, &ask(TAG, HEAD)).await;
    assert_waits(&h, &after, TAG_IN_PLACE).await;
    deny_next(&h).await;

    // The repeats took none of the count.
    granted(&h, &key, "v1.2.4", HEAD).await;
    granted(&h, &key, "v1.2.5", HEAD).await;
}

#[tokio::test]
async fn the_same_tag_at_another_commit_is_another_release() {
    let (h, key) = quiet(ready()).await;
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
    let (h, mut key) = quiet(ready()).await;
    for (outside, why) in [
        (
            Outside::OffTheDefaultBranch,
            "the commit is not on the default branch",
        ),
        (Outside::Ended, "it has ended"),
        (Outside::Paused, "the owner paused it"),
        (Outside::NewAgentKey, IN_REVIEW),
    ] {
        // Replaces the rule of the round before.
        let until = h.broker.clock.now() + 1800;
        let rule = pre_approve(&h, 2, until).await;
        let decided = "SELECT count(*) FROM automatic_decisions";
        let before = count(&h, decided).await;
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
        assert_eq!(count(&h, decided).await, before, "{outside:?}");
        let (requests, agent) = (&h.broker.state().requests, AGENT.parse().unwrap());
        requests.cancel(&agent, &created.id).await.unwrap();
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
    let (h, key) = quiet(ready()).await;
    pre_approve(&h, 1, NOW + 3 * 3600).await;
    let grant = granted(&h, &key, TAG, HEAD).await;
    assert_eq!(grant.not_after, NOW + 3 * 3600);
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
    let (h, key) = quiet(ready()).await;
    pre_approve(&h, 2, NOW + 7 * DAY).await;
    let asked = "SELECT count(*) FROM automatic_decisions WHERE grant_id IS NULL AND reused = 0";
    assert_eq!(count(&h, asked).await, 1);
    for (tag, left) in [(TAG, 1), ("v1.2.4", 0)] {
        granted(&h, &key, tag, HEAD).await;
        let page = h.broker.get("/automatic").await;
        let left = format!("{left} of 2 releases left");
        assert!(page.body.contains(&left), "{left}: {}", page.body);
    }
}

const SET_BODY: &str = "UPDATE requests SET body = $1 WHERE id IN
     (SELECT request_id FROM automatic_decisions WHERE grant_id IS NOT NULL)";
const SET_GRANT: &str = "UPDATE automatic_decisions SET grant_id = $1 WHERE grant_id IS NOT NULL";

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
    let (h, key) = quiet(ready()).await;
    pre_approve(&h, 3, NOW + 7 * DAY).await;
    let first = granted(&h, &key, TAG, HEAD).await;
    revoke(&h.broker, &key, &first.grant_id).await;
    let body: String = sqlx::query_scalar(
        "SELECT r.body FROM requests r JOIN automatic_decisions d ON d.request_id = r.id
         WHERE d.grant_id IS NOT NULL",
    )
    .fetch_one(&h.broker.state().pool)
    .await
    .unwrap();
    damage(&h, SET_BODY, Some("{}")).await;
    let refused = submit(&h.broker, &key, &ask(TAG, HEAD)).await;
    assert!(refused.status.is_server_error(), "{}", refused.body);
    assert_eq!(count(&h, GRANTS).await, 1);
    let errors = h.broker.wait_for_audit_kind("error", 1).await;
    assert_eq!(errors[0]["context"], "automatic approval");

    damage(&h, SET_BODY, Some(&body)).await;
    damage(&h, SET_GRANT, None).await;
    granted(&h, &key, "v1.2.4", HEAD).await;
    granted(&h, &key, "v1.2.5", HEAD).await;
    // The one that lost its grant counts all the same.
    let last = create(&h.broker, &key, &ask("v1.2.6", HEAD)).await;
    assert_waits(&h, &last, NONE_LEFT).await;
}

#[tokio::test]
async fn a_set_of_releases_takes_only_what_is_left() {
    let (h, key) = quiet(ready()).await;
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
    let (h, key) = quiet(ready()).await;
    pre_approve(&h, 2, NOW + 7 * DAY).await;
    let before = h.broker.capture.rung().len();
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
    assert_eq!(h.broker.capture.rung().len(), before + 2);
}

#[tokio::test]
async fn a_failed_notification_does_not_stop_the_release() {
    let (h, key) = quiet(ready()).await;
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
    let (h, key) = quiet(ready()).await;
    pre_approve(&h, 1, NOW + 7 * DAY).await;
    let rung = h.broker.capture.rung().len();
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
    assert_eq!(h.broker.capture.rung().len(), rung);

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
    let (h, key) = quiet(ready()).await;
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
async fn check_knows_a_release_that_the_owner_approved() {
    let (h, key) = quiet(ready()).await;
    let first = by_hand(&h, &key, &ask(TAG, HEAD)).await;
    revoke(&h.broker, &key, &first.grant_id).await;
    pre_approve(&h, 1, NOW + 7 * DAY).await;
    assert_eq!(check(&h, &key, TAG, HEAD, DAY).await, Answer::NeedsApproval);
    assert_eq!(
        check(&h, &key, TAG, PARENT, DAY).await,
        allowed_until(NOW + 7 * DAY)
    );
}
