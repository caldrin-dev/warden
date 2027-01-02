//! The rule for the next releases gives no grant for a release that had one, whatever gave it, nor
//! for one whose tag is in place.

use crate::common::quiet;
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use ssh_key::PrivateKey;
use warden_broker::testkit::github_release::signed_tag_object;
use warden_broker_proto::CreatedResponse;

use super::super::{HEAD, Harness, MANIFEST, NOW, PARENT, REPO, TAG, repo};
use super::{
    DAY, GRANTS, HAD_ONE, NONE_LEFT, TAG_IN_PLACE, ask, assert_waits, by_hand, count, deny_next,
    granted, pre_approve, ready,
};
use crate::common::automatic::{Credential, create, enable, revoke};

const UNTIL: i64 = NOW + 7 * DAY;

/// Take the step at `path` of a release, with `body`.
async fn step(h: &Harness, key: &PrivateKey, path: &str, body: &Value) {
    let done = key.post(&h.broker, path, body).await;
    assert_eq!(done.status, StatusCode::OK, "{path}: {}", done.body);
}

/// Check that `created` waits for `why` with `grants` stored, and that the rule for one release
/// can still give another.
async fn assert_took_nothing(
    h: &Harness,
    key: &PrivateKey,
    created: &CreatedResponse,
    why: &str,
    grants: i64,
) {
    assert_waits(h, created, why).await;
    assert_eq!(count(h, GRANTS).await, grants);
    deny_next(h).await;
    granted(h, key, "v1.2.4", HEAD).await;
    let next = create(&h.broker, key, &ask("v1.2.5", HEAD)).await;
    assert_waits(h, &next, NONE_LEFT).await;
}

/// The owner approved the release with a rule for exactly it, and the agent signed the manifest.
/// That rule no longer fits, so it is stopped and its grant ends.
#[tokio::test]
async fn no_second_manifest_after_an_exact_rule() {
    let (h, key) = quiet(ready()).await;
    enable(&h.broker, &key, &ask(TAG, HEAD)).await;
    pre_approve(&h, 1, UNTIL).await;
    let tag = json!({"repository": REPO, "tag": TAG});
    step(&h, &key, "/v1/release/tag", &tag).await;
    let _draft = h
        .upstream
        .github_release()
        .add_release(&repo(REPO), TAG, true);
    let line = format!("{}  warden-1.2.3-x86_64.tar.gz\n", "0".repeat(64));
    let manifest = json!({
        "repository": REPO,
        "tag": TAG,
        "name": MANIFEST.0.replace("{version}", "1.2.3"),
        "content_b64": STANDARD.encode(line),
    });
    step(&h, &key, "/v1/release/manifest", &manifest).await;

    let again = create(&h.broker, &key, &ask(TAG, HEAD)).await;
    assert_took_nothing(&h, &key, &again, TAG_IN_PLACE, 1).await;
}

/// The same, stopped by another change on GitHub before the agent took a step.
#[tokio::test]
async fn no_second_grant_after_an_exact_rule_that_no_longer_fits() {
    let (h, key) = quiet(ready()).await;
    enable(&h.broker, &key, &ask(TAG, HEAD)).await;
    pre_approve(&h, 1, UNTIL).await;
    // Among the facts that the exact rule is for.
    h.upstream
        .github_release()
        .add_lightweight_tag(&repo(REPO), "v1.2.2", PARENT);
    let again = create(&h.broker, &key, &ask(TAG, HEAD)).await;
    assert_took_nothing(&h, &key, &again, HAD_ONE, 1).await;
}

#[tokio::test]
async fn no_second_grant_after_the_owners_own_approval() {
    let (h, key) = quiet(ready()).await;
    let first = by_hand(&h, &key, &ask(TAG, HEAD)).await;
    revoke(&h.broker, &key, &first.grant_id).await;
    pre_approve(&h, 1, UNTIL).await;
    let again = create(&h.broker, &key, &ask(TAG, HEAD)).await;
    assert_took_nothing(&h, &key, &again, HAD_ONE, 1).await;
}

#[tokio::test]
async fn a_new_rule_knows_the_releases_of_a_removed_one() {
    let (h, key) = quiet(ready()).await;
    let removed = pre_approve(&h, 1, UNTIL).await;
    granted(&h, &key, TAG, HEAD).await;
    let path = format!("/automatic/{removed}/delete");
    let done = h.broker.post_json(&path, &json!({})).await;
    assert!(done.status.is_success(), "{}", done.body);
    pre_approve(&h, 1, UNTIL).await;
    let again = create(&h.broker, &key, &ask(TAG, HEAD)).await;
    assert_took_nothing(&h, &key, &again, HAD_ONE, 1).await;
}

/// Its decision alone still says that a rule gave it.
#[tokio::test]
async fn a_decision_that_lost_its_grant_still_blocks_its_release() {
    let (h, key) = quiet(ready()).await;
    pre_approve(&h, 2, UNTIL).await;
    granted(&h, &key, TAG, HEAD).await;
    for sql in [
        "UPDATE automatic_decisions SET grant_id = NULL WHERE grant_id IS NOT NULL",
        "DELETE FROM release_steps",
        "DELETE FROM grants",
    ] {
        let changed = sqlx::query(sql)
            .execute(&h.broker.state().pool)
            .await
            .unwrap();
        assert_eq!(changed.rows_affected(), 1, "{sql}");
    }
    let again = create(&h.broker, &key, &ask(TAG, HEAD)).await;
    assert_took_nothing(&h, &key, &again, HAD_ONE, 0).await;
}

/// Made by whoever has the release key, without a grant of this agent.
#[tokio::test]
async fn a_tag_that_is_in_place_asks_the_owner() {
    let (h, key) = quiet(ready()).await;
    pre_approve(&h, 1, UNTIL).await;
    let tag = signed_tag_object(&h.key, "git", TAG, HEAD, NOW - 3600);
    h.annotate(TAG, &tag);
    let created = create(&h.broker, &key, &ask(TAG, HEAD)).await;
    assert_took_nothing(&h, &key, &created, TAG_IN_PLACE, 0).await;
}
