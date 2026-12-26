//! The publish step compares the release as published with what it checked, as
//! GitHub has no conditional publish.

use axum::http::StatusCode;
use warden_broker::testkit::TestResponse;
use warden_broker::testkit::github_release::signed_tag_object;
use warden_broker::testkit::upstream::{Gate, Scripted};
use warden_broker::testkit::wait::within_hang;

use super::{HEAD, Harness, PARENT, REPO, Shape, TAG, approved, harness, repo};
use crate::common::logs::Logs;

async fn publish(h: &Harness) -> TestResponse {
    h.broker
        .api_post_json(
            &h.agent_key,
            "/v1/release/publish",
            &serde_json::json!({"repository": REPO, "tag": TAG}),
        )
        .await
}

async fn reasons(h: &Harness) -> Vec<String> {
    h.broker
        .audit_events("release_published_changed")
        .await
        .iter()
        .map(|e| e["reason"].as_str().unwrap().to_owned())
        .collect()
}

/// A publish-only release of a tag already in place, with its draft.
async fn ready(h: &Harness) -> u64 {
    h.annotate(
        TAG,
        &signed_tag_object(&h.key, "git", TAG, HEAD, 1_794_000_000),
    );
    let _release = approved(h).await;
    h.upstream
        .github_release()
        .add_release(&repo(REPO), TAG, true)
}

#[tokio::test]
async fn a_publish_as_checked_records_no_change() {
    let h = harness(Shape::PublishOnly).await;
    let _draft = ready(&h).await;
    let response = publish(&h).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    assert_eq!(reasons(&h).await, [] as [String; 0]);
}

#[tokio::test]
async fn a_tag_moved_before_the_publish_is_recorded_and_refused() {
    let h = harness(Shape::PublishOnly).await;
    let draft = ready(&h).await;
    h.upstream
        .github_release()
        .move_tag_before_publish(&repo(REPO), TAG, PARENT);
    let response = publish(&h).await;
    assert_eq!(response.status, StatusCode::CONFLICT, "{}", response.body);
    // It is published all the same, and recorded as such.
    let fake = h.upstream.github_release();
    assert!(!fake.release(&repo(REPO), draft).unwrap().draft);
    assert!(
        h.broker
            .audit_types()
            .await
            .contains(&"release_published".to_owned())
    );
    assert_eq!(reasons(&h).await, ["its tag is not the one checked"]);
}

#[tokio::test]
async fn a_manifest_replaced_before_the_publish_is_recorded_and_refused() {
    use base64::Engine as _;
    let h = harness(Shape::Everything).await;
    let _draft = ready(&h).await;
    let content = format!("{}  warden-1.2.3.tar.gz\n", "0".repeat(64));
    let body = serde_json::json!({
        "repository": REPO,
        "tag": TAG,
        "name": "warden-1.2.3-SHA256SUMS",
        "content_b64": base64::engine::general_purpose::STANDARD.encode(content.as_bytes()),
    });
    let signed = h
        .broker
        .api_post_json(&h.agent_key, "/v1/release/manifest", &body)
        .await;
    assert_eq!(signed.status, StatusCode::OK, "{}", signed.body);
    h.upstream.github_release().replace_asset_before_publish(
        &repo(REPO),
        "warden-1.2.3-SHA256SUMS",
        b"something else\n",
    );
    let response = publish(&h).await;
    assert_eq!(response.status, StatusCode::CONFLICT, "{}", response.body);
    assert_eq!(
        reasons(&h).await,
        ["its manifest or signature is not the one signed"]
    );
}

/// One failed read of the tag after the publish is read again, and does not ring
/// the owner.
#[tokio::test]
async fn one_failed_tag_read_after_the_publish_is_retried() {
    let h = harness(Shape::PublishOnly).await;
    let _draft = ready(&h).await;
    h.upstream
        .github_release()
        .fail_tag_reads_after_publish(&repo(REPO), 1);
    let response = publish(&h).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    assert_eq!(reasons(&h).await, [] as [String; 0]);
}

#[tokio::test]
async fn a_tag_that_cannot_be_read_back_is_recorded_and_refused() {
    let h = harness(Shape::PublishOnly).await;
    let _draft = ready(&h).await;
    h.upstream
        .github_release()
        .fail_tag_reads_after_publish(&repo(REPO), 2);
    let response = publish(&h).await;
    assert_eq!(response.status, StatusCode::CONFLICT, "{}", response.body);
    assert!(
        response.body.contains(
            "changed, or could not be compared, after they were checked; do not call again"
        ),
        "{}",
        response.body
    );
    assert_eq!(reasons(&h).await, ["its tag could not be read back"]);
}

/// Publish while GitHub holds its answer; once GitHub has the call, make every
/// append to the audit log fail and run `meanwhile`, then let GitHub answer.
async fn publish_with_broken_audit_log(
    h: &Harness,
    draft: u64,
    meanwhile: impl FnOnce(),
) -> TestResponse {
    let gate = Gate::new();
    let route = format!("/releases/{draft}");
    let answer = serde_json::json!({"id": draft, "tag_name": TAG, "draft": false, "assets": []});
    h.upstream.github_release().answer_path_with(
        &route,
        Scripted::with_body(200, answer.to_string()).held_by(&gate),
    );
    let reached = async {
        while !h
            .upstream
            .github_release()
            .record()
            .iter()
            .any(|call| call.path_and_query.ends_with(&route))
        {
            tokio::task::yield_now().await;
        }
        warden_broker::testkit::break_audit_log(&h.broker.state().pool).await;

        meanwhile();
        gate.open();
    };
    within_hang("the publish", async { tokio::join!(publish(h), reached).0 }).await
}

/// The check after the publish does not depend on the entry that records it: a tag moved
/// meanwhile still reaches the owner when neither the database nor the log takes it.
#[tokio::test]
async fn a_moved_tag_rings_the_owner_when_the_publish_cannot_be_recorded() {
    let h = harness(Shape::PublishOnly).await;
    let draft = ready(&h).await;
    super::publish_outcome::execute(&h, super::publish_outcome::KEEP_NO_ENTRY).await;
    let response = publish_with_broken_audit_log(&h, draft, || {
        h.upstream
            .github_release()
            .add_lightweight_tag(&repo(REPO), TAG, PARENT);
    })
    .await;
    assert_eq!(response.status, StatusCode::CONFLICT, "{}", response.body);
    assert!(
        response.body.contains("do not call again"),
        "{}",
        response.body
    );
    let bell = within_hang("the owner's notice", async {
        loop {
            let bell = h.broker.capture.next().await;
            if bell.title.contains("published unlike it was checked") {
                break bell;
            }
        }
    })
    .await;
    assert!(
        bell.message.contains("its tag is not the one checked"),
        "{bell:?}"
    );
}

/// A publish that went as checked but could not be recorded, in the log or in the database,
/// is still an error, and says that the release is out, so that nobody asks to publish it
/// again.
#[tokio::test]
async fn an_unrecorded_publish_is_reported_as_a_failure() {
    let logs = Logs::capture();
    let h = harness(Shape::PublishOnly).await;
    let draft = ready(&h).await;
    super::publish_outcome::execute(&h, super::publish_outcome::KEEP_NO_ENTRY).await;
    let response = publish_with_broken_audit_log(&h, draft, || {}).await;
    assert_eq!(response.status, StatusCode::CONFLICT, "{}", response.body);
    assert!(
        response.body.contains("the release was published")
            && response.body.contains("do not call again"),
        "{}",
        response.body
    );
    // GitHub was changed, so the server's log keeps what the audit log could not.
    let line = logs
        .line_with("how a release step ended is not on record")
        .unwrap();
    assert!(
        line.contains("ReleasePublished") && line.contains(TAG),
        "{line}"
    );
}
