//! Every step writes `release_step_started` before anything signed leaves the broker
//! and before GitHub is changed, and goes no further when it cannot.

use crate::common::quiet;
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use warden_broker::audit::{self, AuditEvent};
use warden_broker::testkit::TestResponse;
use warden_broker::testkit::github_release::signed_tag_object;

use super::publish_outcome::{KEEP_NO_ENTRY, execute};
use super::{HEAD, Harness, REPO, Shape, TAG, approved, harness, repo};

const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn target() -> Value {
    json!({"repository": REPO, "tag": TAG})
}

fn manifest() -> String {
    format!("{DIGEST}  warden-1.2.3-x86_64-unknown-linux-gnu.tar.gz\n")
}

async fn tag(h: &Harness) -> TestResponse {
    h.broker
        .api_post_json(&h.agent_key, "/v1/release/tag", &target())
        .await
}

async fn sign_manifest(h: &Harness) -> TestResponse {
    let body = json!({
        "repository": REPO,
        "tag": TAG,
        "name": "warden-1.2.3-SHA256SUMS",
        "content_b64": STANDARD.encode(manifest().as_bytes()),
    });
    h.broker
        .api_post_json(&h.agent_key, "/v1/release/manifest", &body)
        .await
}

async fn publish(h: &Harness) -> TestResponse {
    h.broker
        .api_post_json(&h.agent_key, "/v1/release/publish", &target())
        .await
}

/// Assert that a step that was used is refused with `text`.
fn assert_says(response: &TestResponse, text: &str) {
    assert_eq!(response.status, StatusCode::CONFLICT, "{}", response.body);
    assert!(response.body.contains(text), "{}", response.body);
}

/// The calls that change the repository, as `METHOD path`: token mints are not.
fn github_writes(h: &Harness) -> Vec<String> {
    h.upstream
        .github_release()
        .record()
        .iter()
        .filter(|call| call.method != "GET" && !call.path_and_query.starts_with("/app/"))
        .map(|call| format!("{} {}", call.method, call.path_and_query))
        .collect()
}

/// The audit entries, oldest first.
async fn events(h: &Harness) -> Vec<Value> {
    h.broker
        .audit_entries()
        .await
        .iter()
        .map(|entry| entry["event"].clone())
        .collect()
}

/// The `release_step_started` entry of `step`, followed later by an entry of type
/// `done`.
async fn started_before(h: &Harness, step: &str, done: &str) -> Value {
    let events = events(h).await;
    let started = events
        .iter()
        .position(|e| e["type"] == "release_step_started" && e["step"] == step)
        .unwrap_or_else(|| panic!("no start entry for {step}: {events:?}"));
    let finished = events.iter().position(|e| e["type"] == done).unwrap();
    assert!(started < finished, "{events:?}");
    events[started].clone()
}

#[tokio::test]
async fn every_step_records_its_start_with_what_was_signed() {
    let h = harness(Shape::Everything).await;
    let release = approved(&h).await;
    let tagged = tag(&h).await;
    assert_eq!(tagged.status, StatusCode::OK, "{}", tagged.body);
    let _draft = h
        .upstream
        .github_release()
        .add_release(&repo(REPO), TAG, true);
    let signed = sign_manifest(&h).await;
    assert_eq!(signed.status, StatusCode::OK, "{}", signed.body);
    let published = publish(&h).await;
    assert_eq!(published.status, StatusCode::OK, "{}", published.body);

    let start = started_before(&h, "tag", "release_tag_created").await;
    assert_eq!(start["grant_id"], release.grant_id().as_str());
    assert_eq!(start["repository"], REPO);
    assert_eq!(start["tag"], TAG);
    assert_eq!(start["signed"], tagged.json()["object"]);
    let start = started_before(&h, "manifest", "release_manifest_signed").await;
    assert_eq!(
        start["signed"],
        hex::encode(Sha256::digest(manifest().as_bytes()))
    );
    let start = started_before(&h, "publish", "release_published").await;
    assert!(start.get("signed").is_none(), "{start}");
    audit::verify(&h.broker.state().pool).await.unwrap();
}

#[tokio::test]
async fn the_tag_is_not_created_when_its_start_cannot_be_recorded() {
    let h = harness(Shape::Everything).await;
    let _release = approved(&h).await;
    warden_broker::testkit::break_audit_log(&h.broker.state().pool).await;
    let response = tag(&h).await;
    warden_broker::testkit::repair_audit_log(&h.broker.state().pool).await;
    assert_says(&response, "GitHub was not changed, and the step is used");
    assert_eq!(github_writes(&h), [] as [String; 0]);
    assert!(
        h.upstream
            .github_release()
            .ref_target(&repo(REPO), TAG)
            .is_none()
    );
    // The step was claimed before, and stays used.
    let again = tag(&h).await;
    assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.body);
    assert_eq!(github_writes(&h), [] as [String; 0]);
}

#[tokio::test]
async fn the_manifest_is_not_attached_when_its_start_cannot_be_recorded() {
    let h = harness(Shape::Everything).await;
    let _release = approved(&h).await;
    let _draft = h
        .upstream
        .github_release()
        .add_release(&repo(REPO), TAG, true);
    warden_broker::testkit::break_audit_log(&h.broker.state().pool).await;
    let response = sign_manifest(&h).await;
    warden_broker::testkit::repair_audit_log(&h.broker.state().pool).await;
    assert_says(&response, "GitHub was not changed, and the step is used");
    assert_eq!(github_writes(&h), [] as [String; 0]);
}

#[tokio::test]
async fn the_draft_is_not_published_when_its_start_cannot_be_recorded() {
    let h = harness(Shape::PublishOnly).await;
    h.annotate(
        TAG,
        &signed_tag_object(&h.key, "git", TAG, HEAD, 1_794_000_000),
    );
    let _release = approved(&h).await;
    let _draft = h
        .upstream
        .github_release()
        .add_release(&repo(REPO), TAG, true);
    warden_broker::testkit::break_audit_log(&h.broker.state().pool).await;
    let response = publish(&h).await;
    warden_broker::testkit::repair_audit_log(&h.broker.state().pool).await;
    assert_says(&response, "GitHub was not changed, and the step is used");
    assert_eq!(github_writes(&h), [] as [String; 0]);
}

/// Run `call` with an audit log that breaks when the result of the step, the entry
/// `result` picks, is about to be written.
async fn without_result(
    h: &Harness,
    result: fn(&AuditEvent) -> bool,
    call: impl Future<Output = TestResponse>,
) -> TestResponse {
    let stall = h.broker.state().audit.stall_appends(result);
    let break_log = async {
        stall.until_holding(1).await;
        warden_broker::testkit::break_audit_log(&h.broker.state().pool).await;
        drop(stall);
    };
    let (response, ()) = tokio::join!(call, break_log);
    warden_broker::testkit::repair_audit_log(&h.broker.state().pool).await;
    response
}

/// The log refuses the result of a step that was done: the entry waits in the database, so
/// nothing is lost and the step ends as done.
#[tokio::test]
async fn a_result_that_waits_for_the_log_does_not_fail_the_step() {
    let h = harness(Shape::TagOnly).await;
    let _release = approved(&h).await;
    let tagged = without_result(
        &h,
        |event| matches!(event, AuditEvent::ReleaseTagCreated { .. }),
        tag(&h),
    )
    .await;
    assert_eq!(tagged.status, StatusCode::OK, "{}", tagged.body);
    h.broker.state().requests.flush_waiting_entries().await;
    assert_eq!(h.broker.audit_events("release_tag_created").await.len(), 1);
    assert_eq!(h.broker.audit_events("release_step_failed").await.len(), 0);
}

/// A step that was done, and whose result neither the database nor the log takes, says
/// both.
#[tokio::test]
async fn a_result_that_cannot_be_recorded_is_told_to_the_agent() {
    let h = quiet(harness(Shape::TagAndManifest)).await;
    execute(&h, KEEP_NO_ENTRY).await;
    execute(
        &h,
        "CREATE TRIGGER refuse BEFORE INSERT ON audit_entries FOR EACH ROW \
         WHEN (NEW.line LIKE '%\"release_tag_created\"%' \
               OR NEW.line LIKE '%\"release_manifest_signed\"%') \
         EXECUTE FUNCTION test_refuse()",
    )
    .await;
    let _release = approved(&h).await;
    let github = h.upstream.github_release();
    let _draft = github.add_release(&repo(REPO), TAG, true);
    let tagged = tag(&h).await;
    assert_says(&tagged, "the tag was created");
    assert_says(&tagged, "the step is used");
    assert!(github.ref_target(&repo(REPO), TAG).is_some());
    let signed = sign_manifest(&h).await;
    assert_says(&signed, "the manifest was signed and attached");
    assert_says(&signed, "the step is used");
}

/// A revocation while the start entry is being written stops the step: the tag
/// signed for it never reaches GitHub.
#[tokio::test]
async fn revoked_while_the_start_is_recorded_changes_nothing() {
    let h = harness(Shape::Everything).await;
    let release = approved(&h).await;
    let stall = h
        .broker
        .state()
        .audit
        .stall_appends(|event| matches!(event, AuditEvent::ReleaseStepStarted { .. }));
    let call = tag(&h);
    let revoke = async {
        stall.until_holding(1).await;
        h.broker
            .state()
            .requests
            .revoke_grant(release.grant_id(), "owner")
            .await
            .unwrap();
        drop(stall);
    };
    let (response, ()) = tokio::join!(call, revoke);
    assert_eq!(response.status, StatusCode::FORBIDDEN, "{}", response.body);
    assert_eq!(github_writes(&h), [] as [String; 0]);
    let failed = h.broker.audit_events("release_step_failed").await;
    assert_eq!(failed.len(), 1, "the start has an outcome");
    assert_eq!(failed[0]["step"], "tag");
}
