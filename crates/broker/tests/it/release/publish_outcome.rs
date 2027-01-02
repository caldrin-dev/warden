//! What a step does when GitHub's answer does not say whether it acted, and one step
//! of a grant at a time.

use crate::common::quiet;
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use futures_util::future::join_all;
use serde_json::{Value, json};
use std::time::Duration;
use warden_broker::audit::{AppendStall, AuditEvent};
use warden_broker::github_app::StepLimits;
use warden_broker::requests::revocation::unwritten_entries;
use warden_broker::testkit::TestResponse;
use warden_broker::testkit::github_release::signed_tag_object;
use warden_broker::testkit::upstream::{Gate, Scripted};
use warden_broker::testkit::wait::{HANG, pass, within_hang};
use warden_broker_proto::release::STEP_USED;

use super::{HEAD, Harness, REPO, Shape, TAG, approved, harness, harness_with, repo};

pub(super) const UNCONFIRMED: &str = "release_publish_unconfirmed";

pub(super) async fn step(h: &Harness, name: &str) -> TestResponse {
    step_of(h, name, TAG).await
}

async fn step_of(h: &Harness, name: &str, tag: &str) -> TestResponse {
    let content = format!("{}  warden-1.2.3.tar.gz\n", "0".repeat(64));
    let mut body = json!({"repository": REPO, "tag": tag});
    if name == "manifest" {
        body["name"] = "warden-1.2.3-SHA256SUMS".into();
        body["content_b64"] = STANDARD.encode(content.as_bytes()).into();
    }
    h.broker
        .api_post_json(&h.agent_key, &format!("/v1/release/{name}"), &body)
        .await
}

/// The answer of `step`, whose entry `stall` holds. Once it does, the 2 s for which a step
/// waits for the log pass at once.
pub(super) async fn outlast<T>(stall: &AppendStall, step: impl Future<Output = T>) -> T {
    let passing = async {
        stall.until_holding(1).await;
        pass(Duration::from_secs(2)).await;
    };
    within_hang("the answer", async { tokio::join!(step, passing).0 }).await
}

pub(super) fn error(response: &TestResponse) -> String {
    response.json()["error"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// A publish-only release of a tag already in place, with its draft.
pub(super) async fn ready(h: &Harness) -> u64 {
    ready_tag(h, TAG).await
}

async fn ready_tag(h: &Harness, tag: &str) -> u64 {
    h.annotate(
        tag,
        &signed_tag_object(&h.key, "git", tag, HEAD, 1_794_000_000),
    );
    let _release = super::approved_tag(h, tag).await;
    h.upstream
        .github_release()
        .add_release(&repo(REPO), tag, true)
}

pub(super) async fn recorded(h: &Harness, event: &str) -> usize {
    h.broker.audit_events(event).await.len()
}

/// Make the database keep no entry that waits for the log, whatever it is. The broker then
/// writes the outcome of a step to the log itself.
pub(super) const KEEP_NO_ENTRY: &str = "CREATE TRIGGER refuse BEFORE INSERT ON unwritten_audit \
     FOR EACH ROW EXECUTE FUNCTION test_refuse()";

pub(super) async fn execute(h: &Harness, sql: &'static str) {
    sqlx::query(sql)
        .execute(&h.broker.state().pool)
        .await
        .unwrap();
}

/// The next notice to the owner whose title contains `title`.
pub(super) async fn notice(h: &Harness, title: &str) -> String {
    within_hang("the owner's notice", async {
        loop {
            let bell = h.broker.capture.next().await;
            if bell.title.contains(title) {
                break bell.message;
            }
        }
    })
    .await
}

async fn is_active(h: &Harness) -> bool {
    is_active_for(h, TAG).await
}

async fn is_active_for(h: &Harness, tag: &str) -> bool {
    h.broker
        .state()
        .requests
        .active_release(
            &"build-agent".parse().unwrap(),
            &repo(REPO),
            &tag.to_owned().try_into().unwrap(),
        )
        .await
        .unwrap()
        .is_some()
}

/// The publish names the approved tag, so a tag name changed after the checks does not
/// go out. It names no commit, which GitHub can refuse to the release App.
#[tokio::test]
async fn a_draft_renamed_before_the_publish_goes_out_under_the_approved_tag() {
    let h = harness(Shape::PublishOnly).await;
    let draft = ready(&h).await;
    let github = h.upstream.github_release();
    github.rename_tag_before_publish(&repo(REPO), draft, "v9.9.9");
    let response = step(&h, "publish").await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    assert_eq!(
        github.release_tag_name(&repo(REPO), draft).as_deref(),
        Some(TAG)
    );
    let sent = github
        .record()
        .into_iter()
        .find(|call| call.method == "PATCH")
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&sent.body).unwrap(),
        json!({"draft": false, "tag_name": TAG})
    );
}

/// A release that is public under another tag name all the same is recorded, and the
/// owner is told.
#[tokio::test]
async fn a_release_published_under_another_tag_name_is_recorded_and_refused() {
    let h = harness(Shape::PublishOnly).await;
    let draft = ready(&h).await;
    h.upstream.github_release().answer_next_publish_with(
        &repo(REPO),
        Scripted::with_body(
            200,
            json!({"id": draft, "tag_name": "v9.9.9", "draft": false, "assets": []}).to_string(),
        ),
    );
    let response = step(&h, "publish").await;
    assert_eq!(response.status, StatusCode::CONFLICT, "{}", response.body);
    assert_eq!(recorded(&h, "release_published").await, 1);
    let changed = h.broker.audit_events("release_published_changed").await;
    assert_eq!(changed[0]["reason"], "its tag name is not the one approved");
    assert!(
        notice(&h, "published unlike it was checked")
            .await
            .contains("its tag name is not the one approved")
    );
}

/// GitHub published, but its answer says nothing usable: the release is read again and
/// takes the normal path.
#[tokio::test]
async fn a_publish_whose_answer_is_lost_is_found_and_recorded() {
    // Share the broker, but give every answer its own tag, grant and draft.
    let h = quiet(harness(Shape::PublishOnly)).await;
    let github = h.upstream.github_release();
    for (before, answer) in [
        (0, Scripted::with_body(200, "{").cut()),
        (1, Scripted::status(502)),
        (2, Scripted::with_body(200, "not JSON")),
        (3, Scripted::with_body(200, vec![b' '; 1024 * 1024 + 1])),
    ] {
        let tag = format!("v1.2.{before}");
        let draft = ready_tag(&h, &tag).await;
        assert!(is_active_for(&h, &tag).await);
        github.answer_next_publish_with(&repo(REPO), answer);
        // The first read fails too.
        github.fail_release_reads(&repo(REPO), 1);
        let response = step_of(&h, "publish", &tag).await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.body);
        assert!(!github.release(&repo(REPO), draft).unwrap().draft);
        let published = h.broker.audit_events("release_published").await;
        assert_eq!(published.len(), before + 1);
        assert_eq!(published[before]["tag"], tag.as_str());
        assert_eq!(recorded(&h, UNCONFIRMED).await, 0);
        let is_active = is_active_for(&h, &tag).await;
        assert!(!is_active, "the last step ended the grant");
    }
}

/// The comparison runs for a release found that way too.
#[tokio::test]
async fn a_lost_answer_does_not_skip_the_comparison() {
    let h = harness(Shape::PublishOnly).await;
    let _draft = ready(&h).await;
    let github = h.upstream.github_release();
    github.move_tag_before_publish(&repo(REPO), TAG, super::PARENT);
    github.answer_next_publish_with(&repo(REPO), Scripted::status(502));
    let response = step(&h, "publish").await;
    assert_eq!(response.status, StatusCode::CONFLICT, "{}", response.body);
    let changed = h.broker.audit_events("release_published_changed").await;
    assert_eq!(changed[0]["reason"], "its tag is not the one checked");
}

#[tokio::test]
async fn a_publish_that_cannot_be_read_back_is_recorded_and_the_owner_told() {
    let h = harness(Shape::PublishOnly).await;
    let _draft = ready(&h).await;
    let github = h.upstream.github_release();
    github.answer_next_publish_with(&repo(REPO), Scripted::status(502));
    github.fail_release_reads(&repo(REPO), u32::MAX);
    let response = step(&h, "publish").await;
    assert_eq!(response.status, StatusCode::CONFLICT, "{}", response.body);
    let said = error(&response);
    assert!(
        said.contains("may have been published") && said.contains("do not call again"),
        "{said}"
    );
    assert_eq!(recorded(&h, UNCONFIRMED).await, 1);
    assert_eq!(recorded(&h, "release_published").await, 0);
    let message = notice(&h, "may have been published").await;
    assert!(message.contains("Check the release on GitHub"), "{message}");
}

/// A draft GitHub refused to publish, and one it still shows as a draft after every
/// read, were not published: no notice, and the agent learns that the step is used.
#[tokio::test]
async fn a_release_that_is_still_a_draft_was_not_published() {
    // Share the broker, but give every status its own tag, grant and draft.
    let h = quiet(harness(Shape::PublishOnly)).await;
    let github = h.upstream.github_release();
    // Only the first four are GitHub's decision not to publish.
    let cases = [
        (401, 1),
        (403, 1),
        (422, 1),
        (429, 1),
        (404, 5),
        (408, 5),
        (409, 5),
        (500, 5),
    ];
    let tags = cases.map(|(status, _)| format!("v1.2.{status}"));
    let mut drafts = Vec::new();
    // No more at once than an agent may have waiting.
    for tags in tags.chunks(4) {
        drafts.extend(join_all(tags.iter().map(|tag| ready_tag(&h, tag))).await);
    }
    for (((status, reads), tag), draft) in cases.into_iter().zip(&tags).zip(drafts) {
        let body = json!({"repository": REPO, "tag": tag});
        let publish = || {
            h.broker
                .api_post_json(&h.agent_key, "/v1/release/publish", &body)
        };
        github.refuse_next_publish_with(&repo(REPO), Scripted::status(status));
        let response = publish().await;
        assert_eq!(response.status, StatusCode::CONFLICT, "{}", response.body);
        let said = error(&response);
        assert!(
            said.contains("still a draft") && said.contains("ask the owner"),
            "{said}"
        );
        assert!(github.release(&repo(REPO), draft).unwrap().draft);
        let path = format!("/releases/{draft}");
        let read = github
            .record()
            .iter()
            .filter(|call| call.method == "GET" && call.path_and_query.ends_with(&path))
            .count();
        assert_eq!(read, reads, "{status}");
        let again = publish().await;
        assert_eq!(again.status, StatusCode::CONFLICT);
        assert_eq!(error(&again), STEP_USED);
    }
    // Of none of them, as the log only grows.
    for kind in [UNCONFIRMED, "release_published"] {
        let entries = h.broker.audit_events(kind).await;
        assert!(entries.is_empty(), "{entries:?}");
    }
}

fn limits(before_claim: Duration, after_claim: Duration) -> StepLimits {
    StepLimits {
        before_claim,
        after_claim,
        publish: after_claim,
    }
}

/// The calls that changed the repository.
fn writes(h: &Harness) -> usize {
    h.upstream
        .github_release()
        .record()
        .iter()
        .filter(|call| call.method != "GET" && !call.path_and_query.starts_with("/app/"))
        .count()
}

/// A step that could not start in time is not used. Its caller may be gone.
#[tokio::test]
async fn a_step_that_starts_too_late_is_not_used() {
    let long = Duration::from_secs(60);
    let h = harness_with(Shape::TagAndManifest, |api| {
        api.with_step_limits(limits(Duration::ZERO, long))
    })
    .await;
    let _release = approved(&h).await;
    for name in ["tag", "manifest"] {
        for _ in 0..2 {
            let late = step(&h, name).await;
            assert_eq!(late.status, StatusCode::SERVICE_UNAVAILABLE);
            // The time may have gone to reading the keys, so GitHub is not blamed alone.
            assert!(
                error(&late).contains("the time ran out")
                    && error(&late).contains("nothing was used"),
                "{}",
                late.body
            );
        }
    }
    assert_eq!(writes(&h), 0);
    assert_eq!(recorded(&h, "release_step_failed").await, 0);
}

/// A step whose time is over sends GitHub nothing more, and says that it is used.
#[tokio::test]
async fn a_step_out_of_time_ends_with_its_outcome() {
    let long = Duration::from_secs(60);
    let h = harness_with(Shape::TagAndManifest, |api| {
        api.with_step_limits(limits(long, Duration::ZERO))
    })
    .await;
    let _release = approved(&h).await;
    let _draft = h
        .upstream
        .github_release()
        .add_release(&repo(REPO), TAG, true);
    for name in ["tag", "manifest"] {
        let ended = step(&h, name).await;
        assert_eq!(ended.status, StatusCode::CONFLICT, "{}", ended.body);
        assert!(error(&ended).contains("the step is used"), "{}", ended.body);
    }
    assert_eq!(writes(&h), 0);
    assert_eq!(recorded(&h, "release_step_failed").await, 2);
}

/// A publish whose time is over before it is sent did nothing: nobody is told that the
/// release may be public.
#[tokio::test]
async fn a_publish_that_was_never_sent_is_not_reported_as_maybe_public() {
    let h = harness_with(Shape::PublishOnly, |api| {
        api.with_step_limits(limits(Duration::from_secs(60), Duration::ZERO))
    })
    .await;
    let _draft = ready(&h).await;
    let response = step(&h, "publish").await;
    assert_eq!(response.status, StatusCode::CONFLICT, "{}", response.body);
    let said = error(&response);
    assert!(
        said.contains("GitHub was not changed") && said.contains("the step is used"),
        "{said}"
    );
    assert_eq!(writes(&h), 0);
    assert_eq!(recorded(&h, UNCONFIRMED).await, 0);
    let failed = h.broker.audit_events("release_step_failed").await;
    assert_eq!(failed.len(), 1, "{failed:?}");
    assert_eq!(failed[0]["reason"], said.as_str());
}

/// Longest the publishes that GitHub holds here may take. It passes at once, and is shorter
/// than what else ends a call to GitHub.
const PUBLISH_LIMIT: Duration = Duration::from_secs(5);

/// The answer to a publish that GitHub holds past [`PUBLISH_LIMIT`], which passes once GitHub
/// has the call.
async fn publish_held_past_its_limit(h: &Harness) -> TestResponse {
    let passing = async {
        while writes(h) == 0 {
            tokio::task::yield_now().await;
        }
        pass(PUBLISH_LIMIT).await;
    };
    within_hang("the publish", async {
        tokio::join!(step(h, "publish"), passing).0
    })
    .await
}

/// GitHub holds the publish for longer than the step may take: the call still ends, as
/// one whose outcome is unknown.
#[tokio::test]
async fn a_publish_out_of_time_may_have_been_published() {
    let h = harness_with(Shape::PublishOnly, |api| {
        api.with_step_limits(limits(Duration::from_secs(60), PUBLISH_LIMIT))
    })
    .await;
    let _draft = ready(&h).await;
    let gate = Gate::new();
    h.upstream
        .github_release()
        .answer_next_publish_with(&repo(REPO), Scripted::status(200).held_by(&gate));
    let response = publish_held_past_its_limit(&h).await;
    assert_eq!(response.status, StatusCode::CONFLICT, "{}", response.body);
    assert!(
        error(&response).contains("may have been published"),
        "{}",
        response.body
    );
    assert_eq!(recorded(&h, UNCONFIRMED).await, 1);
    gate.open();
}

/// The audit log takes no entry about the outcome: the owner is told and the agent
/// answered all the same, and the entry is written once the log takes it.
#[tokio::test]
async fn a_stalled_log_holds_back_neither_the_notice_nor_the_answer() {
    let h = harness(Shape::PublishOnly).await;
    let _draft = ready(&h).await;
    let github = h.upstream.github_release();
    github.answer_next_publish_with(&repo(REPO), Scripted::status(502));
    github.fail_release_reads(&repo(REPO), u32::MAX);
    let requests = &h.broker.state().requests;
    let stall = h
        .broker
        .state()
        .audit
        .stall_appends(|event| matches!(event, AuditEvent::ReleasePublishUnconfirmed { .. }));
    let response = outlast(&stall, step(&h, "publish")).await;
    assert!(
        error(&response).contains("may have been published"),
        "{}",
        response.body
    );
    let _message = notice(&h, "may have been published").await;
    assert_eq!(recorded(&h, UNCONFIRMED).await, 0);
    let waiting = unwritten_entries(&h.broker.state().pool).await.unwrap();
    assert!(
        waiting
            .iter()
            .any(|event| matches!(event, AuditEvent::ReleasePublishUnconfirmed { .. })),
        "{waiting:?}"
    );
    settled(&h, stall).await;
    assert_eq!(requests.unwritten_entry_count().await.unwrap(), 0);
    assert_eq!(recorded(&h, UNCONFIRMED).await, 1);
}

/// Let the log take what `stall` holds, and wait until every entry is written.
async fn settled(h: &Harness, stall: AppendStall) {
    drop(stall);
    let deadline = tokio::time::Instant::now() + HANG;
    let finished = h.broker.state().requests.finish_at_shutdown(deadline);
    within_hang("the entries", finished).await;
}

/// A step that was done ends as done when the log does not take its entry in time: the
/// entry is safe in the database, and reaches the log once.
#[tokio::test]
async fn a_stalled_log_does_not_fail_a_step_that_was_done() {
    // Share the broker, but give every step its own tag, grant and draft.
    let h = harness(Shape::TagOnly).await;
    for (shape, name, tag, done) in [
        (Shape::TagOnly, "tag", "v1.2.4", "release_tag_created"),
        (
            Shape::TagAndManifest,
            "manifest",
            TAG,
            "release_manifest_signed",
        ),
        (Shape::PublishOnly, "publish", "v1.2.5", "release_published"),
    ] {
        h.reshape(shape);
        if name == "publish" {
            let _draft = ready_tag(&h, tag).await;
        } else {
            let _release = super::approved_tag(&h, tag).await;
            let _draft = h
                .upstream
                .github_release()
                .add_release(&repo(REPO), tag, true);
        }
        let stall = h.broker.state().audit.stall_appends(|event| {
            matches!(
                event,
                AuditEvent::ReleaseTagCreated { .. }
                    | AuditEvent::ReleaseManifestSigned { .. }
                    | AuditEvent::ReleasePublished { .. }
            )
        });
        let response = outlast(&stall, step_of(&h, name, tag)).await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.body);
        assert_eq!(recorded(&h, done).await, 0);
        settled(&h, stall).await;
        assert_eq!(recorded(&h, done).await, 1);
        assert_eq!(recorded(&h, "release_step_failed").await, 0);
    }
}

/// Nor does it hold back the comparison of a release that is public.
#[tokio::test]
async fn a_stalled_log_does_not_hold_back_the_comparison() {
    let h = harness(Shape::PublishOnly).await;
    let _draft = ready(&h).await;
    h.upstream
        .github_release()
        .move_tag_before_publish(&repo(REPO), TAG, super::PARENT);
    let stall = h
        .broker
        .state()
        .audit
        .stall_appends(|event| matches!(event, AuditEvent::ReleasePublished { .. }));
    let response = outlast(&stall, step(&h, "publish")).await;
    assert!(
        error(&response).contains("the release was published, but its files or tag changed"),
        "{}",
        response.body
    );
    let _message = notice(&h, "published unlike it was checked").await;
    settled(&h, stall).await;
    assert_eq!(recorded(&h, "release_published").await, 1);
}

/// A publish that GitHub does not answer leaves time to read the release again. GitHub
/// does not do this one, so that the result is the same however late the call arrives.
#[tokio::test]
async fn a_publish_without_an_answer_leaves_time_to_read_the_release() {
    let long = Duration::from_secs(20);
    let h = harness_with(Shape::PublishOnly, |api| {
        api.with_step_limits(StepLimits {
            publish: PUBLISH_LIMIT,
            ..limits(long, long)
        })
    })
    .await;
    let _draft = ready(&h).await;
    let gate = Gate::new();
    h.upstream
        .github_release()
        .refuse_next_publish_with(&repo(REPO), Scripted::status(502).held_by(&gate));
    let response = publish_held_past_its_limit(&h).await;
    assert_eq!(response.status, StatusCode::CONFLICT, "{}", response.body);
    assert!(
        error(&response).contains("still a draft"),
        "{}",
        response.body
    );
    assert_eq!(recorded(&h, UNCONFIRMED).await, 0);
    gate.open();
}

/// The outcome of a used step is written whatever the agent did before, and a refused
/// repeat is not a second outcome.
#[tokio::test]
async fn the_outcome_of_a_used_step_is_not_throttled() {
    let h = quiet(harness(Shape::PublishOnly)).await;
    let _draft = ready(&h).await;
    let other = json!({"repository": "example-owner/other", "tag": TAG});
    while recorded(&h, "release_refused").await < 30 {
        let refused = h
            .broker
            .api_post_json(&h.agent_key, "/v1/release/publish", &other)
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    }
    h.upstream
        .github_release()
        .refuse_next_publish_with(&repo(REPO), Scripted::status(422));
    let response = step(&h, "publish").await;
    assert_eq!(response.status, StatusCode::CONFLICT, "{}", response.body);
    assert_eq!(error(&step(&h, "publish").await), STEP_USED);
    let failed = h.broker.audit_events("release_step_failed").await;
    assert_eq!(failed.len(), 1, "{failed:?}");
    assert_eq!(failed[0]["step"], "publish");
    assert_eq!(failed[0]["repository"], REPO);
    assert_eq!(failed[0]["tag"], TAG);
    assert_eq!(failed[0]["reason"], error(&response).as_str());
    assert_eq!(recorded(&h, "release_refused").await, 30);
}

/// While one step runs, another is refused with nothing used, so the end of one never
/// ends the grant under the other.
#[tokio::test]
async fn the_steps_of_a_grant_run_one_at_a_time() {
    let h = harness(Shape::TagAndManifest).await;
    let _release = approved(&h).await;
    let github = h.upstream.github_release();
    let _draft = github.add_release(&repo(REPO), TAG, true);
    let gate = Gate::new();
    github.answer_path_with(
        "/git/refs",
        Scripted::with_body(500, "{}".to_owned()).held_by(&gate),
    );
    let meanwhile = async {
        while !github
            .record()
            .iter()
            .any(|call| call.path_and_query.ends_with("/git/refs"))
        {
            tokio::task::yield_now().await;
        }
        for name in ["manifest", "tag"] {
            let refused = step(&h, name).await;
            assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
            assert!(
                error(&refused).contains("another call for this release is still running")
                    && error(&refused).contains("check the release on GitHub"),
                "{}",
                refused.body
            );
        }
        assert!(is_active(&h).await);
        gate.open();
    };
    let (tag, ()) = within_hang("the tag step", async {
        tokio::join!(step(&h, "tag"), meanwhile)
    })
    .await;
    assert_eq!(tag.status, StatusCode::CONFLICT, "{}", tag.body);
    assert!(error(&tag).contains("the step is used"), "{}", tag.body);
    github.answer_normally();
    assert!(is_active(&h).await, "the manifest is still to sign");
    let manifest = step(&h, "manifest").await;
    assert_eq!(manifest.status, StatusCode::OK, "{}", manifest.body);
    assert!(!is_active(&h).await, "every step is used");
}
