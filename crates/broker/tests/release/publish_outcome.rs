//! What a step does when GitHub's answer does not say whether it acted, and one step
//! of a grant at a time.

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use warden_broker::testkit::TestResponse;
use warden_broker::testkit::github_release::signed_tag_object;
use warden_broker::testkit::upstream::{Gate, Scripted};
use warden_broker::testkit::wait::within_hang;
use warden_broker_proto::release::STEP_USED;

use super::{HEAD, Harness, REPO, Shape, TAG, approved, harness, repo};

const UNCONFIRMED: &str = "release_publish_unconfirmed";

async fn step(h: &Harness, name: &str) -> TestResponse {
    let content = format!("{}  warden-1.2.3.tar.gz\n", "0".repeat(64));
    let mut body = json!({"repository": REPO, "tag": TAG});
    if name == "manifest" {
        body["name"] = "warden-1.2.3-SHA256SUMS".into();
        body["content_b64"] = STANDARD.encode(content.as_bytes()).into();
    }
    h.broker
        .api_post_json(&h.agent_key, &format!("/v1/release/{name}"), &body)
        .await
}

fn error(response: &TestResponse) -> String {
    response.json()["error"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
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

fn recorded(h: &Harness, event: &str) -> usize {
    h.broker.audit_events(event).len()
}

/// The next notice to the owner whose title contains `title`.
async fn notice(h: &Harness, title: &str) -> String {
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
    h.broker
        .state()
        .requests
        .active_release(
            &"build-agent".parse().unwrap(),
            &repo(REPO),
            &TAG.to_owned().try_into().unwrap(),
        )
        .await
        .unwrap()
        .is_some()
}

/// The publish names the approved tag and commit, so a tag name changed after the
/// checks does not go out.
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
        json!({"draft": false, "tag_name": TAG, "target_commitish": HEAD})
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
    assert_eq!(recorded(&h, "release_published"), 1);
    let changed = h.broker.audit_events("release_published_changed");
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
    for answer in [
        Scripted::with_body(200, "{").cut(),
        Scripted::status(502),
        Scripted::with_body(200, "not JSON"),
        Scripted::with_body(200, vec![b' '; 1024 * 1024 + 1]),
    ] {
        let h = harness(Shape::PublishOnly).await;
        let draft = ready(&h).await;
        let github = h.upstream.github_release();
        github.answer_next_publish_with(&repo(REPO), answer);
        // The first read fails too.
        github.fail_release_reads(&repo(REPO), 1);
        let response = step(&h, "publish").await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.body);
        assert!(!github.release(&repo(REPO), draft).unwrap().draft);
        assert_eq!(recorded(&h, "release_published"), 1);
        assert_eq!(recorded(&h, UNCONFIRMED), 0);
        assert!(!is_active(&h).await, "the last step ended the grant");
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
    let changed = h.broker.audit_events("release_published_changed");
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
    assert_eq!(recorded(&h, UNCONFIRMED), 1);
    assert_eq!(recorded(&h, "release_published"), 0);
    let message = notice(&h, "may have been published").await;
    assert!(message.contains("Check the release on GitHub"), "{message}");
}

/// A draft GitHub refused to publish, and one it still shows as a draft after every
/// read, were not published: no notice, and the agent learns that the step is used.
#[tokio::test]
async fn a_release_that_is_still_a_draft_was_not_published() {
    for (status, reads) in [(422, 1), (500, 5)] {
        let h = harness(Shape::PublishOnly).await;
        let draft = ready(&h).await;
        let github = h.upstream.github_release();
        github.refuse_next_publish_with(&repo(REPO), Scripted::status(status));
        let response = step(&h, "publish").await;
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
        assert_eq!(recorded(&h, UNCONFIRMED), 0);
        assert_eq!(recorded(&h, "release_published"), 0);
        let again = step(&h, "publish").await;
        assert_eq!(again.status, StatusCode::CONFLICT);
        assert_eq!(error(&again), STEP_USED);
    }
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
                error(&refused).contains("another call for this release is still running"),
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
