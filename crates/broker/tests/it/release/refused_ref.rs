//! A tag that cannot be put in place: refused before the owner is asked and before the
//! step is used when the broker can tell, and otherwise with what to do next.

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::json;
use warden_broker::requests::RequestError;
use warden_broker::testkit::upstream::Scripted;
use warden_broker::testkit::{TestBroker, TestResponse};
use warden_broker_proto::Window;

use super::{HEAD, Harness, PARENT, REPO, SIDE, Shape, TAG, approved_at, harness, repo};

/// A tag, and one that git cannot hold beside it: above it, then below it.
const CLASHES: [(&str, &str); 2] = [("cli/v1", "cli"), ("cli", "cli/v1")];

async fn call(h: &Harness, step: &str, tag: &str) -> TestResponse {
    let body = json!({"repository": REPO, "tag": tag});
    let path = format!("/v1/release/{step}");
    h.broker.api_post_json(&h.agent_key, &path, &body).await
}

fn error(response: &TestResponse) -> String {
    response.json()["error"].as_str().unwrap().to_owned()
}

async fn tag_step_used(h: &Harness, release: &warden_broker::requests::ActiveRelease) -> bool {
    h.broker
        .state()
        .requests
        .step_claimed(release, warden_broker::requests::ReleaseStep::Tag)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_tag_git_cannot_hold_is_refused_before_the_owner_is_asked() {
    for (tag, held) in CLASHES {
        let h = harness(Shape::Everything).await;
        h.upstream
            .github_release()
            .add_lightweight_tag(&repo(REPO), held, PARENT);
        let request = TestBroker::release_request("Release", REPO, tag, HEAD, Window::D1);
        let agent = "build-agent".parse().unwrap();
        match h.broker.state().requests.create(&agent, request).await {
            Err(RequestError::Rejected(message)) => {
                assert!(message.starts_with("git cannot hold this tag"), "{message}");
            }
            other => panic!("{tag}: expected a rejection, got {other:?}"),
        }
    }
}

/// The other tag appeared after the approval: the step is still there once it is gone.
#[tokio::test]
async fn a_tag_git_can_no_longer_hold_does_not_use_the_step() {
    for (tag, held) in CLASHES {
        let h = harness(Shape::Everything).await;
        let release = approved_at(&h, tag, HEAD).await;
        let github = h.upstream.github_release();
        github.add_lightweight_tag(&repo(REPO), held, PARENT);
        let refused = call(&h, "tag", tag).await;
        assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
        assert!(
            error(&refused).starts_with("git cannot hold this tag"),
            "{}",
            refused.body
        );
        assert!(!tag_step_used(&h, &release).await, "{tag}");
        let wrote = github.record().iter().any(|call| {
            call.path_and_query.ends_with("/git/tags") || call.path_and_query.ends_with("/git/refs")
        });
        assert!(!wrote, "{tag}");
    }
}

/// GitHub refuses a ref for a reason that stays, such as workflow files the App may not
/// write. The message leads to the end of the release without another approval.
#[tokio::test]
async fn a_ref_github_refuses_is_recovered_with_the_signed_tag() {
    for status in [403, 404, 422] {
        let h = harness(Shape::Everything).await;
        let release = approved_at(&h, TAG, SIDE).await;
        let github = h.upstream.github_release();
        let repository = repo(REPO);
        github.answer_path_with(
            "/git/refs",
            Scripted::with_body(status, r#"{"message":"marker"}"#.to_owned()),
        );
        let refused = call(&h, "tag", TAG).await;
        assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
        let started = h.broker.audit_events("release_step_started").await;
        let object = started[0]["signed"].as_str().unwrap().to_owned();
        assert_eq!(
            error(&refused),
            format!(
                "GitHub refused to put the signed tag in place, and the step is used; do not call \
                 again or ask for a new grant, which can end the same way. The signed tag is on \
                 GitHub as object {object}: ask the owner to create refs/tags/{TAG} at it, then go \
                 on with the steps left under this grant"
            )
        );
        let failed = h.broker.audit_events("release_step_failed").await;
        assert_eq!(failed[0]["reason"], error(&refused));
        assert!(tag_step_used(&h, &release).await);

        // The owner does as the message says, and the grant's other steps work.
        github.answer_normally();
        let raw = github.tag_object(&repository, &object).unwrap();
        assert_eq!(github.add_annotated_tag(&repository, TAG, &raw), object);
        let draft = github.add_release(&repository, TAG, true);
        let content = format!("{}  warden-1.2.3-linux-amd64.tar.gz\n", "0".repeat(64));
        let manifest = json!({
            "repository": REPO,
            "tag": TAG,
            "name": "warden-1.2.3-SHA256SUMS",
            "content_b64": STANDARD.encode(content.as_bytes()),
        });
        let signed = h
            .broker
            .api_post_json(&h.agent_key, "/v1/release/manifest", &manifest)
            .await;
        assert_eq!(signed.status, StatusCode::OK, "{}", signed.body);
        let published = call(&h, "publish", TAG).await;
        assert_eq!(published.status, StatusCode::OK, "{}", published.body);
        assert!(!github.release(&repository, draft).unwrap().draft);
    }
}

/// A failure that may pass, or after which the ref may be there, does not say that GitHub
/// refused.
#[tokio::test]
async fn a_ref_github_may_have_made_is_not_called_refused() {
    for (status, body) in [(500, "{}"), (429, "{}"), (201, "{}")] {
        let h = harness(Shape::Everything).await;
        approved_at(&h, TAG, HEAD).await;
        h.upstream
            .github_release()
            .answer_path_with("/git/refs", Scripted::with_body(status, body.to_owned()));
        let failed = call(&h, "tag", TAG).await;
        assert_eq!(failed.status, StatusCode::CONFLICT, "{}", failed.body);
        assert!(
            error(&failed).starts_with("GitHub could not complete the step"),
            "{status}: {}",
            failed.body
        );
    }
}

/// GitHub takes no asset name over 255 characters, which the owner's approval would not
/// change. The signature's name is the manifest's and `.sig`.
#[tokio::test]
async fn a_tag_too_long_for_the_names_of_the_manifest_is_refused() {
    let fits = 255 - "warden--SHA256SUMS.sig".len();
    let h = harness(Shape::Everything).await;
    let agent = "build-agent".parse().unwrap();
    let requests = &h.broker.state().requests;
    let request = |length: usize| {
        TestBroker::release_request("Release", REPO, &"a".repeat(length), HEAD, Window::D1)
    };
    match requests.create(&agent, request(fits + 1)).await {
        Err(RequestError::Rejected(message)) => {
            assert!(message.contains("choose a shorter tag"), "{message}");
        }
        other => panic!("expected a rejection, got {other:?}"),
    }
    assert!(requests.create(&agent, request(fits)).await.is_ok());

    let h = harness(Shape::TagOnly).await;
    let requests = &h.broker.state().requests;
    assert!(requests.create(&agent, request(245)).await.is_ok());
}
