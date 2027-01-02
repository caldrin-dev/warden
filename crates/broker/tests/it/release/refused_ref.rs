//! A tag that cannot be put in place: refused before the owner is asked and before the
//! step is used when the broker can tell, and otherwise with what to do next.

use crate::common::quiet;
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::json;
use warden_broker::requests::RequestError;
use warden_broker::testkit::upstream::{Gate, Scripted};
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{TestBroker, TestResponse};
use warden_broker_proto::Window;
use warden_broker_proto::release::STEP_USED;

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
    let h = harness(Shape::Everything).await;
    for (name, (tag, held)) in ["cli", "server"].into_iter().zip(CLASHES) {
        // Each name clashes only with itself.
        let (tag, held) = (&*tag.replace("cli", name), held.replace("cli", name));
        h.upstream
            .github_release()
            .add_lightweight_tag(&repo(REPO), &held, PARENT);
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
    let h = quiet(harness(Shape::Everything)).await;
    for (name, (tag, held)) in ["cli", "server"].into_iter().zip(CLASHES) {
        // Each name clashes only with itself.
        let (tag, held) = (&*tag.replace("cli", name), held.replace("cli", name));
        let release = approved_at(&h, tag, HEAD).await;
        let github = h.upstream.github_release();
        github.add_lightweight_tag(&repo(REPO), &held, PARENT);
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
    let h = quiet(harness(Shape::Everything)).await;
    let github = h.upstream.github_release();
    for (earlier, (status, version)) in [(403, "1.2.3"), (404, "1.2.4"), (422, "1.2.5")]
        .into_iter()
        .enumerate()
    {
        let tag = &*format!("v{version}");
        let release = approved_at(&h, tag, SIDE).await;
        let repository = repo(REPO);
        github.answer_path_with(
            "/git/refs",
            Scripted::with_body(status, r#"{"message":"marker"}"#.to_owned()),
        );
        let refused = call(&h, "tag", tag).await;
        assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
        let tags_started = async || {
            let mut started = h.broker.audit_events("release_step_started").await;
            started.retain(|entry| entry["step"] == "tag");
            started
        };
        let started = tags_started().await;
        assert_eq!(started.len(), earlier + 1);
        let object = started[earlier]["signed"].as_str().unwrap().to_owned();
        assert_eq!(
            error(&refused),
            format!(
                "GitHub refused to put the signed tag in place, and the step is used; do not call \
                 again or ask for a new grant, which can end the same way. The signed tag is on \
                 GitHub as object {object}: ask the owner to put it in place as \"When GitHub \
                 refuses the tag\" in docs/github-app.md says, then go on with the steps left \
                 under this grant"
            )
        );
        let failed = h.broker.audit_events("release_step_failed").await;
        assert_eq!(failed.len(), earlier + 1);
        assert_eq!(failed[earlier]["reason"], error(&refused));
        assert!(tag_step_used(&h, &release).await);

        // The same call again: the same way out, and nothing asked of GitHub.
        let asked = github.record().len();
        let again = call(&h, "tag", tag).await;
        assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.body);
        assert_eq!(error(&again), error(&refused));
        assert_eq!(github.record().len(), asked);
        assert_eq!(tags_started().await.len(), earlier + 1);

        // The owner does as the message says, and the grant's other steps work.
        github.answer_normally();
        let raw = github.tag_object(&repository, &object).unwrap();
        assert_eq!(github.add_annotated_tag(&repository, tag, &raw), object);
        let draft = github.add_release(&repository, tag, true);
        let content = format!("{}  warden-{version}-linux-amd64.tar.gz\n", "0".repeat(64));
        let manifest = json!({
            "repository": REPO,
            "tag": tag,
            "name": format!("warden-{version}-SHA256SUMS"),
            "content_b64": STANDARD.encode(content.as_bytes()),
        });
        let signed = h
            .broker
            .api_post_json(&h.agent_key, "/v1/release/manifest", &manifest)
            .await;
        assert_eq!(signed.status, StatusCode::OK, "{}", signed.body);
        let published = call(&h, "publish", tag).await;
        assert_eq!(published.status, StatusCode::OK, "{}", published.body);
        assert!(!github.release(&repository, draft).unwrap().draft);
    }
}

/// A failure that may pass, such as a limit on calls or a token GitHub does not take, or
/// after which the ref may be there, does not say that GitHub refused.
#[tokio::test]
async fn a_ref_github_may_have_made_is_not_called_refused() {
    let answer = |status| Scripted::with_body(status, "{}".to_owned());
    let h = quiet(harness(Shape::Everything)).await;
    let github = h.upstream.github_release();
    let cases = [
        ("500", answer(500)),
        ("429", answer(429)),
        ("unreadable", answer(201)),
        ("401", answer(401)),
        ("retry later", answer(403).header("retry-after", "60")),
        (
            "no call left",
            answer(403).header("x-ratelimit-remaining", "0"),
        ),
    ];
    for (patch, (case, scripted)) in cases.into_iter().enumerate() {
        let tag = &*format!("v1.3.{patch}");
        approved_at(&h, tag, HEAD).await;
        github.answer_path_with("/git/refs", scripted);
        let failed = call(&h, "tag", tag).await;
        assert_eq!(failed.status, StatusCode::CONFLICT, "{}", failed.body);
        assert!(
            error(&failed).starts_with("GitHub could not complete the step"),
            "{case}: {}",
            failed.body
        );
        assert_eq!(error(&call(&h, "tag", tag).await), STEP_USED, "{case}");
        github.answer_normally();
    }
}

/// Someone else makes a tag of the same name between the checks and the ref: GitHub's
/// answer has the status of other refusals, and nobody is told to put a tag there.
#[tokio::test]
async fn a_tag_that_appeared_before_the_ref_is_not_called_refused() {
    let h = harness(Shape::Everything).await;
    let release = approved_at(&h, TAG, HEAD).await;
    let github = h.upstream.github_release();
    let gate = Gate::new();
    github.answer_path_with(
        "/git/refs",
        Scripted::with_body(422, "{}".to_owned()).held_by(&gate),
    );
    let other_tag = async {
        while !github
            .record()
            .iter()
            .any(|call| call.path_and_query.ends_with("/git/refs"))
        {
            tokio::task::yield_now().await;
        }
        github.add_lightweight_tag(&repo(REPO), TAG, PARENT);
        gate.open();
    };
    let both = async { tokio::join!(call(&h, "tag", TAG), other_tag).0 };
    let failed = within_hang("the tag step", both).await;
    assert_eq!(failed.status, StatusCode::CONFLICT, "{}", failed.body);
    assert_eq!(
        error(&failed),
        "a tag of this name appeared on GitHub before the signed one was in place, and the step \
         is used; do not call again, and do not delete or move that tag: ask the owner to find \
         out who made it"
    );
    assert!(tag_step_used(&h, &release).await);
}

/// So many tags below the name that the broker does not read their list still clash.
#[tokio::test]
async fn more_tags_below_a_name_than_the_broker_reads_clash_with_it() {
    let h = harness(Shape::Everything).await;
    let release = approved_at(&h, TAG, HEAD).await;
    h.upstream.github_release().answer_path_with(
        &format!("/git/matching-refs/tags/{TAG}/"),
        Scripted::with_body(200, vec![b' '; 1024 * 1024 + 1]),
    );
    let refused = call(&h, "tag", TAG).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert!(
        error(&refused).starts_with("git cannot hold this tag"),
        "{}",
        refused.body
    );
    assert!(!tag_step_used(&h, &release).await);
}

/// An answer that is too large stays so: neither the request nor the step invites a repeat.
#[tokio::test]
async fn an_answer_too_large_to_read_is_not_worth_another_try() {
    let h = harness(Shape::Everything).await;
    let release = approved_at(&h, TAG, HEAD).await;
    let too_large = || Scripted::with_body(200, vec![b' '; 1024 * 1024 + 1]);
    let github = h.upstream.github_release();
    github.answer_path_with(&format!("/git/ref/tags/{TAG}"), too_large());
    let refused = call(&h, "tag", TAG).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(
        error(&refused),
        "one of GitHub's answers for the checks before the step is larger than the broker reads; \
         nothing was used, and calling again gives the same answer: tell the owner"
    );
    assert!(!tag_step_used(&h, &release).await);

    github.answer_path_with(&format!("/git/commits/{SIDE}"), too_large());
    let request = TestBroker::release_request("Release", REPO, "v1.2.4", SIDE, Window::D1);
    let agent = "build-agent".parse().unwrap();
    match h.broker.state().requests.create(&agent, request).await {
        Err(RequestError::Rejected(message)) => assert_eq!(
            message,
            "one of GitHub's answers about this release, such as the commit or CHANGELOG.md, is \
             larger than the broker reads (1 MiB); asking again gives the same answer"
        ),
        other => panic!("expected a rejection, got {other:?}"),
    }
}

/// GitHub takes no asset name over 255 characters, which the owner's approval would not
/// change. The signature's name is the manifest's and `.sig`.
#[tokio::test]
async fn a_tag_too_long_for_the_names_of_the_manifest_is_refused() {
    let fits = 255 - "warden--SHA256SUMS.sig".len();
    let h = quiet(harness(Shape::Everything)).await;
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

    let h = quiet(harness(Shape::TagOnly)).await;
    let requests = &h.broker.state().requests;
    assert!(requests.create(&agent, request(245)).await.is_ok());
}
