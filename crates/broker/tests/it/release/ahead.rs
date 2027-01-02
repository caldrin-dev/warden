//! Checking ahead for a release whose grant has steps left, and none.

use axum::http::StatusCode;
use serde_json::json;
use warden_broker::requests::Clock as _;
use warden_broker::requests::ReleaseStep;
use warden_broker_proto::Window;
use warden_broker_proto::permissions::Answer;

use super::*;
use crate::common::ahead::{PATH, answer, need};
use crate::common::automatic::{AGENT, Credential as _, create, enable};

const DAY: i64 = 86_400;

async fn check(h: &Harness, key: &String) -> Answer {
    check_tag(h, key, TAG).await
}

async fn check_tag(h: &Harness, key: &String, tag: &str) -> Answer {
    let mut access = serde_json::to_value(&asked("Release").access).unwrap();
    access["tag"] = json!(tag);
    answer(&key.post(&h.broker, PATH, &need(&access, DAY)).await)
}

async fn claim(h: &Harness, release: &warden_broker::requests::ActiveRelease, step: ReleaseStep) {
    let now = h.broker.clock.now();
    let requests = &h.broker.state().requests;
    assert!(requests.claim_step(release, step, now).await.unwrap());
}

#[tokio::test]
async fn a_release_is_allowed_while_an_approved_step_is_left() {
    let h = harness(Shape::Everything).await;
    for (shape, tag, steps) in [
        (Shape::TagOnly, TAG, &[ReleaseStep::Tag][..]),
        (
            Shape::TagAndManifest,
            "v1.2.4",
            &[ReleaseStep::Tag, ReleaseStep::Manifest],
        ),
        (
            Shape::PublishOnly,
            "v1.2.5",
            &[ReleaseStep::Tag, ReleaseStep::Publish],
        ),
    ] {
        let signing = shape.signing_with(h.key.clone());
        h.broker.backend.replace_release_keys(signing);
        let release = approved_tag(&h, tag).await;
        for step in steps {
            let answer = check_tag(&h, &h.agent_key, tag).await;
            assert!(matches!(answer, Answer::Allowed { .. }), "{step:?}");
            claim(&h, &release, *step).await;
        }
        assert_eq!(
            check_tag(&h, &h.agent_key, tag).await,
            Answer::NeedsApproval,
            "{steps:?}"
        );
    }
}

#[tokio::test]
async fn a_finished_release_with_a_rule_needs_approval() {
    let h = harness(Shape::TagAndManifest).await;
    let key = h.broker.add_agent(AGENT).await;
    let request = TestBroker::release_request("Release", REPO, TAG, HEAD, Window::M15);
    enable(&h.broker, &key, &request).await;
    let (repository, tag) = (repo(REPO), TAG.to_owned().try_into().unwrap());
    let agent = AGENT.parse().unwrap();
    let requests = &h.broker.state().requests;
    let release = requests.active_release(&agent, &repository, &tag).await;
    let release = release.unwrap().unwrap();
    let target = json!({"repository": REPO, "tag": TAG});
    let tagged = h
        .broker
        .api_post_json(&key, "/v1/release/tag", &target)
        .await;
    assert_eq!(tagged.status, StatusCode::OK, "{}", tagged.body);
    let left = check(&h, &key).await;
    assert!(matches!(left, Answer::Allowed { .. }), "{left:?}");
    claim(&h, &release, ReleaseStep::Manifest).await;

    // The tag is on GitHub, so the rule no longer fits what is there.
    assert_eq!(check(&h, &key).await, Answer::NeedsApproval);
    let created = create(&h.broker, &key, &request).await;
    assert_eq!(created.automatic, None);
}
