//! Checking ahead for a release whose grant has steps left, and none.

use warden_broker::requests::Clock as _;
use warden_broker::requests::ReleaseStep;
use warden_broker_proto::permissions::Answer;
use warden_broker_proto::{AutomaticApproval, Window};

use super::*;
use crate::common::ahead::{PATH, answer, need};
use crate::common::automatic::{AGENT, Credential as _, create, enable};

const DAY: i64 = 86_400;

async fn check(h: &Harness, key: &String) -> Answer {
    let access = serde_json::to_value(&asked("Release").access).unwrap();
    answer(&key.post(&h.broker, PATH, &need(&access, DAY)).await)
}

async fn claim(h: &Harness, release: &warden_broker::requests::ActiveRelease, step: ReleaseStep) {
    let now = h.broker.clock.now();
    let requests = &h.broker.state().requests;
    assert!(requests.claim_step(release, step, now).await.unwrap());
}

#[tokio::test]
async fn a_release_is_allowed_while_an_approved_step_is_left() {
    for (shape, steps) in [
        (Shape::TagOnly, &[ReleaseStep::Tag][..]),
        (
            Shape::TagAndManifest,
            &[ReleaseStep::Tag, ReleaseStep::Manifest],
        ),
        (
            Shape::PublishOnly,
            &[ReleaseStep::Tag, ReleaseStep::Publish],
        ),
    ] {
        let h = harness(shape).await;
        let release = approved(&h).await;
        for step in steps {
            let answer = check(&h, &h.agent_key).await;
            assert!(matches!(answer, Answer::Allowed { .. }), "{step:?}");
            claim(&h, &release, *step).await;
        }
        assert_eq!(
            check(&h, &h.agent_key).await,
            Answer::NeedsApproval,
            "{steps:?}"
        );
    }
}

#[tokio::test]
async fn a_rule_hands_out_the_same_grant_with_no_step_left() {
    let h = harness(Shape::TagOnly).await;
    let key = h.broker.add_agent(AGENT).await;
    let request = TestBroker::release_request("Release", REPO, TAG, HEAD, Window::M15);
    enable(&h.broker, &key, &request).await;
    let (repository, tag) = (repo(REPO), TAG.to_owned().try_into().unwrap());
    let agent = AGENT.parse().unwrap();
    let requests = &h.broker.state().requests;
    let release = requests.active_release(&agent, &repository, &tag).await;
    claim(&h, &release.unwrap().unwrap(), ReleaseStep::Tag).await;
    let answer = check(&h, &key).await;
    assert!(matches!(answer, Answer::Impossible { .. }), "{answer:?}");
    let created = create(&h.broker, &key, &request).await;
    assert_eq!(created.automatic, Some(AutomaticApproval::Reused));
}
