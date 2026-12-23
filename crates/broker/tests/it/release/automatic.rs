//! An automatic release decision may only repeat the exact release and steps.

use crate::common::automatic as ceremony;

use ssh_key::Algorithm;
use warden_broker::testkit::TestBroker;
use warden_broker_proto::{AutomaticApproval, Window};

use super::{HEAD, PARENT, REPO, Shape, TAG, harness, repo};
use ceremony::{AGENT, create, enable, revoke};

#[tokio::test]
async fn release_rule_rechecks_the_commit_tag_and_steps() {
    let h = harness(Shape::Everything).await;
    let broker = &h.broker;
    let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    let request = TestBroker::release_request("Release", REPO, TAG, HEAD, Window::M15);
    enable(broker, &key, &request).await;
    let agent = AGENT.parse().unwrap();
    let tag = TAG.to_owned().try_into().unwrap();
    let first = broker
        .state()
        .requests
        .active_release(&agent, &repo(REPO), &tag)
        .await
        .unwrap()
        .unwrap();
    revoke(broker, &key, first.grant_id()).await;
    let next = create(broker, &key, &request).await;
    assert_eq!(next.automatic, Some(AutomaticApproval::Granted));
    let again = broker
        .state()
        .requests
        .active_release(&agent, &repo(REPO), &tag)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(again.grant_id(), first.grant_id());
    assert_eq!(again.grant(), first.grant());
    revoke(broker, &key, again.grant_id()).await;
    for (tag, commit) in [(TAG, PARENT), ("v1.2.4", HEAD)] {
        let other = TestBroker::release_request("Another release", REPO, tag, commit, Window::M15);
        assert_eq!(create(broker, &key, &other).await.automatic, None);
    }
}
