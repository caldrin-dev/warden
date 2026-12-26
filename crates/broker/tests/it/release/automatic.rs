//! An automatic release decision may only repeat the exact release and steps.

use crate::common::automatic as ceremony;

use ssh_key::Algorithm;
use warden_broker::testkit::TestBroker;
use warden_broker_proto::{AutomaticApproval, Window};

use super::{HEAD, PARENT, REPO, SIDE, Shape, TAG, harness, repo};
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

/// A rule for a commit off the default branch repeats that, and no more once the commit
/// was merged: the owner approved another page.
#[tokio::test]
async fn release_rule_covers_a_commit_off_the_default_branch_as_long_as_it_is() {
    let h = harness(Shape::Everything).await;
    let broker = &h.broker;
    let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    // The first letter is Cyrillic.
    let name = "\u{455}table";
    let request = TestBroker::release_request("Release", REPO, name, SIDE, Window::M15);
    enable(broker, &key, &request).await;
    let page = broker.get("/automatic").await;
    for note in [
        "This code was not merged into the default branch",
        "Some look like others",
    ] {
        assert!(page.body.contains(note), "{note}: {}", page.body);
    }
    let at = |text: &str| page.body.find(text).unwrap();
    assert!(at("This code was not merged") < at(name), "{}", page.body);
    let repo_name = repo(REPO);
    let agent = AGENT.parse().unwrap();
    let tag = name.to_owned().try_into().unwrap();
    let requests = &broker.state().requests;
    let active = || requests.active_release(&agent, &repo_name, &tag);
    let first = active().await.unwrap().unwrap();
    revoke(broker, &key, first.grant_id()).await;
    let next = create(broker, &key, &request).await;
    assert_eq!(next.automatic, Some(AutomaticApproval::Granted));
    let again = active().await.unwrap().unwrap();
    assert!(again.grant().off_default_branch);
    revoke(broker, &key, again.grant_id()).await;

    h.upstream
        .github_release()
        .set_default_branch(&repo_name, "main", SIDE);
    assert_eq!(create(broker, &key, &request).await.automatic, None);
}
