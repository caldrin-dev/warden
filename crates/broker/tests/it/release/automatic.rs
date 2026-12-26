//! An automatic release decision may only repeat the exact release and steps.

use crate::common::automatic as ceremony;

use axum::http::StatusCode;
use ssh_key::{Algorithm, PrivateKey};
use warden_broker::agents::{AgentPublicKey, set_key_audited};
use warden_broker::testkit::TestBroker;
use warden_broker_proto::{AutomaticApproval, Window};

use super::{HEAD, PARENT, REPO, Shape, TAG, harness, repo};
use ceremony::{AGENT, create, enable, review_edit, revoke, sign_approval_with_rule};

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

/// The facts of a release belong to the request that the owner approved, so there is
/// nothing to read again: the owner is sent to a new request (warden-49bn.7).
#[tokio::test]
async fn a_release_rule_in_review_needs_a_new_request() {
    let h = harness(Shape::Everything).await;
    let broker = &h.broker;
    let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    let request = TestBroker::release_request("Release", REPO, TAG, HEAD, Window::M15);
    let (_, rule) = enable(broker, &key, &request).await;
    let edit = format!("/automatic?edit={rule}");
    assert!(broker.get("/automatic").await.body.contains(&edit));

    let state = broker.state();
    let new_key = PrivateKey::random(
        &mut getrandom::rand_core::UnwrapErr(getrandom::SysRng),
        Algorithm::Ed25519,
    )
    .unwrap();
    let public = AgentPublicKey::parse(&new_key.public_key().to_openssh().unwrap()).unwrap();
    set_key_audited(&state.pool, &state.audit, &AGENT.parse().unwrap(), &public)
        .await
        .unwrap();

    let page = broker.get("/automatic").await;
    assert!(!page.body.contains(&edit), "{}", page.body);
    assert!(page.body.contains("new request"), "{}", page.body);
    let (review, _) = review_edit(broker, &rule, "15m").await;
    assert_eq!(review.status, StatusCode::BAD_REQUEST, "{}", review.body);

    let (_, finish) = sign_approval_with_rule(broker, &new_key, &request).await;
    let saved = broker.post_json("/automatic/finish", &finish).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
    let enabled = broker.audit_events("automatic_rule_enabled").await;
    assert_eq!(enabled[1]["rule_id"], rule.as_str());
}
