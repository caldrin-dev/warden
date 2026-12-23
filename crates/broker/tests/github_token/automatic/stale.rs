//! A rule stops when what was reviewed changes: the repository, the settings or
//! the agent's key.

use axum::http::StatusCode;
use serde_json::{Value, json};
use ssh_key::{Algorithm, PrivateKey};
use warden_broker::testkit::TestBroker;
use warden_broker_proto::{RequestStatus, Window};

use super::{AGENT, REPO, create, digest, enable, input, parsed, resolved, review, start, status};

#[tokio::test]
async fn automatic_rule_refuses_to_follow_a_recreated_repository() {
    let (broker, upstream, key) = start().await;
    let rule = enable(&broker, &upstream).await;
    let request = TestBroker::github_token_request("Push the fix", Window::M15, &[REPO]);
    resolved(&broker, &upstream, 8002);
    let response = parsed(&create(&broker, &key, &request).await);
    assert_eq!(status(&broker, &response.id).await, RequestStatus::Pending);
    assert!(super::active_for(&broker, AGENT, REPO).await.is_none());
    let events = broker.audit_events("automatic_rule_stopped");
    assert_eq!(events[0]["rule_id"], rule.as_str());
    assert_eq!(events[0]["needs_review"], true);
    let refused = TestBroker::github_token_request_with_extras(
        "Change workflows",
        Window::M15,
        &[REPO],
        "workflows:write",
    );
    let response = create(&broker, &key, &refused).await;
    assert_eq!(
        response.status,
        StatusCode::BAD_REQUEST,
        "{}",
        response.body
    );
    let history = broker
        .get("/history?agent=build-agent&outcome=refused")
        .await;
    assert_eq!(history.status, StatusCode::OK);
    assert!(history.body.contains("Change workflows"));
    assert!(history.body.contains("Refused by policy"));
    assert!(!history.body.contains("Push the fix"));
}

#[tokio::test]
async fn automatic_rule_assertion_cannot_enable_changed_settings() {
    let (broker, upstream, _) = start().await;
    let mut authenticator = broker.enroll_soft_passkey().await;
    let review = review(&broker, &upstream).await;
    resolved(&broker, &upstream, 1001);
    let started = broker
        .post_json(
            "/automatic/begin",
            &json!({"input":input(),"digest":digest(&review)}),
        )
        .await;
    let (ceremony, credential) = TestBroker::sign(&mut authenticator, &started);
    let mut changed = input();
    changed["rule"]["cap"] = json!("1h");
    for input in [changed, input()] {
        resolved(&broker, &upstream, 1001);
        let response = broker
            .post_json(
                "/automatic/finish",
                &json!({"input":input,"ceremony":ceremony,"credential":credential}),
            )
            .await;
        assert!(!response.status.is_success(), "{}", response.body);
    }
    assert_eq!(
        broker.audit_events("automatic_rule_enabled"),
        [] as [Value; 0]
    );
}

#[tokio::test]
async fn rotating_an_agent_key_stops_its_rule_and_existing_automatic_grant() {
    let (broker, upstream, old_key) = start().await;
    let rule = enable(&broker, &upstream).await;
    let request = TestBroker::github_token_request("Push the fix", Window::M15, &[REPO]);
    resolved(&broker, &upstream, 1001);
    let created = parsed(&create(&broker, &old_key, &request).await);
    let replacement = PrivateKey::random(
        &mut getrandom::rand_core::UnwrapErr(getrandom::SysRng),
        Algorithm::Ed25519,
    )
    .unwrap();
    let agent = AGENT.parse().unwrap();
    for key in [&replacement, &old_key] {
        let public =
            warden_broker::agents::AgentPublicKey::parse(&key.public_key().to_openssh().unwrap())
                .unwrap();
        warden_broker::agents::set_key_audited(
            &broker.state().pool,
            &broker.state().audit,
            &agent,
            &public,
        )
        .await
        .unwrap();
    }
    assert_eq!(status(&broker, &created.id).await, RequestStatus::Revoked);
    assert!(super::active_for(&broker, AGENT, REPO).await.is_none());
    let next = parsed(&create(&broker, &old_key, &request).await);
    assert_eq!(status(&broker, &next.id).await, RequestStatus::Pending);
    let rules = broker.get("/automatic").await;
    assert!(rules.body.contains("Needs review"));
    assert!(rules.body.contains(rule.as_str()));
}
