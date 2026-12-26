//! Requests no longer pending: off the list, and nothing can act on them.

use axum::http::StatusCode;
use warden_broker::testkit::TestBroker;
use warden_broker_proto::{AgentName, Id, RequestStatus, Window};

use super::{
    audit_text, bot, deny, grant_count, open, opened_token, pending, replacements, status,
    stored_hash,
};

// --- requests no longer pending ---------------------------------------------

/// What every way a request stops being pending must leave behind: it is off the
/// list, and neither action can touch it.
async fn cannot_be_acted_on(broker: &TestBroker, id: &Id, what: &str) {
    let hash = stored_hash(broker, id).await;
    let replaced = replacements(broker).await;
    let grants = grant_count(broker).await;
    let list = broker.get("/pending").await;
    assert_eq!(list.status, StatusCode::OK, "{what}");
    assert!(
        !list.body.contains(&format!(r#"data-request="{id}""#)),
        "{what}: {}",
        list.body
    );
    for resp in [open(broker, id).await, deny(broker, id).await] {
        assert_eq!(resp.status, StatusCode::NOT_FOUND, "{what}: {}", resp.body);
        assert_eq!(resp.json()["error"], "this request is no longer pending");
    }
    assert_eq!(stored_hash(broker, id).await, hash, "{what}");
    assert_eq!(replacements(broker).await, replaced, "{what}");
    assert_eq!(grant_count(broker).await, grants, "{what}");
}

#[tokio::test]
async fn a_decided_or_cancelled_request_cannot_be_acted_on() {
    let (broker, created, token) = pending().await;
    assert_eq!(broker.deny(&token).await.status, StatusCode::OK);
    cannot_be_acted_on(&broker, &created.id, "denied").await;

    let (created, token) = broker
        .create_request("bot", TestBroker::pi_request("second", Window::M30))
        .await;
    assert_eq!(
        broker.approve(&token, Window::M15).await.status,
        StatusCode::OK
    );
    cannot_be_acted_on(&broker, &created.id, "approved").await;
    assert!(matches!(
        status(&broker, &created.id).await,
        RequestStatus::Approved(_)
    ));

    broker.add_agent("bot-b").await;
    let (created, _) = broker
        .create_request("bot-b", TestBroker::pi_request("third", Window::M30))
        .await;
    let agent = AgentName::try_from("bot-b".to_owned()).unwrap();
    broker
        .state()
        .requests
        .cancel(&agent, &created.id)
        .await
        .unwrap();
    cannot_be_acted_on(&broker, &created.id, "cancelled").await;

    let unknown = Id::random();
    for resp in [open(&broker, &unknown).await, deny(&broker, &unknown).await] {
        assert_eq!(resp.status, StatusCode::NOT_FOUND, "{}", resp.body);
    }
}

#[tokio::test]
async fn an_expired_request_cannot_be_acted_on_even_before_a_sweep() {
    let (broker, created, _) = pending().await;
    let token = opened_token(&broker, &created.id).await;
    let mut auth = broker.enroll_soft_passkey().await;
    let begin = broker.begin_approval(&token, Window::M15).await;
    let (ceremony, credential) = TestBroker::sign(&mut auth, &begin);

    broker.clock.advance(1800);
    cannot_be_acted_on(&broker, &created.id, "expired").await;
    let finish = broker.finish_approval(&token, &ceremony, &credential).await;
    assert!(finish.status.is_client_error(), "{}", finish.body);
    assert_eq!(grant_count(&broker).await, 0);
    assert_eq!(status(&broker, &created.id).await, RequestStatus::Expired);
    assert!(!audit_text(&broker).await.contains(r#""type":"approved""#));
}

#[tokio::test]
async fn a_decision_in_another_tab_wins_over_a_link_from_the_screen() {
    let (broker, created, _) = pending().await;
    let mut auth = broker.enroll_soft_passkey().await;
    let token = opened_token(&broker, &created.id).await;
    let begin = broker.begin_approval(&token, Window::M15).await;
    let (ceremony, credential) = TestBroker::sign(&mut auth, &begin);

    let denied = deny(&broker, &created.id).await;
    assert_eq!(denied.status, StatusCode::OK, "{}", denied.body);

    let finish = broker.finish_approval(&token, &ceremony, &credential).await;
    assert_eq!(finish.status, StatusCode::CONFLICT, "{}", finish.body);
    assert!(finish.body.contains("already decided"), "{}", finish.body);
    assert_eq!(grant_count(&broker).await, 0);
    assert_eq!(status(&broker, &created.id).await, RequestStatus::Denied);
}

#[tokio::test]
async fn a_revoked_agents_request_cannot_be_acted_on() {
    let (broker, created, _) = pending().await;
    broker.state().requests.revoke_agent(&bot()).await.unwrap();
    cannot_be_acted_on(&broker, &created.id, "revoked agent").await;
    assert_eq!(grant_count(&broker).await, 0);
}
