//! What an approval screen can do by itself, which is to deny, and what another app cannot do.

use crate::common::quiet;
use warden_broker::testkit::wait_for_audit_kind;
use warden_broker_proto::AppRole;

use super::{
    AGENT, DECISIONS, Id, RequestStatus, SETUP, StatusCode, TestBroker, TestResponse,
    TrustedAppKey, Value, Window, app_id, assert_refused, given, json, ready, screen, some_hex,
    status, waiting,
};

async fn deny(broker: &TestBroker, app: &TrustedAppKey, id: &str) -> TestResponse {
    let path = format!("/v1/approver/requests/{id}/deny");
    app.call(broker, "POST", &path, Some(&json!({}))).await
}

#[tokio::test]
async fn an_app_can_deny_and_the_log_says_which() {
    let (broker, app, _) = ready().await;
    let (id, _) = waiting(&broker, "Check disks", Window::M15).await;
    // Of another agent, as the same one again would be the request that already waits.
    let request = TestBroker::pi_request("Check disks", Window::M15);
    let (created, _) = broker.create_request(SETUP, request).await;
    let kept = created.id;
    let kept_is = async || {
        let (requests, agent) = (&broker.state().requests, SETUP.parse().unwrap());
        let status = requests.status(&agent, &kept, std::time::Duration::ZERO);
        status.await.unwrap()
    };
    let given_before = given(&broker).await;
    let answer = deny(&broker, &app, id.as_str()).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.json(), json!({"message": "Denied."}));
    let denied = broker.audit_events("denied").await;
    let expected = json!({"type": "denied", "id": id, "app": "desk-app"});
    assert_eq!(denied, [expected]);
    assert_eq!(status(&broker, &id).await, RequestStatus::Denied);
    assert_eq!(kept_is().await, RequestStatus::Pending);

    for id in [id.as_str(), &some_hex(16), "x"] {
        let again = deny(&broker, &app, id).await;
        assert_refused(&again, StatusCode::NOT_FOUND, "not_pending");
    }
    assert_eq!(broker.audit_events("denied").await.len(), 1);

    // The ID of a set is not that of a request that the app showed.
    let set = Id::random();
    sqlx::query(
        "UPDATE requests SET set_id = $1, set_position = 0, set_token_hash = 'none' WHERE id = $2",
    )
    .bind(set.as_str())
    .bind(kept.as_str())
    .execute(&broker.state().pool)
    .await
    .unwrap();
    let whole = deny(&broker, &app, set.as_str()).await;
    assert_refused(&whole, StatusCode::NOT_FOUND, "not_pending");
    assert_eq!(kept_is().await, RequestStatus::Pending);
    assert_eq!(given(&broker).await, given_before);

    // The owner's own denial names no app.
    broker.state().requests.deny_pending(&kept).await.unwrap();
    let denied = wait_for_audit_kind(&broker.state().pool, "denied", 2).await;
    assert_eq!(denied[1], json!({"type": "denied", "id": kept}));

    let page = broker.get("/history").await.body;
    for said in [
        "Denied in an app",
        "The app <bdi>desk-app</bdi> sent the denial.",
        "Denied by owner",
    ] {
        assert_eq!(page.matches(said).count(), 1, "{said}: {page}");
    }
}

/// Denying gives nothing, so it needs no approver device, and no receipt key.
#[tokio::test]
async fn an_app_can_deny_while_approver_devices_are_off() {
    let broker = TestBroker::without_approver_devices().await;
    broker.add_agent(AGENT).await;
    let app = screen(&broker, AGENT).await;
    let (id, _) = waiting(&broker, "Check disks", Window::M15).await;
    let body = json!({"challenge": Id::random(), "signed_at": 1, "signature": ""});
    let off = app.call(&broker, "POST", DECISIONS, Some(&body)).await;
    assert_refused(&off, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    // That they are off comes before anything about the enrolment.
    let shown = json!({"public_key": "", "device_nonce": ""});
    for (method, path, body) in [
        ("GET", "/v1/approver/enrolments/no-id", None),
        ("POST", "/v1/approver/enrolments/no-id/reveal", Some(&shown)),
    ] {
        let off = app.call(&broker, method, path, body).await;
        assert_refused(&off, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    }
    let answer = deny(&broker, &app, id.as_str()).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(status(&broker, &id).await, RequestStatus::Denied);
}

/// The app `name` in the role `role` for an hour.
async fn trusted(broker: &TestBroker, name: &str, role: AppRole) -> TrustedAppKey {
    let app = TrustedAppKey::new(broker, name);
    let (_, token) = broker
        .create_request(SETUP, app.ask(role, Window::H1))
        .await;
    let approved = broker.approve(&token, Window::H1).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    app
}

async fn removed(broker: &TestBroker, name: &str, role: &str) {
    let id = app_id(broker, name).await;
    let answer = broker
        .post_json(&format!("/apps/{id}{role}/remove"), &json!({}))
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
}

#[tokio::test]
async fn an_app_without_the_role_carries_nothing() {
    let (broker, _, _) = quiet(ready()).await;
    let ended = trusted(&broker, "ended-app", AppRole::ApprovalScreen).await;
    broker.clock.advance(3600);
    let none = trusted(&broker, "none-app", AppRole::ApprovalScreen).await;
    removed(&broker, "none-app", "/roles/approval_screen").await;
    let launcher = trusted(&broker, "launch-app", AppRole::Launcher).await;
    let gone = trusted(&broker, "gone-app", AppRole::ApprovalScreen).await;
    removed(&broker, "gone-app", "").await;

    let (id, _) = waiting(&broker, "Check disks", Window::M15).await;
    let of = |rest: &str| format!("/v1/approver/{rest}");
    let decision = json!({"challenge": id, "signed_at": 1, "signature": ""});
    let choice = json!({
        "device": id, "request": id, "window": "15m", "scope": "once", "display": some_hex(32),
    });
    let first = json!({"kind": "phone", "label": "Phone", "commitment": some_hex(32)});
    let second = json!({"public_key": "", "device_nonce": ""});
    let routes: [(&str, String, Option<&Value>); 9] = [
        ("POST", of("enrolments"), Some(&first)),
        ("GET", of(&format!("enrolments/{id}")), None),
        (
            "POST",
            of(&format!("enrolments/{id}/reveal")),
            Some(&second),
        ),
        ("GET", of("devices"), None),
        (
            "POST",
            of(&format!("devices/{id}/remove")),
            Some(&json!({})),
        ),
        ("GET", of(&format!("requests/{id}/display")), None),
        ("POST", of("challenges"), Some(&choice)),
        ("POST", of("decisions"), Some(&decision)),
        ("POST", of(&format!("requests/{id}/deny")), Some(&json!({}))),
    ];
    for (app, expected) in [
        (&none, StatusCode::FORBIDDEN),
        (&launcher, StatusCode::FORBIDDEN),
        (&ended, StatusCode::FORBIDDEN),
        (&gone, StatusCode::UNAUTHORIZED),
    ] {
        for (method, path, body) in &routes {
            let answer = app.call(&broker, method, path, *body).await;
            assert_eq!(answer.status, expected, "{path}: {}", answer.body);
        }
    }
    assert_eq!(status(&broker, &id).await, RequestStatus::Pending);
}
