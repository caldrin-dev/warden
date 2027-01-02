//! Listing and removing approver devices, as the owner and as the app that enrolled them.

use axum::http::StatusCode;
use serde_json::{Value, json};
use warden_broker::requests::{Clock as _, FAR_FUTURE};
use warden_broker::testkit::{SoftDevice, TestBroker, TestResponse, TrustedAppKey};
use warden_broker_proto::{Id, Window};

use super::{AGENT, Loss, assert_refused, count, standing, with_screen};

const DEVICES: &str = "/v1/approver/devices";

async fn remove(broker: &TestBroker, id: &Id) -> TestResponse {
    let path = format!("/devices/{id}/remove");
    broker.post_json(&path, &json!({})).await
}

async fn remove_as(broker: &TestBroker, app: &TrustedAppKey, id: &str) -> TestResponse {
    let path = format!("{DEVICES}/{id}/remove");
    app.call(broker, "POST", &path, Some(&json!({}))).await
}

async fn listed(broker: &TestBroker, app: &TrustedAppKey) -> Value {
    let list = app.call(broker, "GET", DEVICES, None).await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.body);
    list.json()
}

#[tokio::test]
async fn removing_a_device_needs_the_owner_not_a_passkey_and_works_with_a_wrong_clock() {
    let (broker, app) = with_screen().await;
    let (_, id) = SoftDevice::enrol(&broker, &app).await;
    let (_, kept) = SoftDevice::enrol(&broker, &app).await;
    let start = broker.clock.now();
    broker.clock.set(FAR_FUTURE);
    let page = broker.get("/devices").await;
    assert!(!page.body.contains("Code on the phone"), "{}", page.body);
    let removed = remove(&broker, &id).await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    let said = &removed.json()["message"];
    assert_eq!(said, "Removed. Audit entries are waiting to be written.");
    broker.clock.set(start);

    let waiting = "SELECT count(*) FROM unwritten_audit entry
                   WHERE strpos(entry::text, 'approver_device_removed') > 0";
    assert_eq!(count(&broker, waiting).await, 1);
    let gone = standing(&broker, &app, id.as_str()).await;
    assert_refused(&gone, StatusCode::NOT_FOUND, "not_found");
    let stays = standing(&broker, &app, kept.as_str()).await;
    assert_eq!(stays.json()["state"], "enrolled", "{}", stays.body);
    for id in [&id, &Id::random()] {
        let again = remove(&broker, id).await;
        assert_eq!(again.status, StatusCode::NOT_FOUND, "{}", again.body);
    }
    // With the right clock, the entry is written at once.
    let removed = remove(&broker, &kept).await;
    assert_eq!(removed.json()["message"], "Removed.", "{}", removed.body);
    let entries = broker.audit_events("approver_device_removed").await;
    let expected = json!({"type": "approver_device_removed", "device_id": kept});
    assert_eq!(entries.last(), Some(&expected));
}

#[tokio::test]
async fn an_app_lists_and_removes_only_what_it_enrolled() {
    let (broker, app) = with_screen().await;
    let other = TrustedAppKey::new(&broker, "other-app");
    let other = other.into_screen(&broker, AGENT, Window::D30).await;
    let (_, first) = SoftDevice::enrol(&broker, &app).await;
    broker.clock.advance(5);
    let (_, second) = SoftDevice::enrol(&broker, &app).await;
    let (_, foreign) = SoftDevice::enrol(&broker, &other).await;
    let now = broker.clock.now();

    for id in [foreign.as_str(), Id::random().as_str(), "no-id"] {
        let refused = remove_as(&broker, &app, id).await;
        assert_refused(&refused, StatusCode::NOT_FOUND, "not_found");
    }
    let removed = remove_as(&broker, &app, first.as_str()).await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    assert_eq!(removed.json(), json!({}));
    let again = remove_as(&broker, &app, first.as_str()).await;
    assert_refused(&again, StatusCode::NOT_FOUND, "not_found");

    let entries = broker.audit_events("approver_device_removed").await;
    let expected = json!({"type": "approver_device_removed", "device_id": first,
        "app": "desk-app"});
    assert_eq!(entries, [expected]);
    let device = |id: &Id, created_at: i64, removed_at: Option<i64>| {
        json!({"id": id, "kind": "phone", "label": "Test phone",
            "created_at": created_at, "removed_at": removed_at})
    };
    assert_eq!(
        listed(&broker, &app).await,
        json!({"devices": [device(&second, now, None), device(&first, now - 5, Some(now))]})
    );
    assert_eq!(
        listed(&broker, &other).await,
        json!({"devices": [device(&foreign, now, None)]})
    );
}

/// Only the owner removes one then: the broker cannot tell which roles have ended.
#[tokio::test]
async fn an_app_removes_nothing_with_a_wrong_clock() {
    let (broker, app) = with_screen().await;
    let (_, id) = SoftDevice::enrol(&broker, &app).await;
    let right = broker.clock.now();
    broker.clock.set(FAR_FUTURE);
    let other = app.call(&broker, "GET", "/v1/apps/self", None).await;
    let refused = remove_as(&broker, &app, id.as_str()).await;
    let status = StatusCode::SERVICE_UNAVAILABLE;
    assert_eq!(refused.status, status, "{}", refused.body);
    assert_eq!((refused.status, refused.body), (other.status, other.body));
    broker.clock.set(right);
    let stays = standing(&broker, &app, id.as_str()).await;
    assert_eq!(stays.json()["state"], "enrolled", "{}", stays.body);
}

/// They are the owner's, whichever app carried them.
#[tokio::test]
async fn removing_an_app_or_its_role_leaves_its_approver_devices() {
    for loss in [Loss::RoleRemoved, Loss::AppRemoved] {
        let (broker, app) = with_screen().await;
        let (_, id) = SoftDevice::enrol(&broker, &app).await;
        loss.happen(&broker, "desk-app").await;
        let removed = "SELECT count(*) FROM approver_devices WHERE removed_at IS NOT NULL";
        assert_eq!(count(&broker, removed).await, 0, "{loss:?}");
        let page = broker.get("/devices").await.body;
        assert!(page.contains(&format!("/devices/{id}/remove")), "{loss:?}");
        let entries = broker.audit_events("approver_device_removed").await;
        assert_eq!(entries, [] as [Value; 0], "{loss:?}");
    }
}

/// An approver device whose entry could not be stored would be gone without a trace.
#[tokio::test]
async fn a_device_stays_when_its_entry_cannot_be_stored() {
    let (broker, app) = with_screen().await;
    let (_, id) = SoftDevice::enrol(&broker, &app).await;
    sqlx::raw_sql(
        "CREATE TRIGGER refuse BEFORE INSERT ON audit_entries FOR EACH ROW \
             WHEN (strpos(NEW.line, 'approver_device_removed') > 0) \
             EXECUTE FUNCTION test_refuse(); \
         CREATE TRIGGER refuse BEFORE INSERT ON unwritten_audit FOR EACH ROW \
             EXECUTE FUNCTION test_refuse()",
    )
    .execute(&broker.state().pool)
    .await
    .unwrap();
    let failed = remove(&broker, &id).await;
    assert!(failed.status.is_server_error(), "{}", failed.body);
    let failed = remove_as(&broker, &app, id.as_str()).await;
    assert!(failed.status.is_server_error(), "{}", failed.body);
    let stays = standing(&broker, &app, id.as_str()).await;
    assert_eq!(stays.json()["state"], "enrolled", "{}", stays.body);
}

#[tokio::test]
async fn an_unconfirmed_removal_sends_the_owner_to_the_devices_page() {
    let (broker, app) = with_screen().await;
    let (_, id) = SoftDevice::enrol(&broker, &app).await;
    // The doorbell says so in the background, and nothing else may be under way.
    broker.capture.next().await;
    crate::unconfirmed::confirm_no_commit(&broker).await;
    let said = crate::unconfirmed::error(&remove(&broker, &id).await);
    crate::unconfirmed::assert_unknown(&said);
    assert!(said.contains("approver devices page"), "{said}");
}

#[tokio::test]
async fn the_page_lists_each_device_and_what_ended_it() {
    let (broker, app) = with_screen().await;
    let access = broker.get("/grants").await.body;
    assert!(access.contains(r#"href="/devices""#), "{access}");
    let none = broker.get("/devices").await;
    assert_eq!(none.status, StatusCode::OK, "{}", none.body);
    assert!(none.body.contains("No phone is enrolled."), "{}", none.body);
    assert!(none.body.contains("Code on the phone"), "{}", none.body);

    let (_, id) = SoftDevice::enrol(&broker, &app).await;
    let (_, gone) = SoftDevice::enrol(&broker, &app).await;
    let removed = remove(&broker, &gone).await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    let page = broker.get("/devices").await.body;
    assert!(page.contains("Test phone"), "{page}");
    assert!(page.contains("desk-app"), "{page}");
    assert!(page.contains(&format!("/devices/{id}/remove")), "{page}");
    assert!(!page.contains(&format!("/devices/{gone}/remove")), "{page}");
    assert!(!page.contains("It cannot approve."), "{page}");

    let broker = broker.restart_with_another_receipt().await;
    let page = broker.get("/devices").await.body;
    assert_eq!(page.matches("It cannot approve.").count(), 1, "{page}");
}
