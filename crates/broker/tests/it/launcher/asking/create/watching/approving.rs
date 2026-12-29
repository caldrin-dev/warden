//! The owner approves a call: exactly the one that was shown, once, and only while all that let the
//! app ask for it still holds.

use sqlx::Row as _;

use warden_broker_proto::launch::LIVE_SECS;

use super::*;

mod at_once;
mod changed;
mod decided;
mod device;
mod spending;

/// What the owner is told who begins to approve a request that does not wait.
const NOT_PENDING: &str = "this request is no longer pending, or a newer link replaced this one";

/// How many calls the ledger has.
async fn stored(broker: &TestBroker) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM proxy_operations")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

/// The entries of the audit log that say that a call was approved.
async fn approvals(broker: &TestBroker) -> Vec<Value> {
    let mut entries = broker.audit_events("proxy_operation").await;
    entries.retain(|entry| entry["outcome"] == "approved");
    entries
}

/// Approve what waits behind `link` with the passkey.
async fn approve(broker: &TestBroker, link: &str) {
    let answer = broker.approve(link, Window::M15).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let expected = json!({"message": "Approved for one call."});
    assert_eq!(answer.json(), expected);
}

#[tokio::test]
async fn the_owner_approves_a_call_with_the_passkey() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let (operation, request, link) = rung(&broker, &launch).await;
    let page = broker.get(&format!("/approve/{link}")).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert!(page.body.contains("Approve once"), "{}", page.body);
    let shown = broker.page_target_digest(&link).await;
    let begin = broker.begin_approval(&link, Window::H1).await;
    assert_eq!(begin.status, StatusCode::BAD_REQUEST, "{}", begin.body);
    assert!(begin.body.contains("a call has no window"));

    // Two prompts for the same call, and both are signed.
    let first = broker.begin_approval(&link, Window::M15).await;
    let (ceremony, credential) = broker.sign_with_default(&first).await;
    let second = broker.begin_approval(&link, Window::M15).await;
    let late = broker.sign_with_default(&second).await;
    let answer = broker.finish_approval(&link, &ceremony, &credential).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let expected = json!({"message": "Approved for one call."});
    assert_eq!(answer.json(), expected);

    let now = broker.clock.now();
    let expected = json!({"status": "approved", "request": request,
                          "use_before": now + LIVE_SECS});
    assert_eq!(told(&broker, &launch, &operation).await, expected);

    let pool = &broker.state().pool;
    let id = launcher.id().await;
    let revision: i64 =
        sqlx::query_scalar("SELECT revision FROM proxy_launcher_policy WHERE launcher_app = $1")
            .bind(id.as_str())
            .fetch_one(pool)
            .await
            .unwrap();
    let approved_by: String = sqlx::query_scalar("SELECT id FROM passkeys")
        .fetch_one(pool)
        .await
        .unwrap();
    let row = sqlx::query("SELECT * FROM proxy_operations")
        .fetch_one(pool)
        .await
        .unwrap();
    let text = |column: &str| row.get::<Option<String>, _>(column);
    assert_eq!(text("operation"), Some(operation.to_string()));
    assert_eq!(text("principal"), Some(format!("launcher:{id}")));
    assert_eq!(text("generation"), Some(launch.generation.to_string()));
    assert_eq!(text("request_id"), Some(request.to_string()));
    // What the page showed, and the prompt was bound to.
    assert_eq!(text("digest"), Some(shown.clone()));
    assert_eq!(text("phase").as_deref(), Some("approved"));
    assert_eq!(text("passkey_id"), Some(approved_by.clone()));
    assert_eq!(text("approver_device_id"), None);
    assert_eq!(text("parent"), None);
    assert_eq!(row.get::<i64, _>("revision"), revision);
    assert_eq!(row.get::<i64, _>("live_until"), now + LIVE_SECS);
    assert!(!row.get::<bool, _>("deployment"));
    let nonce: String = sqlx::query_scalar("SELECT call_nonce FROM requests WHERE id = $1")
        .bind(request.as_str())
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(text("nonce"), Some(nonce));

    let entries = approvals(&broker).await;
    assert_eq!(entries.len(), 1, "{entries:?}");
    let entry = &entries[0];
    assert_eq!(entry["request_id"], json!(request));
    assert_eq!(entry["operation"], json!(operation));
    assert_eq!(entry["digest"], json!(shown));
    assert_eq!(entry["passkey_id"], json!(approved_by));
    assert_eq!(entry["principal"], json!({ "launcher": id }));

    // The broker holds nothing of it any more, and the other prompt approves nothing.
    assert!(!broker.holds_calls());
    let answer = broker.finish_approval(&link, &late.0, &late.1).await;
    assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
    assert!(answer.body.contains("already decided"), "{}", answer.body);
    let begin = broker.begin_approval_for(&link, Window::M15, &shown).await;
    assert!(begin.status.is_client_error(), "{}", begin.body);
    assert_eq!(stored(&broker).await, 1);
    assert_eq!(approvals(&broker).await, entries);
}
