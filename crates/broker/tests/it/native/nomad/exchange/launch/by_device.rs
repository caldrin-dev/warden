//! Calls and rules that an approver device approved name it, and no passkey, wherever a passkey
//! would be named.

use sqlx::Row as _;
use warden_broker::approver::DeviceProof;
use warden_broker::requests::RequestError;

use super::ahead::listing;
use super::asked_ahead::waiting;
use super::deploy::{execute, propose};
use super::rules::{self, asked, deployment, proposal};
use super::{CapturingNotifier, Fixture, Id, StatusCode, Value, Window, json, request};

/// Approve the request behind `token` with a new approver device. Returns the device.
async fn approve(f: &Fixture, token: &str, window: Window) -> Id {
    let state = f.broker.state();
    let request = state.requests.pending_for_token(token).await.unwrap().id;
    let device = Id::random();
    let proof = DeviceProof::by_test_device(&state.pool, &device, &request).await;
    f.broker
        .approve_by_device(token, window, proof)
        .await
        .unwrap();
    device
}

/// The types of the audit entries, but for those about notifications, which come when they do.
async fn decided(f: &Fixture) -> Vec<String> {
    let mut types = f.broker.audit_types().await;
    types.retain(|kind| kind != "notified");
    types
}

/// Every row of `table`, which `count` says how many there are, names `device` alone.
async fn assert_all_name(f: &Fixture, sql: &'static str, count: usize, device: &Id) {
    let rows = sqlx::query(sql)
        .fetch_all(&f.broker.state().pool)
        .await
        .unwrap();
    assert_eq!(rows.len(), count, "{sql}");
    for row in rows {
        assert_eq!(row.get::<Option<String>, _>("passkey_id"), None, "{sql}");
        let named: Option<String> = row.get("approver_device_id");
        assert_eq!(named.as_deref(), Some(device.as_str()), "{sql}");
    }
}

const CALLS: &str = "SELECT passkey_id, approver_device_id FROM proxy_operations";
const VERSIONS: &str = "SELECT passkey_id, approver_device_id FROM automatic_rule_versions";

#[tokio::test]
async fn a_permission_by_a_device_and_the_calls_of_its_rule_name_the_device() {
    let f = Fixture::new().await;
    let (_, token) = waiting(&f, &listing(&f).await).await;
    let before = decided(&f).await.len();
    let device = approve(&f, &token, Window::H1).await;
    let types = decided(&f).await;
    assert_eq!(
        types[before..],
        [
            "device_decision",
            "permission_approved",
            "automatic_rule_enabled"
        ]
    );
    for kind in ["permission_approved", "automatic_rule_enabled"] {
        let entry = &f.broker.audit_events(kind).await[0];
        assert_eq!(entry["approver_device_id"], json!(device), "{entry}");
        assert_eq!(entry.get("passkey_id"), None, "{entry}");
    }
    assert_all_name(&f, VERSIONS, 1, &device).await;

    let call = proposal(&f, &request());
    assert_eq!(asked(&f, "create", &call).await, "approved");
    assert_all_name(&f, CALLS, 1, &device).await;
}

/// What stores a rule refuses by itself to enable one that the owner or warden stopped, whatever
/// was checked before: it can have been stopped since.
#[tokio::test]
async fn a_stopped_rule_is_not_stored_for_a_device() {
    let f = Fixture::new().await;
    let access = listing(&f).await;
    let pool = &f.broker.state().pool;
    let (_, token) = waiting(&f, &access).await;
    let device = approve(&f, &token, Window::M15).await;
    let told = f.broker.capture.next().await;
    assert_eq!(told.title, "warden: a phone saved a rule");
    let (id, token) = waiting(&f, &access).await;
    let id: Id = id.parse().unwrap();
    // Written in the background, one for each request, so not after `before` below.
    f.broker.wait_for_audit_kind("notified", 2).await;
    for state in ["paused", "needs_review"] {
        sqlx::query("UPDATE automatic_rules SET state = $1, generation = generation + 1")
            .bind(state)
            .execute(pool)
            .await
            .unwrap();
        let before = f.broker.audit_types().await;
        let proof = DeviceProof::by_test_device(pool, &device, &id).await;
        let saved = f.broker.save_rule_by_device(&token, Window::H1, proof);
        let refused = saved.await.unwrap_err();
        assert!(matches!(refused, RequestError::PasskeyOnly), "{refused}");
        assert_eq!(rules::state(&f).await, state);
        assert_eq!(f.broker.audit_types().await, before);
        assert_all_name(&f, VERSIONS, 1, &device).await;
    }
    sqlx::query("UPDATE automatic_rules SET state = 'enabled'")
        .execute(pool)
        .await
        .unwrap();
    let proof = DeviceProof::by_test_device(pool, &device, &id).await;
    let saved = f.broker.save_rule_by_device(&token, Window::H1, proof);
    saved.await.unwrap();
    assert_all_name(&f, VERSIONS, 2, &device).await;
}

/// Ask for the permission to deploy the job of [`deployment`]. Returns the ID of the request.
pub(crate) async fn ask_to_deploy(f: &Fixture) -> Id {
    let mut access = listing(f).await;
    access["action"] = json!({"nomad":"deploy_job"});
    access["provider"] = json!({"nomad":{"namespace":"default","region":"global"}});
    access["resource"] = json!("demo");
    waiting(f, &access).await.0.parse().unwrap()
}

/// Deploy that job, which the only rule approves. The rule, the deployment and the step that
/// warden derived from it name `device` alone.
pub(crate) async fn assert_deploys_for(f: &Fixture, device: &Id) {
    assert_all_name(f, VERSIONS, 1, device).await;
    let body = deployment(f, "one", false);
    let created = f.post("deploy", &body).await;
    assert_eq!(created.json()["status"], "approved", "{}", created.body);
    let root = created.json()["operation_b64"].clone();
    let plan =
        json!({"JobModifyIndex":8,"Diff":{"ID":"demo","Type":"Edited"},"FailedTGAllocs":null});
    let planned = execute(f, &root, &body["plan"], plan).await;
    assert_eq!(planned, StatusCode::OK);
    let registration = propose(f, &body["run"]).await;
    assert_eq!(registration.json()["status"], "approved");
    assert_all_name(f, CALLS, 2, device).await;
}

/// The entry of a call keeps `passkey_id`, as null: see `ProxyOperation::passkey_id`.
#[tokio::test]
async fn a_deployment_by_a_device_and_its_steps_name_the_device() {
    let f = Fixture::new().await;
    let body = deployment(&f, "one", false);
    let created = f.post("deploy", &body).await;
    assert_eq!(created.json()["status"], "pending", "{}", created.body);
    let root = created.json()["operation_b64"].clone();
    let token = CapturingNotifier::token(&f.broker.capture.next().await);
    let before = decided(&f).await.len();
    let device = approve(&f, &token, Window::M15).await;
    let types = decided(&f).await;
    assert_eq!(types[before..], ["device_decision", "proxy_operation"]);

    let plan =
        json!({"JobModifyIndex":8,"Diff":{"ID":"demo","Type":"Edited"},"FailedTGAllocs":null});
    let planned = execute(&f, &root, &body["plan"], plan).await;
    assert_eq!(planned, StatusCode::OK);
    let registration = propose(&f, &body["run"]).await;
    assert_eq!(registration.json()["status"], "approved");

    let entries = f.broker.audit_events("proxy_operation").await;
    let step = entries.last().unwrap()["outcome"].as_str().unwrap();
    assert!(step.starts_with("deployment-approved/"), "{step}");
    for entry in [&entries[0], entries.last().unwrap()] {
        assert_eq!(entry["approver_device_id"], json!(device), "{entry}");
        assert_eq!(entry.get("passkey_id"), Some(&Value::Null), "{entry}");
    }
    assert_all_name(&f, CALLS, 2, &device).await;
}
