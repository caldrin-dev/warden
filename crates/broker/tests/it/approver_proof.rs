//! An approval by an approver device whose decision verified: what it records, what it cannot
//! reach, and that a removed approver device records nothing. The decisions are made without a
//! signature: see [`DeviceProof::by_test_device`].

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::Row as _;
use warden_broker::approver::DeviceProof;
use warden_broker::requests::{Clock as _, RequestError};
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{TestBroker, hold_write_lock};
use warden_broker_proto::release::{ReleaseGrant, ReleaseSteps};
use warden_broker_proto::{CreateRequest, GrantAccess, GrantView, Id, Window};

const AGENT: &str = "build-agent";

/// A waiting `request` of [`AGENT`], its token, and an approver device that decided about it.
async fn decided(broker: &TestBroker, request: CreateRequest) -> (Id, String, Id, DeviceProof) {
    broker.add_agent(AGENT).await;
    let (created, token) = broker.create_request(AGENT, request).await;
    let (id, device) = (created.id, Id::random());
    let proof = DeviceProof::by_test_device(&broker.state().pool, &device, &id).await;
    (id, token, device, proof)
}

/// Neither a grant nor an entry for one was made, and the request `id` still waits.
async fn assert_nothing_approved(broker: &TestBroker, id: &Id) {
    let row = sqlx::query(
        "SELECT (SELECT count(*) FROM grants) AS grants,
                (SELECT status FROM requests WHERE id = $1) AS status",
    )
    .bind(id.as_str())
    .fetch_one(&broker.state().pool)
    .await
    .unwrap();
    assert_eq!(row.get::<i64, _>("grants"), 0);
    assert_eq!(row.get::<String, _>("status"), "pending");
    for kind in ["device_decision", "approved", "cert_issued"] {
        let entries = broker.audit_events(kind).await;
        assert_eq!(entries, [] as [Value; 0], "{kind}");
    }
}

#[tokio::test]
async fn a_grant_by_a_device_names_it_after_what_it_signed() {
    let broker = TestBroker::new().await;
    let request = TestBroker::pi_request("Check the disks", Window::M15);
    let (id, token, device, proof) = decided(&broker, request).await;
    let before = broker.audit_types().await.len();

    let told = broker.approve_by_device(&token, Window::M15, proof).await;
    assert_eq!(told, Ok("Approved for 15m.".to_owned()));

    let types = broker.audit_types().await;
    let own = types[before..].iter().filter(|kind| *kind != "cert_issued");
    assert_eq!(own.collect::<Vec<_>>(), ["device_decision", "approved"]);
    assert_eq!(types[before], "device_decision");
    let decision = &broker.audit_events("device_decision").await[0];
    let expected = json!({
        "type": "device_decision", "id": id, "device_id": device, "app": "phone-app",
        "message": "what was signed\n", "signature": "its signature",
    });
    assert_eq!(decision, &expected);
    let approved = &broker.audit_events("approved").await[0];
    assert_eq!(approved["id"], json!(id));
    assert_eq!(approved["approver_device_id"], json!(device));
    assert_eq!(approved.get("passkey_id"), None, "{approved}");
}

/// The entry of a passkey says nothing of approver devices.
#[tokio::test]
async fn a_grant_by_the_passkey_names_no_device() {
    let broker = TestBroker::new().await;
    broker.enroll_soft_passkey().await;
    broker.add_agent(AGENT).await;
    let request = TestBroker::pi_request("Check the disks", Window::M15);
    let (_, token) = broker.create_request(AGENT, request).await;
    let done = broker.approve(&token, Window::M15).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let approved = &broker.audit_events("approved").await[0];
    assert!(approved["passkey_id"].is_string(), "{approved}");
    assert_eq!(approved.get("approver_device_id"), None, "{approved}");
    let decisions = broker.audit_events("device_decision").await;
    assert_eq!(decisions, [] as [Value; 0]);
}

/// It is removed while its decision waits for the write lock, in the transaction that holds it.
#[tokio::test]
async fn a_device_removed_before_the_commit_records_nothing() {
    let broker = TestBroker::new().await;
    let request = TestBroker::pi_request("Check the disks", Window::M15);
    let (id, token, device, proof) = decided(&broker, request).await;
    let pool = &broker.state().pool;
    let mut lock = hold_write_lock(pool).await;
    let removal = async {
        within_hang("the decision waiting for the write lock", async {
            let waiting = "SELECT EXISTS (SELECT 1 FROM pg_locks held JOIN pg_locks waits
                               USING (locktype, database, classid, objid, objsubid)
                           WHERE held.pid = pg_backend_pid() AND held.granted
                               AND NOT waits.granted)";
            while !sqlx::query_scalar::<_, bool>(waiting)
                .fetch_one(&mut *lock)
                .await
                .unwrap()
            {
                tokio::task::yield_now().await;
            }
        })
        .await;
        let removed = sqlx::query("UPDATE approver_devices SET removed_at = 5 WHERE id = $1")
            .bind(device.as_str())
            .execute(&mut *lock)
            .await
            .unwrap();
        assert_eq!(removed.rows_affected(), 1);
        lock.commit().await.unwrap();
    };
    let (told, ()) = tokio::join!(
        broker.approve_by_device(&token, Window::M15, proof),
        removal
    );
    let (status, why) = told.unwrap_err();
    assert_eq!(status, StatusCode::FORBIDDEN, "{why}");
    assert!(why.contains("approver device was removed"), "{why}");
    assert!(why.contains("nothing was changed"), "{why}");
    assert_nothing_approved(&broker, &id).await;
}

#[tokio::test]
async fn a_decision_about_another_request_approves_nothing() {
    let broker = TestBroker::new().await;
    let request = TestBroker::pi_request("Check the disks", Window::M15);
    let (id, token, device, _) = decided(&broker, request).await;
    let other = DeviceProof::by_test_device(&broker.state().pool, &device, &Id::random()).await;
    let told = broker.approve_by_device(&token, Window::M15, other).await;
    let (status, why) = told.unwrap_err();
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{why}");
    assert_nothing_approved(&broker, &id).await;
}

/// The function that stores a grant refuses it by itself, whatever was checked before.
#[tokio::test]
async fn a_release_is_not_stored_for_a_device() {
    let broker = TestBroker::new().await;
    let request = TestBroker::pi_request("Check the disks", Window::M15);
    let (id, token, _, proof) = decided(&broker, request).await;
    let now = broker.clock.now();
    let grant = GrantView {
        grant_id: Id::random(),
        not_before: now,
        not_after: now + 900,
        withheld: None,
        access: GrantAccess::Release(ReleaseGrant {
            repository: "example-owner/repo-a".to_owned().try_into().unwrap(),
            tag: "v1.2.3".to_owned().try_into().unwrap(),
            commit: "2".repeat(40).try_into().unwrap(),
            off_default_branch: false,
            key_fingerprint: "SHA256:example".to_owned(),
            steps: ReleaseSteps {
                tag: true,
                manifest: None,
                publish: true,
            },
            digest: "0".repeat(64),
        }),
    };
    let requests = &broker.state().requests;
    let stored = requests.mark_approved(&token, Window::M15, grant, proof, &[]);
    let refused = stored.await.unwrap_err();
    assert!(matches!(refused, RequestError::PasskeyOnly), "{refused}");
    assert_nothing_approved(&broker, &id).await;
}

/// An app is trusted only by the passkey, whatever proof is brought.
#[tokio::test]
async fn what_keeps_the_passkey_is_refused_to_a_device() {
    use warden_broker::testkit::{TrustedAppKey, github_app_key};
    let broker = TestBroker::new().await;
    broker.backend.set_github_app(Some(github_app_key().0));
    let app = TrustedAppKey::new(&broker, "desk-app");
    let asks = app.ask(warden_broker_proto::AppRole::ApprovalScreen, Window::D1);
    let (id, token, _, proof) = decided(&broker, asks).await;
    let told = broker.approve_by_device(&token, Window::D1, proof).await;
    let (status, why) = told.unwrap_err();
    assert_eq!(status, StatusCode::CONFLICT, "{why}");
    assert!(why.contains("only with your passkey"), "{why}");
    assert_nothing_approved(&broker, &id).await;
}
