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

use crate::approver_display::{github_waiting, resolve_github};
use crate::release;

const AGENT: &str = "build-agent";

async fn with_agent() -> TestBroker {
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    broker
}

/// A waiting `request` of [`AGENT`], its token, and an approver device that decided about it.
async fn decided(broker: &TestBroker, request: CreateRequest) -> (Id, String, Id, DeviceProof) {
    broker.add_agent(AGENT).await;
    decided_again(broker, request).await
}

/// [`decided`], once the agent is there.
async fn decided_again(
    broker: &TestBroker,
    request: CreateRequest,
) -> (Id, String, Id, DeviceProof) {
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
    // Without the entries about notifications, which come when they do.
    let settled = async || {
        let mut types = broker.audit_types().await;
        types.retain(|kind| kind != "notified");
        types
    };
    let before = settled().await.len();

    let told = broker.approve_by_device(&token, Window::M15, proof).await;
    assert_eq!(told, Ok("Approved for 15m.".to_owned()));

    let types = settled().await;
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

#[tokio::test]
async fn a_device_removed_before_the_commit_records_nothing() {
    let removing = "UPDATE approver_devices SET removed_at = 5";
    let broker = with_agent().await;
    Box::pin(refused_once(
        &broker,
        removing,
        "approver device was removed",
    ))
    .await;
}

/// The app carried the decision while it was an approval screen, and is none any more.
#[tokio::test]
async fn an_app_without_its_role_at_the_commit_records_nothing() {
    let mut scenes = with_agent().await.into_scenes().await;
    for ending in [
        "UPDATE trusted_app_roles SET removed_at = 5",
        "UPDATE trusted_app_roles SET ends_at = 2",
        "UPDATE trusted_app_roles SET role = 'launcher'",
        "UPDATE trusted_apps SET removed_at = 5",
    ] {
        let broker = scenes.next().await;
        Box::pin(refused_once(&broker, ending, "no approval screen any more")).await;
    }
}

/// A decision is refused with `reason`, as `change` was made while it waited for the write lock,
/// in the transaction that held it.
async fn refused_once(broker: &TestBroker, change: &'static str, reason: &str) {
    let request = TestBroker::pi_request("Check the disks", Window::M15);
    let (id, token, _, proof) = decided_again(broker, request).await;
    // The entry for the ring would wait for the lock too, and look like the decision.
    broker.finish_background().await;
    let mut lock = hold_write_lock(&broker.state().pool).await;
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
        let changed = sqlx::query(change).execute(&mut *lock).await.unwrap();
        assert_eq!(changed.rows_affected(), 1);
        lock.commit().await.unwrap();
    };
    let (told, ()) = tokio::join!(
        broker.approve_by_device(&token, Window::M15, proof),
        removal
    );
    let (status, why) = told.unwrap_err();
    assert_eq!(status, StatusCode::FORBIDDEN, "{why}");
    assert!(why.contains(reason), "{why}");
    assert!(why.contains("nothing was changed"), "{why}");
    assert_nothing_approved(broker, &id).await;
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

/// Why a grant of `access` is not stored for an approver device. Nothing is.
async fn not_stored(broker: &TestBroker, access: GrantAccess) -> RequestError {
    let request = TestBroker::pi_request("Check the disks", Window::M15);
    let (id, token, _, proof) = decided_again(broker, request).await;
    let now = broker.clock.now();
    let grant = GrantView {
        grant_id: Id::random(),
        not_before: now,
        not_after: now + 900,
        withheld: None,
        access,
    };
    let requests = &broker.state().requests;
    let stored = requests.mark_approved(&token, Window::M15, grant, proof, &[]);
    let refused = stored.await.unwrap_err();
    assert_nothing_approved(broker, &id).await;
    // It would answer the next request for the same.
    broker.state().requests.deny_pending(&id).await.unwrap();
    refused
}

/// The function that stores a grant refuses it by itself, whatever was checked before.
#[tokio::test]
async fn a_release_is_not_stored_for_a_device() {
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    let release = GrantAccess::Release(ReleaseGrant {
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
    });
    let refused = not_stored(&broker, release).await;
    assert!(matches!(refused, RequestError::PasskeyOnly), "{refused}");
}

/// Nor the rule for the next releases, by what approves a permission.
#[tokio::test]
async fn a_release_rule_is_not_stored_for_a_device() {
    let (broker, _key, _upstream) = release::ready().await;
    let pool = &broker.state().pool;
    let request = release::asked_for_two("Release this week");
    let (created, token) = broker.create_request(AGENT, request).await;
    // Written in the background, so not after `before` below.
    broker.wait_for_audit_kind("notified", 1).await;
    let proof = DeviceProof::by_test_device(pool, &Id::random(), &created.id).await;
    let before = broker.audit_types().await;
    let saved = broker.save_rule_by_device(&token, Window::D7, proof).await;
    let refused = saved.unwrap_err();
    assert!(matches!(refused, RequestError::PasskeyOnly), "{refused}");
    assert_eq!(broker.audit_types().await, before);
    let rules: i64 = sqlx::query_scalar("SELECT count(*) FROM automatic_rules")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(rules, 0);
    assert_nothing_approved(&broker, &created.id).await;
}

/// As a release. A name that this broker does not know is refused too.
#[tokio::test]
async fn sensitive_github_tokens_are_not_stored_for_a_device() {
    let with = |permissions: &str| {
        let grant = json!({
            "app_id": "123456", "installation_id": 1, "digest": "0".repeat(64),
            "permissions": permissions,
        });
        GrantAccess::GithubToken(serde_json::from_value(grant).unwrap())
    };
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    for sensitive in [
        "administration:write",
        "contents:read,secrets:read",
        "issues:admin",
        "of_a_later_broker:read",
    ] {
        let refused = not_stored(&broker, with(sensitive)).await;
        assert!(matches!(refused, RequestError::PasskeyOnly), "{refused}");
    }
    let refused = not_stored(&broker, with("contents:write")).await;
    assert!(!matches!(refused, RequestError::PasskeyOnly), "{refused}");
}

/// Through the whole path that a decision takes.
#[tokio::test]
async fn a_sensitive_github_permission_is_refused_to_a_device() {
    let (broker, _app, upstream, id) = github_waiting("administration:write").await;
    let pool = &broker.state().pool;
    let proof = DeviceProof::by_test_device(pool, &Id::random(), &id).await;
    let link = broker.state().requests.replace_link(&id).await.unwrap();
    let token = link.path().rsplit('/').next().unwrap();
    resolve_github(&broker, &upstream);
    resolve_github(&broker, &upstream);
    let told = broker.approve_by_device(token, Window::M30, proof).await;
    let (status, why) = told.unwrap_err();
    assert_eq!(status, StatusCode::CONFLICT, "{why}");
    assert!(why.contains("only with your passkey"), "{why}");
    let grants: i64 = sqlx::query_scalar("SELECT count(*) FROM grants")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(grants, 0);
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
