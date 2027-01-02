//! Enrolling an approver device through an approval screen, with the code that the owner types and
//! their passkey.

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sqlx::PgConnection;
use ssh_key::Algorithm;
use warden_broker::requests::Clock as _;
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{
    SoftDevice, TestBroker, TestResponse, TrustedAppKey, bytes_in, hold_write_lock,
};
use warden_broker_proto::approver::{Enrolled, UnixSeconds};
use warden_broker_proto::{AppRole, Id, Window};

mod ended;
mod limits;
mod removal;
mod storing;

const AGENT: &str = "build-agent";
const ENROLMENTS: &str = "/v1/approver/enrolments";
const FORBIDDEN: &str = r#"{"error":"forbidden"}"#;
const UNAUTHORIZED: &str = r#"{"error":"unauthorized"}"#;

/// A broker with the approval screen `desk-app`, for `window`.
async fn with_screen_for(window: Window) -> (TestBroker, TrustedAppKey) {
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    let app = TrustedAppKey::new(&broker, "desk-app");
    let app = app.into_screen(&broker, AGENT, window).await;
    (broker, app)
}

async fn with_screen() -> (TestBroker, TrustedAppKey) {
    with_screen_for(Window::D30).await
}

async fn count(broker: &TestBroker, sql: &'static str) -> i64 {
    let pool = &broker.state().pool;
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

/// Neither a row nor an entry says that a phone was enrolled.
async fn assert_none_enrolled(broker: &TestBroker) {
    let rows = "SELECT count(*) FROM approver_devices";
    assert_eq!(count(broker, rows).await, 0);
    let entries = broker.audit_events("approver_device_enrolled").await;
    assert_eq!(entries, [] as [Value; 0]);
}

async fn standing(broker: &TestBroker, app: &TrustedAppKey, id: &str) -> TestResponse {
    app.call(broker, "GET", &format!("{ENROLMENTS}/{id}"), None)
        .await
}

async fn begin(broker: &TestBroker, code: &str) -> TestResponse {
    broker
        .post_json("/devices/enrol/begin", &json!({ "code": code }))
        .await
}

/// Finish with `signed`, and let `happen` once the passkey was verified and before the enrolment
/// is stored: it cannot start its transaction while the write lock is held.
async fn finish_while(
    broker: &TestBroker,
    signed: &Value,
    happen: impl AsyncFnOnce(&mut PgConnection),
) -> TestResponse {
    let counter = "SELECT sum(counter)::bigint FROM passkeys";
    let before = count(broker, counter).await;
    let mut lock = hold_write_lock(&broker.state().pool).await;
    let meanwhile = async {
        within_hang("the assertion being verified", async {
            while count(broker, counter).await == before {
                tokio::task::yield_now().await;
            }
        })
        .await;
        happen(&mut lock).await;
        lock.commit().await.unwrap();
    };
    let finish = broker.post_json("/devices/enrol/finish", signed);
    tokio::join!(finish, meanwhile).0
}

fn id_of(started: &Value) -> &str {
    started["id"].as_str().unwrap()
}

#[track_caller]
fn assert_refused(answer: &TestResponse, status: StatusCode, code: &str) {
    assert_eq!(answer.status, status, "{}", answer.body);
    assert_eq!(answer.json()["code"], code, "{}", answer.body);
    assert!(answer.json()["error"].is_string(), "{}", answer.body);
}

/// The message that `answer` says was signed, rebuilt by `device`, which knows the broker's
/// `started` answer, and whether the receipt key that it learned then signed it.
fn is_signed_for(device: &SoftDevice, started: &Value, answer: &Value) -> bool {
    let audience = serde_json::from_value(answer["audience"].clone()).unwrap();
    let id: Id = serde_json::from_value(answer["device"].clone()).unwrap();
    let message = Enrolled {
        audience: &audience,
        device: &id,
        key_sha256: Sha256::digest(device.public().sec1()).into(),
        at: UnixSeconds::try_from(answer["at"].as_i64().unwrap()).unwrap(),
    }
    .message();
    let signature = STANDARD.decode(answer["signature"].as_str().unwrap());
    let signature = Signature::from_slice(&signature.unwrap()).unwrap();
    let receipt = VerifyingKey::from_bytes(&bytes_in(&started["receipt_key"])).unwrap();
    receipt
        .verify_strict(message.as_bytes(), &signature)
        .is_ok()
}

#[tokio::test]
async fn the_owner_confirms_the_code_that_the_device_shows() {
    let (broker, app) = with_screen().await;
    let device = SoftDevice::new();
    let started = device.start(&broker, &app).await;
    assert_eq!(started.status, StatusCode::CREATED, "{}", started.body);
    let started = started.json();
    let audience = json!(broker.state().audience);
    assert_eq!(started["audience"], audience);
    assert_eq!(started["expires_at"], broker.clock.now() + 600);
    let id = id_of(&started);
    let seen = standing(&broker, &app, id).await;
    assert_eq!(seen.json(), json!({"state": "committed"}));
    let revealed = device.reveal(&broker, &app, id).await;
    assert_eq!(revealed.json(), json!({"state": "waiting"}));
    let seen = standing(&broker, &app, id).await;
    assert_eq!(seen.json(), json!({"state": "waiting"}));
    assert_none_enrolled(&broker).await;

    // As a person types it.
    let code = device.code(&started).to_lowercase().replace('-', " ");
    let begun = begin(&broker, &code).await;
    assert_eq!(begun.json()["label"], "Test phone", "{}", begun.body);
    assert_eq!(begun.json()["app"], "desk-app");
    let (ceremony, credential) = broker.sign_with_default(&begun).await;
    let body = json!({"ceremony": ceremony, "credential": credential});
    let done = broker.post_json("/devices/enrol/finish", &body).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);

    let seen = standing(&broker, &app, id).await;
    assert_eq!(seen.status, StatusCode::OK, "{}", seen.body);
    let seen = seen.json();
    assert_eq!(seen["state"], "enrolled");
    assert_eq!(seen["audience"], audience);
    assert_eq!(seen["at"], broker.clock.now());
    assert!(is_signed_for(&device, &started, &seen), "{seen}");
    assert!(!is_signed_for(&SoftDevice::new(), &started, &seen));

    let [passkey] = <[Value; 1]>::try_from(broker.audit_events("passkey_enrolled").await).unwrap();
    let entries = broker.audit_events("approver_device_enrolled").await;
    let [entry] = <[Value; 1]>::try_from(entries).unwrap();
    assert_eq!(entry["device_id"], seen["device"]);
    assert_eq!(entry["label"], "Test phone");
    assert_eq!(entry["app"], "desk-app");
    assert_eq!(entry["passkey_id"], passkey["passkey_id"]);
    let digest = hex::encode(Sha256::digest(device.public().sec1()));
    assert_eq!(entry["key_sha256"], digest);
    let bell = broker.capture.next().await;
    assert_eq!(bell.title, "warden: a new approver device");
    assert!(bell.message.contains("desk-app"), "{}", bell.message);
    assert!(bell.message.contains("Test phone"), "{}", bell.message);
    assert_eq!(bell.url.path(), "/devices");

    // What is stored answers after a restart, too, and only while it is trusted.
    let id = id.to_owned();
    let broker = broker.restart().await;
    let again = standing(&broker, &app, &id).await;
    assert_eq!(again.json(), seen, "{}", again.body);
    let broker = broker.restart_with_another_receipt().await;
    let other = standing(&broker, &app, &id).await;
    assert_refused(&other, StatusCode::NOT_FOUND, "not_found");
}

#[tokio::test]
async fn a_reveal_that_does_not_match_its_commitment_ends_the_enrolment() {
    let (broker, app) = with_screen().await;
    let honest = SoftDevice::new();
    let other_nonce = honest.clone().with_nonce(SoftDevice::new().nonce);
    let other_public = SoftDevice::new().with_nonce(honest.nonce);
    for other in [other_public, other_nonce] {
        let started = honest.start(&broker, &app).await.json();
        let id = id_of(&started);
        let refused = other.reveal(&broker, &app, id).await;
        assert_refused(&refused, StatusCode::BAD_REQUEST, "mismatch");
        let late = honest.reveal(&broker, &app, id).await;
        assert_refused(&late, StatusCode::NOT_FOUND, "not_found");
        let seen = standing(&broker, &app, id).await;
        assert_refused(&seen, StatusCode::NOT_FOUND, "not_found");
        let typed = begin(&broker, &honest.code(&started)).await;
        assert_eq!(typed.status, StatusCode::NOT_FOUND, "{}", typed.body);
    }
    assert_none_enrolled(&broker).await;
}

/// The commitment matches, so only the check of the point itself can refuse it.
#[tokio::test]
async fn what_is_no_point_on_the_curve_ends_the_enrolment() {
    let (broker, app) = with_screen().await;
    let device = SoftDevice::new();
    let mut point = *device.public().sec1();
    point[64] ^= 1;
    let wire = warden_broker_proto::approver::DeviceKey::try_from(point.as_slice()).unwrap();
    let commitment = warden_broker_proto::approver::commitment(&wire, &device.nonce);
    let mut first = device.first("Test phone");
    first["commitment"] = json!(hex::encode(commitment));
    let started = app.call(&broker, "POST", ENROLMENTS, Some(&first)).await;
    let mut second = device.second();
    second["public_key"] = json!(wire.to_string());
    let path = format!("{ENROLMENTS}/{}/reveal", id_of(&started.json()));
    let refused = app.call(&broker, "POST", &path, Some(&second)).await;
    assert_refused(&refused, StatusCode::BAD_REQUEST, "mismatch");
    let again = app.call(&broker, "POST", &path, Some(&second)).await;
    assert_refused(&again, StatusCode::NOT_FOUND, "not_found");
}

/// Only the first reveal counts, and it stays.
#[tokio::test]
async fn a_second_reveal_changes_nothing() {
    let (broker, app) = with_screen().await;
    let device = SoftDevice::new();
    let started = device.wait_for_owner(&broker, &app).await;
    for again in [device.clone(), SoftDevice::new()] {
        let refused = again.reveal(&broker, &app, id_of(&started)).await;
        assert_refused(&refused, StatusCode::NOT_FOUND, "not_pending");
    }
    let done = broker.confirm_device(&device.code(&started)).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
}

/// The relay stands between the phone and the broker, and changes what it passes on.
#[tokio::test]
async fn a_relay_that_swaps_the_receipt_key_or_the_nonce_gets_another_code() {
    let (broker, app) = with_screen().await;
    let device = SoftDevice::new();
    let started = device.wait_for_owner(&broker, &app).await;
    for changed in ["receipt_key", "broker_nonce"] {
        let mut told = started.clone();
        told[changed] = json!(STANDARD.encode([9; 32]));
        let code = device.code(&told);
        assert_ne!(code, device.code(&started), "{changed}");
        let typed = begin(&broker, &code).await;
        assert_eq!(typed.status, StatusCode::NOT_FOUND, "{changed}");
    }
    // A key of the relay's own in place of the phone's, which gets what the broker said.
    let relay = SoftDevice::new();
    let started = relay.wait_for_owner(&broker, &app).await;
    let code = device.code(&started);
    let typed = begin(&broker, &code).await;
    assert_eq!(typed.status, StatusCode::NOT_FOUND, "{}", typed.body);
    // The same with the nonce of the phone, which the relay cannot know before it reveals.
    let relay = SoftDevice::new().with_nonce(device.nonce);
    let started = relay.wait_for_owner(&broker, &app).await;
    let typed = begin(&broker, &device.code(&started)).await;
    assert_eq!(typed.status, StatusCode::NOT_FOUND, "{}", typed.body);
    // The page does not say that code, or any other.
    assert!(!typed.body.contains(&relay.code(&started)));
    let page = broker.get("/devices").await.body;
    assert!(!page.contains(&relay.code(&started)), "{page}");
    assert_none_enrolled(&broker).await;
}

#[tokio::test]
async fn a_code_of_two_entries_enrols_neither() {
    let (broker, app) = with_screen().await;
    broker.repeat_broker_nonce(SoftDevice::new().nonce);
    let device = SoftDevice::new();
    let first = device.wait_for_owner(&broker, &app).await;
    let second = device.wait_for_owner(&broker, &app).await;
    assert_ne!(first["id"], second["id"]);
    let code = device.code(&first);
    assert_eq!(code, device.code(&second));
    let typed = begin(&broker, &code).await;
    assert_eq!(typed.status, StatusCode::CONFLICT, "{}", typed.body);
    for started in [&first, &second] {
        let seen = standing(&broker, &app, id_of(started)).await;
        assert_refused(&seen, StatusCode::NOT_FOUND, "not_found");
    }
    let again = begin(&broker, &code).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND, "{}", again.body);
    assert_none_enrolled(&broker).await;
}

/// How an app stops being an approval screen.
#[derive(Debug, Clone, Copy)]
enum Loss {
    RoleRemoved,
    RoleEnded,
    AppRemoved,
}

const LOSSES: [Loss; 3] = [Loss::RoleRemoved, Loss::RoleEnded, Loss::AppRemoved];

impl Loss {
    /// The name of the app that it happens to.
    const fn app(self) -> &'static str {
        match self {
            Self::RoleRemoved => "first-app",
            Self::RoleEnded => "second-app",
            Self::AppRemoved => "third-app",
        }
    }

    /// Its app as an approval screen, whose role was given for 15 minutes, 14 minutes ago.
    async fn screen(self, broker: &TestBroker) -> TrustedAppKey {
        let app = TrustedAppKey::new(broker, self.app());
        let app = app.into_screen(broker, AGENT, Window::M15).await;
        broker.clock.advance(14 * 60);
        app
    }

    /// It happens to `app`, which got its role as in [`Self::screen`] if that is to end.
    async fn happen(self, broker: &TestBroker, app: &str) {
        let id: String = sqlx::query_scalar("SELECT id FROM trusted_apps WHERE name = $1")
            .bind(app)
            .fetch_one(&broker.state().pool)
            .await
            .unwrap();
        let path = match self {
            Self::RoleRemoved => format!("/apps/{id}/roles/approval_screen/remove"),
            Self::AppRemoved => format!("/apps/{id}/remove"),
            Self::RoleEnded => {
                broker.clock.advance(60);
                return;
            }
        };
        let removed = broker.post_json(&path, &json!({})).await;
        assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    }
}

#[tokio::test]
async fn an_enrolment_needs_its_app_to_hold_the_role_when_confirmed() {
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    for loss in LOSSES {
        let app = loss.screen(&broker).await;
        let device = SoftDevice::new();
        let started = device.wait_for_owner(&broker, &app).await;
        let code = device.code(&started);
        let signed = broker.signed_device(&code).await;
        loss.happen(&broker, loss.app()).await;
        let refused = broker.post_json("/devices/enrol/finish", &signed).await;
        assert_eq!(refused.status, StatusCode::CONFLICT, "{loss:?}");
        assert!(refused.body.contains("no approval screen"), "{loss:?}");
        assert_none_enrolled(&broker).await;
        // It ended for good, even if the app gets the role again.
        let typed = begin(&broker, &code).await;
        assert_eq!(typed.status, StatusCode::NOT_FOUND, "{loss:?}");
    }
}

#[tokio::test]
async fn a_code_leads_nowhere_once_its_app_lost_the_role() {
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    for loss in LOSSES {
        let app = loss.screen(&broker).await;
        let device = SoftDevice::new();
        let started = device.wait_for_owner(&broker, &app).await;
        loss.happen(&broker, loss.app()).await;
        let refused = begin(&broker, &device.code(&started)).await;
        assert_eq!(refused.status, StatusCode::CONFLICT, "{loss:?}");
        assert!(refused.body.contains("no approval screen"), "{loss:?}");
    }
}

/// Only the check in the transaction is left to see it.
#[tokio::test]
async fn a_role_that_goes_while_the_passkey_is_checked_enrols_nothing() {
    let (broker, app) = with_screen().await;
    let device = SoftDevice::new();
    let started = device.wait_for_owner(&broker, &app).await;
    let signed = broker.signed_device(&device.code(&started)).await;
    let refused = finish_while(&broker, &signed, async |lock| {
        sqlx::query("UPDATE trusted_app_roles SET removed_at = 1")
            .execute(lock)
            .await
            .unwrap();
    })
    .await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_none_enrolled(&broker).await;
}

#[tokio::test]
async fn only_an_approval_screen_starts_an_enrolment_and_only_its_own_can_be_read() {
    let (broker, app) = with_screen().await;
    let ended = TrustedAppKey::new(&broker, "ended-app");
    let ended = ended.into_screen(&broker, AGENT, Window::M15).await;
    broker.clock.advance(15 * 60);
    let device = SoftDevice::new();
    let started = device.wait_for_owner(&broker, &app).await;
    let id = id_of(&started).to_owned();
    let own = format!("{ENROLMENTS}/{id}");

    let launcher = TrustedAppKey::new(&broker, "launch-app");
    let ask = launcher.ask(AppRole::Launcher, Window::D30);
    let (_, token) = broker.create_request(AGENT, ask).await;
    let approved = broker.approve(&token, Window::D30).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    let removed = TrustedAppKey::new(&broker, "removed-app");
    let removed = removed.into_screen(&broker, AGENT, Window::D30).await;
    let gone = TrustedAppKey::new(&broker, "gone-app");
    let gone = gone.into_screen(&broker, AGENT, Window::D30).await;
    let other = TrustedAppKey::new(&broker, "other-app");
    let other = other.into_screen(&broker, AGENT, Window::D30).await;
    for sql in [
        "UPDATE trusted_app_roles SET removed_at = 1
         WHERE app_id = (SELECT id FROM trusted_apps WHERE name = 'removed-app')",
        "UPDATE trusted_apps SET removed_at = 1 WHERE name = 'gone-app'",
    ] {
        let pool = &broker.state().pool;
        let changed = sqlx::query(sql).execute(pool).await.unwrap();
        assert_eq!(changed.rows_affected(), 1);
    }
    let first = device.first("Test phone");
    let second = device.second();
    let device_path = format!("/v1/approver/devices/{id}/remove");
    let reveal = format!("{own}/reveal");
    let nothing = json!({});
    let calls = [
        ("POST", ENROLMENTS, Some(&first)),
        ("POST", reveal.as_str(), Some(&second)),
        ("GET", own.as_str(), None),
        ("GET", "/v1/approver/devices", None),
        ("POST", device_path.as_str(), Some(&nothing)),
    ];
    let agent = broker.add_signing_agent("signer", Algorithm::Ed25519).await;
    for (method, path, body) in calls {
        for app in [&launcher, &ended, &removed] {
            let refused = app.call(&broker, method, path, body).await;
            assert_eq!(refused.status, StatusCode::FORBIDDEN, "{method} {path}");
            assert_eq!(refused.body, FORBIDDEN);
        }
        let refused = gone.call(&broker, method, path, body).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{method} {path}");
        assert_eq!(refused.body, UNAUTHORIZED);
        let text = body.map_or_default(Value::to_string);
        let refused = broker
            .api_signed(&agent, "signer", method, path, text.as_bytes())
            .await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{method} {path}");
        assert_eq!(refused.body, UNAUTHORIZED);
    }
    let foreign = standing(&broker, &other, &id).await;
    assert_refused(&foreign, StatusCode::NOT_FOUND, "not_found");
    let foreign = device.reveal(&broker, &other, &id).await;
    assert_refused(&foreign, StatusCode::NOT_FOUND, "not_found");
    let unknown = standing(&broker, &app, "no-id").await;
    assert_refused(&unknown, StatusCode::NOT_FOUND, "not_found");

    // Once it is enrolled, too.
    let done = broker.confirm_device(&device.code(&started)).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let foreign = standing(&broker, &other, &id).await;
    assert_refused(&foreign, StatusCode::NOT_FOUND, "not_found");
    assert_eq!(standing(&broker, &app, &id).await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_ceremony_for_a_device_decides_nothing_else() {
    let (broker, app) = with_screen().await;
    let request = TestBroker::pi_request("Check backups", Window::M15);
    let (_, token) = broker.create_request(AGENT, request).await;
    let device = SoftDevice::new();
    let started = device.wait_for_owner(&broker, &app).await;
    let code = device.code(&started);
    for path in [
        format!("/approve/{token}/finish"),
        format!("/sets/{token}/finish"),
    ] {
        let signed = broker.signed_device(&code).await;
        let refused = broker.post_json(&path, &signed).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{path}");
        let said = "not of the expected kind";
        assert!(refused.body.contains(said), "{path}: {}", refused.body);
    }
    let begun = broker.begin_approval(&token, Window::M15).await;
    let (ceremony, credential) = broker.sign_with_default(&begun).await;
    let body = json!({"ceremony": ceremony, "credential": credential});
    let refused = broker.post_json("/devices/enrol/finish", &body).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    let said = "not of the expected kind";
    assert!(refused.body.contains(said), "{}", refused.body);
    assert_none_enrolled(&broker).await;
    assert_eq!(count(&broker, "SELECT count(*) FROM grants").await, 0);
    let seen = standing(&broker, &app, id_of(&started)).await;
    assert_eq!(seen.json(), json!({"state": "waiting"}));
}

/// This route says of any other ceremony that the review changed.
#[tokio::test]
async fn a_ceremony_for_a_device_saves_no_rule() {
    let (broker, app) = with_screen().await;
    let agent = crate::common::automatic::AGENT;
    let key = broker.add_signing_agent(agent, Algorithm::Ed25519).await;
    let request = TestBroker::pi_request("Check backups", Window::M15);
    // Everything but the ceremony is right, as its use at the end shows.
    let (_, finish) =
        crate::common::automatic::sign_approval_with_rule(&broker, &key, &request).await;
    let device = SoftDevice::new();
    let started = device.wait_for_owner(&broker, &app).await;
    let mut other = broker.signed_device(&device.code(&started)).await;
    other["input"] = finish["input"].clone();
    let path = "/automatic/finish";
    let refused = broker.post_json(path, &other).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_none_enrolled(&broker).await;
    assert_eq!(count(&broker, "SELECT count(*) FROM grants").await, 0);
    let rules = broker.audit_events("automatic_rule_enabled").await;
    assert_eq!(rules, [] as [Value; 0]);

    let saved = broker.post_json(path, &finish).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
}

/// A key is one approver device for ever.
#[tokio::test]
async fn a_key_is_never_enrolled_twice() {
    let (broker, app) = with_screen().await;
    let (device, id) = SoftDevice::enrol(&broker, &app).await;
    for removed in [false, true] {
        if removed {
            let path = format!("/devices/{id}/remove");
            let gone = broker.post_json(&path, &json!({})).await;
            assert_eq!(gone.status, StatusCode::OK, "{}", gone.body);
        }
        let started = device.wait_for_owner(&broker, &app).await;
        let refused = broker.confirm_device(&device.code(&started)).await;
        assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
        assert!(refused.body.contains("enrolled before"), "{}", refused.body);
    }
    let rows = "SELECT count(*) FROM approver_devices";
    assert_eq!(count(&broker, rows).await, 1);
    let entries = broker.audit_events("approver_device_enrolled").await;
    assert_eq!(entries.len(), 1);
}

#[tokio::test]
async fn an_enrolment_needs_its_passkey_when_it_is_recorded() {
    let (broker, app) = with_screen().await;
    broker.wait_for_audit_kind("notified", 1).await;
    let device = SoftDevice::new();
    let started = device.wait_for_owner(&broker, &app).await;
    let signed = broker.signed_device(&device.code(&started)).await;
    let finish = broker.post_json("/devices/enrol/finish", &signed);
    crate::common::removal::assert_refused_once_removed(&broker, finish).await;
}

#[tokio::test]
async fn an_unconfirmed_enrolment_sends_the_owner_to_the_devices_page() {
    let (broker, app) = with_screen().await;
    let device = SoftDevice::new();
    let started = device.wait_for_owner(&broker, &app).await;
    let signed = broker.signed_device(&device.code(&started)).await;
    crate::unconfirmed::confirm_no_commit(&broker).await;
    let answer = broker.post_json("/devices/enrol/finish", &signed).await;
    let said = crate::unconfirmed::error(&answer);
    crate::unconfirmed::assert_unknown(&said);
    assert!(said.contains("approver devices page"), "{said}");
}
