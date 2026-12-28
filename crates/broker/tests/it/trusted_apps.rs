//! Asking to trust an app for a role, and the owner's passkey approving it.

use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use ssh_key::Algorithm;
use warden_broker::agents::{self, AgentError, AgentPublicKey};
use warden_broker::requests::{Clock as _, FAR_FUTURE};
use warden_broker::test_keys::{self, P256};
use warden_broker::testkit::{
    TEST_OWNER, TestBroker, TestResponse, TrustedAppKey, proof_by, request_signature,
};
use warden_broker_proto::signing::{
    AGENT_HEADER, NONCE_HEADER, Nonce, SIGNATURE_HEADER, SignedRequestParts, TIMESTAMP_HEADER,
};
use warden_broker_proto::{
    Access, AgentName, AppRole, CreateRequest, ENROLMENT_NAMESPACE, Id, RequestStatus, Window,
};

mod removal;

const AGENT: &str = "build-agent";

async fn status(broker: &TestBroker, id: &Id) -> RequestStatus {
    let agent: AgentName = AGENT.parse().unwrap();
    let requests = &broker.state().requests;
    requests.status(&agent, id, Duration::ZERO).await.unwrap()
}

async fn count(broker: &TestBroker, sql: &'static str) -> i64 {
    let pool = &broker.state().pool;
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

/// Ask for `request` as the agent with `key`, which must be refused because of `why`, without a
/// request or a notification.
async fn refused(broker: &TestBroker, key: &str, request: &CreateRequest, why: &str) {
    let rung = broker.capture.rung().len();
    let asked = broker
        .api_post_json(key, "/v1/requests", &json!(request))
        .await;
    assert_eq!(asked.status, StatusCode::BAD_REQUEST, "{}", asked.body);
    assert!(asked.body.contains(why), "{why}: {}", asked.body);
    let waiting = "SELECT count(*) FROM requests WHERE status = 'pending'";
    assert_eq!(count(broker, waiting).await, 0, "{why}");
    assert_eq!(broker.capture.rung().len(), rung, "{why}");
}

/// Trust `app` as `role` for `window`, and return the id of the request.
async fn trust(broker: &TestBroker, app: &TrustedAppKey, role: AppRole, window: Window) -> Id {
    let (created, token) = broker.create_request(AGENT, app.ask(role, window)).await;
    let approved = broker.approve(&token, window).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    created.id
}

#[tokio::test]
async fn the_passkey_makes_an_app_trusted_until_its_end() {
    let broker = TestBroker::new().await;
    let key = broker.add_agent(AGENT).await;
    let app = TrustedAppKey::new(&broker, "desk-app");
    let now = broker.clock.now();
    let ends = now + 30 * 86_400;

    let request = app.ask(AppRole::ApprovalScreen, Window::D30);
    let (created, token) = broker.create_request(AGENT, request).await;
    assert_eq!(status(&broker, &created.id).await, RequestStatus::Pending);
    let approved = broker.approve(&token, Window::D30).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    assert_eq!(approved.json()["trusted_until"], ends);

    let until = Some(ends);
    assert_eq!(
        status(&broker, &created.id).await,
        RequestStatus::Allowed { until }
    );
    let [enrolled] = <[Value; 1]>::try_from(broker.audit_events("passkey_enrolled").await).unwrap();
    let entries = broker.audit_events("trusted_app_enabled").await;
    let [entry] = <[Value; 1]>::try_from(entries).unwrap();
    assert_eq!(entry["id"], created.id.as_str());
    assert_eq!(entry["app"], "desk-app");
    assert_eq!(entry["role"], "approval_screen");
    assert_eq!(entry["key_fingerprint"], app.fingerprint());
    assert_eq!(entry["ends_at"], ends);
    assert_eq!(entry["passkey_id"], enrolled["passkey_id"]);
    // It gives no grant and no rule.
    assert_eq!(broker.audit_events("approved").await, [] as [Value; 0]);
    assert_eq!(count(&broker, "SELECT count(*) FROM grants").await, 0);
    assert_eq!(
        count(&broker, "SELECT count(*) FROM automatic_rules").await,
        0
    );

    let body = broker.api_get(&key, "/v1/requests").await;
    assert_eq!(body.status, StatusCode::OK, "{}", body.body);
    let history = broker.get("/history").await;
    assert!(
        history
            .body
            .contains("trust desk-app as an approval screen"),
        "{}",
        history.body
    );
    assert!(!history.body.contains("Unreadable"), "{}", history.body);

    broker.clock.advance(30 * 86_400);
    assert_eq!(status(&broker, &created.id).await, RequestStatus::Expired);
}

#[tokio::test]
async fn the_owner_chooses_how_long_and_can_deny() {
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    let app = TrustedAppKey::new(&broker, "desk-app");
    let request = app.ask(AppRole::Launcher, Window::D30);
    let (denied, token) = broker.create_request(AGENT, request.clone()).await;
    assert_eq!(broker.deny(&token).await.status, StatusCode::OK);
    assert_eq!(status(&broker, &denied.id).await, RequestStatus::Denied);
    assert_eq!(count(&broker, "SELECT count(*) FROM trusted_apps").await, 0);

    let (created, token) = broker.create_request(AGENT, request).await;
    let approved = broker.approve(&token, Window::D1).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    let until = Some(broker.clock.now() + 86_400);
    assert_eq!(
        status(&broker, &created.id).await,
        RequestStatus::Allowed { until }
    );
    // History says how long the owner gave, not how long was asked, and nothing for the denial.
    let history = broker.get("/history").await;
    let granted = format!("Granted {}", Window::D1);
    assert_eq!(history.body.matches("Granted ").count(), 1);
    assert!(history.body.contains(&granted), "{}", history.body);
}

/// The status column of the only row in History for `id` that has `outcome`, or nothing if there
/// is none.
async fn listed(broker: &TestBroker, id: &Id, outcome: &str) -> Option<String> {
    let path = format!("/history?request={id}&outcome={outcome}");
    let page = broker.get(&path).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let (_, cell) = page.body.split_once(r#"<td data-label="Status">"#)?;
    Some(cell.split_once("</td>").unwrap().0.to_owned())
}

fn utc(time: i64) -> String {
    let time = jiff::Timestamp::from_second(time).unwrap();
    time.strftime("%Y-%m-%d %H:%M:%S UTC").to_string()
}

#[tokio::test]
async fn history_says_when_the_role_ends_or_ended() {
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    let app = TrustedAppKey::new(&broker, "desk-app");
    let start = broker.clock.now();
    let replaced = trust(&broker, &app, AppRole::Launcher, Window::D1).await;
    let ends = format!("Expires {}", utc(start + 86_400));
    for outcome in ["", "approved"] {
        let shown = listed(&broker, &replaced, outcome).await.unwrap();
        assert!(shown.contains("Approved"), "{outcome}: {shown}");
        assert!(shown.contains(&ends), "{outcome}: {shown}");
    }
    for outcome in ["expired", "revoked"] {
        assert_eq!(listed(&broker, &replaced, outcome).await, None, "{outcome}");
    }

    // A later approval of the role ends the earlier one, whose own end no longer counts.
    broker.clock.advance(60);
    let renewed = trust(&broker, &app, AppRole::Launcher, Window::D30).await;
    let shown = listed(&broker, &replaced, "revoked").await.unwrap();
    let revoked = format!("Revoked {}", utc(start + 60));
    assert!(shown.contains(&revoked), "{shown}");
    assert!(!shown.contains("Expires"), "{shown}");

    broker.clock.advance(30 * 86_400);
    let shown = listed(&broker, &renewed, "expired").await.unwrap();
    let expired = format!("Expired {}", utc(start + 60 + 30 * 86_400));
    assert!(shown.contains(&expired), "{shown}");
    assert_eq!(listed(&broker, &replaced, "expired").await, None);

    // Removing the app ends its roles.
    let screen = trust(&broker, &app, AppRole::ApprovalScreen, Window::D1).await;
    sqlx::query("UPDATE trusted_apps SET removed_at = $1")
        .bind(broker.clock.now())
        .execute(&broker.state().pool)
        .await
        .unwrap();
    let shown = listed(&broker, &screen, "revoked").await.unwrap();
    let revoked = format!("Revoked {}", utc(broker.clock.now()));
    assert!(shown.contains(&revoked), "{shown}");
}

/// The role of request `id` ended by itself at `end`, for its agent and in History.
async fn assert_expired(broker: &TestBroker, id: &Id, end: i64) {
    assert_eq!(status(broker, id).await, RequestStatus::Expired);
    let expired = format!("Expired {}", utc(end));
    for outcome in ["", "approved", "expired"] {
        let shown = listed(broker, id, outcome).await.unwrap();
        assert!(shown.contains(&expired), "{outcome}: {shown}");
        assert!(!shown.contains("Revoked"), "{outcome}: {shown}");
    }
    assert_eq!(listed(broker, id, "revoked").await, None);
}

#[tokio::test]
async fn a_role_that_expired_stays_expired_whatever_comes_later() {
    // How long after its end the role is given again, or the app removed.
    for late in [0, 60] {
        let broker = TestBroker::new().await;
        broker.add_agent(AGENT).await;
        let app = TrustedAppKey::new(&broker, "desk-app");
        let end = broker.clock.now() + 86_400;
        let first = trust(&broker, &app, AppRole::Launcher, Window::D1).await;
        broker.clock.advance(86_400 + late);
        assert_expired(&broker, &first, end).await;

        let renewed = trust(&broker, &app, AppRole::Launcher, Window::D1).await;
        let renewed_end = broker.clock.now() + 86_400;
        assert_expired(&broker, &first, end).await;

        broker.clock.advance(86_400 + late);
        sqlx::query("UPDATE trusted_apps SET removed_at = $1")
            .bind(broker.clock.now())
            .execute(&broker.state().pool)
            .await
            .unwrap();
        assert_expired(&broker, &renewed, renewed_end).await;
        assert_expired(&broker, &first, end).await;
    }
}

#[tokio::test]
async fn a_role_that_was_replaced_stays_revoked_past_its_own_end() {
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    let app = TrustedAppKey::new(&broker, "desk-app");
    let replaced = trust(&broker, &app, AppRole::Launcher, Window::D1).await;
    broker.clock.advance(86_399);
    let revoked = format!("Revoked {}", utc(broker.clock.now()));
    trust(&broker, &app, AppRole::Launcher, Window::D30).await;
    broker.clock.advance(86_400);
    assert_eq!(status(&broker, &replaced).await, RequestStatus::Revoked);
    let shown = listed(&broker, &replaced, "revoked").await.unwrap();
    assert!(shown.contains(&revoked), "{shown}");
    assert_eq!(listed(&broker, &replaced, "expired").await, None);
}

/// The proof is bound to the key, the role, the app, the broker and the purpose, and has one
/// encoding.
#[derive(Debug, Clone, Copy)]
enum Change {
    OtherKey,
    OtherRole,
    OtherApp,
    OtherAudience,
    RequestNamespace,
    TrailingByte,
}

#[tokio::test]
async fn an_ask_without_a_proof_by_its_key_is_refused() {
    let broker = TestBroker::new().await;
    let key = broker.add_agent(AGENT).await;
    let app = TrustedAppKey::new(&broker, "desk-app");
    let role = AppRole::Launcher;
    let message = app.message(role);
    let sign = |message: &str| proof_by(&app.key, ENROLMENT_NAMESPACE, message);
    for change in [
        Change::OtherKey,
        Change::OtherRole,
        Change::OtherApp,
        Change::OtherAudience,
        Change::RequestNamespace,
        Change::TrailingByte,
    ] {
        let mut request = app.ask(role, Window::D30);
        let Access::TrustedApp(asked) = &mut request.access else {
            panic!("not a trusted app");
        };
        asked.proof = match change {
            Change::OtherKey => {
                let other = TrustedAppKey::new(&broker, "desk-app");
                proof_by(&other.key, ENROLMENT_NAMESPACE, &message)
            }
            Change::OtherRole => sign(&app.message(AppRole::ApprovalScreen)),
            Change::OtherApp => sign(&message.replace("app:desk-app", "app:other-app")),
            Change::OtherAudience => {
                let audience = broker.state().audience.as_str();
                sign(&message.replace(audience, &"0".repeat(32)))
            }
            Change::RequestNamespace => proof_by(&app.key, "warden-request-v1", &message),
            Change::TrailingByte => {
                use base64::Engine as _;
                use base64::engine::general_purpose::STANDARD;
                let mut blob = STANDARD.decode(sign(&message)).unwrap();
                blob.push(0);
                STANDARD.encode(blob)
            }
        };
        refused(&broker, &key, &request, "the proof is not a signature").await;
    }
    // The same request with its own proof is taken, also by a P-256 key.
    let p256 = TrustedAppKey::with(&broker, "other-app", test_keys::random_key(P256));
    for app in [app, p256] {
        let asked = json!(app.ask(role, Window::D30));
        let created = broker.api_post_json(&key, "/v1/requests", &asked).await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    }
}

#[tokio::test]
async fn a_name_or_key_is_an_agent_or_an_app_never_both() {
    let broker = TestBroker::new().await;
    let key = broker.add_agent(AGENT).await;
    let signer = broker
        .add_signing_agent("signing-agent", Algorithm::Ed25519)
        .await;
    broker.add_agent("old-agent").await;
    let state = broker.state();
    let old: AgentName = "old-agent".parse().unwrap();
    agents::revoke(&state.pool, &old, 1).await.unwrap();
    let ask = |app: TrustedAppKey| app.ask(AppRole::Launcher, Window::D1);

    for name in [AGENT, "old-agent"] {
        let request = ask(TrustedAppKey::new(&broker, name));
        refused(&broker, &key, &request, "an agent has this name").await;
    }
    let request = ask(TrustedAppKey::with(&broker, "desk-app", signer));
    refused(&broker, &key, &request, "this key is of an agent").await;

    // Also the other way around, for an app that is trusted and for one that was removed.
    let app = TrustedAppKey::new(&broker, "desk-app");
    trust(&broker, &app, AppRole::Launcher, Window::D1).await;
    let app_key = AgentPublicKey::parse(&app.public_key()).unwrap();
    let new_key = TrustedAppKey::new(&broker, "unused").public_key();
    let new_key = AgentPublicKey::parse(&new_key).unwrap();
    let name: AgentName = "desk-app".parse().unwrap();
    let other: AgentName = "other-agent".parse().unwrap();
    let agent: AgentName = AGENT.parse().unwrap();
    let (pool, audit) = (&state.pool, &state.audit);
    for removed in [false, true] {
        if removed {
            sqlx::query("UPDATE trusted_apps SET removed_at = 1")
                .execute(pool)
                .await
                .unwrap();
        }
        let refusal = agents::add_audited(pool, audit, &name).await.map(drop);
        assert!(matches!(refusal, Err(AgentError::AlreadyExists)));
        let refusal = agents::add_device(pool, audit, &name).await;
        assert!(matches!(refusal, Err(AgentError::AlreadyExists)));
        let refusal = agents::add_key_audited(pool, audit, &name, &new_key).await;
        assert!(matches!(refusal, Err(AgentError::AlreadyExists)));
        let refusal = agents::add_key_audited(pool, audit, &other, &app_key).await;
        assert!(matches!(refusal, Err(AgentError::KeyTaken)));
        let refusal = agents::set_key_audited(pool, audit, &agent, &app_key, 1).await;
        assert!(matches!(refusal, Err(AgentError::KeyTaken)));
    }
    assert_eq!(count(&broker, "SELECT count(*) FROM agents").await, 3);
}

/// Both asks are fine when they are made, so only the transaction of the second approval can find
/// that the first one took the key.
#[tokio::test]
async fn of_two_asks_with_one_key_only_the_first_is_approved() {
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    let mut passkey = broker.enroll_soft_passkey().await;
    let first = TrustedAppKey::new(&broker, "desk-app");
    let second = TrustedAppKey::with(&broker, "other-app", first.key.clone());
    let mut waiting = Vec::new();
    for app in [&first, &second] {
        let request = app.ask(AppRole::Launcher, Window::D1);
        let (created, token) = broker.create_request(AGENT, request).await;
        let begin = broker.begin_approval(&token, Window::D1).await;
        waiting.push((created.id, token, begin));
    }
    let mut answers = Vec::new();
    for (_, token, begin) in &waiting {
        let (ceremony, credential) = TestBroker::sign(&mut passkey, begin);
        let finished = broker.finish_approval(token, &ceremony, &credential).await;
        answers.push((finished.status, finished.body));
    }
    assert_eq!(answers[0].0, StatusCode::OK, "{}", answers[0].1);
    assert_eq!(answers[1].0, StatusCode::CONFLICT, "{}", answers[1].1);
    assert!(
        answers[1].1.contains("a trusted app with another name"),
        "{}",
        answers[1].1
    );
    assert_eq!(
        status(&broker, &waiting[1].0).await,
        RequestStatus::Pending,
        "nothing was approved"
    );
    assert_eq!(count(&broker, "SELECT count(*) FROM trusted_apps").await, 1);
    assert_eq!(
        count(&broker, "SELECT count(*) FROM trusted_app_roles").await,
        1
    );
    assert_eq!(broker.audit_events("trusted_app_enabled").await.len(), 1);
}

/// An agent can take the name after the ask.
#[tokio::test]
async fn what_changed_since_the_ask_refuses_the_approval() {
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    let app = TrustedAppKey::new(&broker, "desk-app");
    let request = app.ask(AppRole::Launcher, Window::D1);
    let (created, token) = broker.create_request(AGENT, request).await;
    broker.add_agent("desk-app").await;
    let refusal = broker.approve(&token, Window::D1).await;
    assert_eq!(refusal.status, StatusCode::CONFLICT, "{}", refusal.body);
    assert!(refusal.body.contains("an agent has this name"));
    assert_eq!(status(&broker, &created.id).await, RequestStatus::Pending);
    assert_eq!(count(&broker, "SELECT count(*) FROM trusted_apps").await, 0);
    assert_eq!(
        broker.audit_events("trusted_app_enabled").await,
        [] as [Value; 0]
    );
}

#[tokio::test]
async fn no_rule_and_no_set_can_trust_an_app() {
    let broker = TestBroker::new().await;
    let key = broker.add_agent(AGENT).await;
    let app = TrustedAppKey::new(&broker, "desk-app");
    let request = app.ask(AppRole::Launcher, Window::D1);

    let need = json!({"access": request.access, "secs": 86_400});
    let signing = json!({"access": {"kind": "commit_signing"}, "secs": 900});
    let set = json!({"goal": "nightly run", "needs": [signing, need]});
    let asked = broker
        .api_post_json(&key, "/v1/permissions/request", &set)
        .await;
    assert_eq!(asked.status, StatusCode::BAD_REQUEST, "{}", asked.body);
    assert!(
        asked.body.contains("ask for a trusted app on its own"),
        "{}",
        asked.body
    );
    assert_eq!(count(&broker, "SELECT count(*) FROM requests").await, 0);
    assert_eq!(broker.capture.rung().len(), 0);

    // Checking ahead says that the owner has to approve it, also once the app has the role.
    trust(&broker, &app, AppRole::Launcher, Window::D30).await;
    let checked = broker
        .api_post_json(&key, "/v1/permissions/check", &json!({"needs": [need]}))
        .await;
    assert_eq!(
        checked.json(),
        json!({"answers": [{"answer": "needs_approval"}]})
    );

    let (created, token) = broker.create_request(AGENT, request).await;
    let page = broker.get(&format!("/approve/{token}")).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert!(!page.body.contains("Always approve"), "{}", page.body);
    let why = "Trusting an app needs your passkey each time.";
    let review = broker.get(&format!("/approve/{token}/automatic")).await;
    let rule = json!({"agent": AGENT, "repositories": [], "extras": null, "cap": "15m",
        "expires_at": null, "replace": null});
    let input = json!({"rule": rule, "approval": {"token": token, "window": "1d"}});
    let begin = json!({"input": input, "digest": ""});
    let begin = broker.post_json("/automatic/begin", &begin).await;
    for refusal in [review, begin] {
        assert_eq!(refusal.status, StatusCode::CONFLICT, "{}", refusal.body);
        assert!(refusal.body.contains(why), "{}", refusal.body);
    }
    assert_eq!(
        count(&broker, "SELECT count(*) FROM automatic_rules").await,
        0
    );
    assert_eq!(status(&broker, &created.id).await, RequestStatus::Pending);
}

#[tokio::test]
async fn a_second_role_and_a_renewal_leave_one_live_row_for_each_role() {
    let broker = TestBroker::new().await;
    let key = broker.add_agent(AGENT).await;
    let app = TrustedAppKey::new(&broker, "desk-app");
    let first = trust(&broker, &app, AppRole::Launcher, Window::D1).await;
    let screen = trust(&broker, &app, AppRole::ApprovalScreen, Window::D1).await;
    broker.clock.advance(60);
    let renewed = trust(&broker, &app, AppRole::Launcher, Window::D30).await;

    assert_eq!(status(&broker, &first).await, RequestStatus::Revoked);
    let now = broker.clock.now();
    for (id, until) in [(&screen, now - 60 + 86_400), (&renewed, now + 30 * 86_400)] {
        let until = Some(until);
        assert_eq!(status(&broker, id).await, RequestStatus::Allowed { until });
    }
    let live = "SELECT count(*) FROM trusted_app_roles WHERE removed_at IS NULL";
    assert_eq!(count(&broker, live).await, 2);
    let kept = "SELECT count(*) FROM trusted_app_roles";
    assert_eq!(count(&broker, kept).await, 3);
    assert_eq!(count(&broker, "SELECT count(*) FROM trusted_apps").await, 1);

    let other = TrustedAppKey::new(&broker, "desk-app").ask(AppRole::Launcher, Window::D1);
    refused(&broker, &key, &other, "remove the app first").await;

    sqlx::query("UPDATE trusted_apps SET removed_at = $1")
        .bind(now)
        .execute(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(status(&broker, &renewed).await, RequestStatus::Revoked);
    broker.clock.advance(400 * 86_400);
    let again = app.ask(AppRole::Launcher, Window::D1);
    refused(&broker, &key, &again, "never trusted again").await;
    // The name is free for another key.
    let request = TrustedAppKey::new(&broker, "desk-app");
    trust(&broker, &request, AppRole::Launcher, Window::D1).await;
}

/// A client that does not know the kind could not read the list.
#[tokio::test]
async fn an_agent_lists_such_a_request_only_if_it_says_it_knows_the_kind() {
    let broker = TestBroker::new().await;
    let key = broker.add_agent(AGENT).await;
    let info = broker.api_get(&key, "/v1/info").await;
    assert_eq!(info.json()["trusted_apps"], true);
    let app = TrustedAppKey::new(&broker, "desk-app");
    let request = app.ask(AppRole::Launcher, Window::D1);
    broker.create_request(AGENT, request).await;
    for (query, listed) in [
        ("", 0),
        ("?operations=true&permissions=true", 0),
        ("?trusted_apps=true", 1),
    ] {
        let list = broker.api_get(&key, &format!("/v1/requests{query}")).await;
        assert_eq!(list.json().as_array().unwrap().len(), listed, "{query}");
    }
}

const SELF: &str = "/v1/apps/self";

const UNAUTHORIZED: &str = r#"{"error":"unauthorized"}"#;

/// The call `method path` signed by `app` as `desk-app`, with no body.
async fn call(broker: &TestBroker, app: &TrustedAppKey, method: &str, path: &str) -> TestResponse {
    broker
        .api_signed(&app.key, "desk-app", method, path, b"")
        .await
}

#[track_caller]
fn unauthorized(answer: &TestResponse, what: &str) {
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{what}");
    assert_eq!(answer.body, UNAUTHORIZED, "{what}");
}

#[tokio::test]
async fn a_trusted_app_sees_its_live_roles() {
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    for (name, algorithm) in [("desk-app", Algorithm::Ed25519), ("other-app", P256)] {
        let app = TrustedAppKey::with(&broker, name, test_keys::random_key(algorithm));
        trust(&broker, &app, AppRole::ApprovalScreen, Window::D30).await;
        let ends = broker.clock.now() + 30 * 86_400;
        let seen = broker.api_signed(&app.key, name, "GET", SELF, b"").await;
        assert_eq!(seen.status, StatusCode::OK, "{}", seen.body);
        let expected = format!(
            r#"{{"app":"{name}","roles":[{{"role":"approval_screen","ends_at":{ends}}}]}}"#
        );
        assert_eq!(seen.body, expected);
    }
    // An approval that another took the place of is not listed.
    let app = TrustedAppKey::new(&broker, "third-app");
    trust(&broker, &app, AppRole::Launcher, Window::D30).await;
    trust(&broker, &app, AppRole::Launcher, Window::D1).await;
    trust(&broker, &app, AppRole::ApprovalScreen, Window::D30).await;
    let now = broker.clock.now();
    let seen = broker
        .api_signed(&app.key, "third-app", "GET", SELF, b"")
        .await;
    assert_eq!(
        seen.json()["roles"],
        json!([
            {"role": "approval_screen", "ends_at": now + 30 * 86_400},
            {"role": "launcher", "ends_at": now + 86_400},
        ])
    );
}

#[tokio::test]
async fn a_role_ends_at_its_end_and_with_its_app() {
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    let app = TrustedAppKey::new(&broker, "desk-app");
    trust(&broker, &app, AppRole::Launcher, Window::D1).await;
    broker.clock.advance(86_400 - 1);
    let seen = call(&broker, &app, "GET", SELF).await;
    let ends = broker.clock.now() + 1;
    assert_eq!(
        seen.json()["roles"],
        json!([{"role": "launcher", "ends_at": ends}])
    );
    // The app can still learn that it holds no role, so that it can ask again.
    broker.clock.advance(1);
    let seen = call(&broker, &app, "GET", SELF).await;
    assert_eq!(seen.status, StatusCode::OK, "{}", seen.body);
    assert_eq!(seen.body, r#"{"app":"desk-app","roles":[]}"#);

    // Removed while it holds a role: the same answer as for a key that nobody enrolled.
    trust(&broker, &app, AppRole::Launcher, Window::D1).await;
    let seen = call(&broker, &app, "GET", SELF).await;
    assert_eq!(seen.status, StatusCode::OK, "{}", seen.body);
    sqlx::query("UPDATE trusted_apps SET removed_at = $1")
        .bind(broker.clock.now())
        .execute(&broker.state().pool)
        .await
        .unwrap();
    unauthorized(&call(&broker, &app, "GET", SELF).await, "removed");
    let next = TrustedAppKey::new(&broker, "desk-app");
    unauthorized(&call(&broker, &next, "GET", SELF).await, "never enrolled");
    // Another key under the freed name does not bring the old one back.
    trust(&broker, &next, AppRole::Launcher, Window::D1).await;
    let seen = call(&broker, &next, "GET", SELF).await;
    assert_eq!(seen.status, StatusCode::OK, "{}", seen.body);
    unauthorized(&call(&broker, &app, "GET", SELF).await, "replaced");
}

#[tokio::test]
async fn an_app_is_not_an_agent() {
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    let app = TrustedAppKey::new(&broker, "desk-app");
    trust(&broker, &app, AppRole::Launcher, Window::D1).await;
    for (method, path) in [
        ("GET", "/v1/grants"),
        ("GET", "/v1/requests"),
        ("POST", "/v1/requests"),
        ("POST", "/v1/launch/register"),
        // Refused as an app, not as a malformed launch call.
        ("POST", "/v1/launch/register?x=1"),
        ("POST", "/v1/launch/close"),
        ("GET", "/v1/delegate/requests"),
        ("GET", "/v1/offers"),
    ] {
        unauthorized(&call(&broker, &app, method, path).await, path);
    }
    let seen = call(&broker, &app, "GET", SELF).await;
    assert_eq!(seen.status, StatusCode::OK, "{}", seen.body);
}

#[tokio::test]
async fn an_agent_is_not_an_app() {
    let broker = TestBroker::new().await;
    let bearer = broker.add_agent(AGENT).await;
    let key = broker
        .add_signing_agent("signing-agent", Algorithm::Ed25519)
        .await;
    let signed = broker
        .api_signed(&key, "signing-agent", "GET", SELF, b"")
        .await;
    unauthorized(&signed, "a signing agent");
    unauthorized(&broker.api_get(&bearer, SELF).await, "a bearer agent");
    let owner = Request::get(SELF).header("Tailscale-User-Login", TEST_OWNER);
    let owner = broker.api_send(owner.body(Body::empty()).unwrap()).await;
    unauthorized(&owner, "the owner");
}

#[tokio::test]
async fn an_app_call_is_replay_protected() {
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    broker
        .add_signing_agent("signing-agent", Algorithm::Ed25519)
        .await;
    let app = TrustedAppKey::new(&broker, "desk-app");
    let other = TrustedAppKey::new(&broker, "other-app");
    for app in [&app, &other] {
        trust(&broker, app, AppRole::Launcher, Window::D1).await;
    }
    let sign = || {
        let signed = broker.signed_request(&app.key, "desk-app", "GET", SELF, Vec::new());
        signed.into_parts().0.headers
    };
    let send = async |headers: &HeaderMap, target: &str, body: &'static str| {
        let mut request = Request::get(target).body(Body::from(body)).unwrap();
        headers.clone_into(request.headers_mut());
        broker.api_send(request).await
    };

    let once = sign();
    unauthorized(&send(&once, "/v1/apps/self?x=1", "").await, "other target");
    unauthorized(&send(&once, SELF, "{}").await, "other body");
    let seen = send(&once, SELF, "").await;
    assert_eq!(seen.status, StatusCode::OK, "{}", seen.body);
    unauthorized(&send(&once, SELF, "").await, "the same request twice");

    let stale = sign();
    broker.clock.advance(61);
    unauthorized(&send(&stale, SELF, "").await, "61 s late");
    let early = sign();
    broker.clock.advance(-61);
    unauthorized(&send(&early, SELF, "").await, "61 s early");

    for named in ["signing-agent", AGENT, "other-app", "nobody"] {
        let answer = broker.api_signed(&app.key, named, "GET", SELF, b"").await;
        unauthorized(&answer, named);
    }

    // Neither the time of the call nor the end of a role can be judged.
    broker.clock.set(FAR_FUTURE);
    let answer = call(&broker, &app, "GET", SELF).await;
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn a_call_of_an_app_uses_its_nonce_also_where_an_agent_is_asked_for() {
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    let app = TrustedAppKey::new(&broker, "desk-app");
    trust(&broker, &app, AppRole::Launcher, Window::D1).await;
    let nonce = Nonce::random();
    let signed = |target: &str| {
        let parts = SignedRequestParts {
            audience: &broker.state().audience,
            agent: &"desk-app".parse().unwrap(),
            method: "GET",
            target,
            timestamp: broker.clock.now(),
            nonce: &nonce,
            body_sha256: Sha256::digest(b"").into(),
        };
        Request::get(target)
            .header(AGENT_HEADER, "desk-app")
            .header(TIMESTAMP_HEADER, parts.timestamp.to_string())
            .header(NONCE_HEADER, nonce.as_str())
            .header(SIGNATURE_HEADER, request_signature(&app.key, &parts))
            .body(Body::empty())
            .unwrap()
    };
    let stored = async || -> Vec<String> {
        sqlx::query_scalar("SELECT agent FROM agent_nonces WHERE nonce = $1")
            .bind(nonce.as_str())
            .fetch_all(&broker.state().pool)
            .await
            .unwrap()
    };

    let refused = broker.api_send(signed("/v1/grants")).await;
    unauthorized(&refused, "a route for agents");
    assert_eq!(stored().await, ["desk-app"]);
    unauthorized(&broker.api_send(signed("/v1/grants")).await, "repeated");
    // The nonce is used up: a call that would be answered is refused with it.
    unauthorized(&broker.api_send(signed(SELF)).await, "the nonce again");
    assert_eq!(stored().await, ["desk-app"]);
}
