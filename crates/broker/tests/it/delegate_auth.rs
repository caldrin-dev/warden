//! A delegate is never an agent: agent routes refuse a delegate token, and the
//! delegate API refuses every agent credential, other callers than the owner,
//! and unknown or revoked tokens.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::json;
use warden_broker::testkit::{TEST_OWNER, TestBroker, TestResponse};

const DELEGATE_ROUTE: &str = "/v1/delegate/requests";

#[test]
fn native_request_interoperability() {
    use warden_broker::delegate::valid_envelope;
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/native-v1.json")).unwrap();
    let now = fixture["time"].as_i64().unwrap();
    for (table, expected) in [("valid", true), ("invalid", false)] {
        for row in fixture[table].as_array().unwrap() {
            let mut v = fixture["base"].clone();
            v.as_object_mut()
                .unwrap()
                .extend(row.as_object().unwrap().clone());
            assert_eq!(
                valid_envelope(&serde_json::to_vec(&v).unwrap(), now),
                expected,
                "{row}"
            );
        }
    }
    let mut body = fixture["base"].to_string();
    for t in [1_700_000_000, 1_700_000_299] {
        assert!(valid_envelope(body.as_bytes(), t));
    }
    for t in [i64::MIN, 1_699_999_999, 1_700_000_300, i64::MAX] {
        assert!(!valid_envelope(body.as_bytes(), t));
    }
    let mut padded = body.as_bytes().to_vec();
    padded.resize(16384, b' ');
    assert!(valid_envelope(&padded, now));
    padded.push(b' ');
    assert!(!valid_envelope(&padded, now));
    body.insert_str(1, "\"version\":1,");
    assert!(!valid_envelope(body.as_bytes(), now));
}

/// `GET path` on the agent API with exactly `headers`.
async fn get(broker: &TestBroker, path: &str, headers: &[(&str, &str)]) -> TestResponse {
    let mut req = Request::get(path);
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    broker.api_send(req.body(Body::empty()).unwrap()).await
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

fn assert_unauthorized(response: &TestResponse) {
    assert_eq!(
        response.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        response.body
    );
    assert_eq!(response.json(), json!({"error": "unauthorized"}));
}

#[tokio::test]
async fn a_delegate_reaches_the_delegate_api() {
    let broker = TestBroker::new().await;
    let token = broker.add_delegate("phone-cards").await;

    let response = broker.api_get(&token, DELEGATE_ROUTE).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    assert_eq!(response.json(), json!({"requests": []}));
    assert_eq!(response.header("cache-control"), "no-store");
}

#[tokio::test]
async fn a_delegate_token_is_refused_on_agent_routes() {
    let broker = TestBroker::new().await;
    let token = broker.add_delegate("phone-cards").await;

    assert_unauthorized(&broker.api_get(&token, "/v1/grants").await);
    assert_unauthorized(&broker.api_get(&token, "/v1/requests").await);
    let request = TestBroker::pi_request("look at the logs", warden_broker_proto::Window::M30);
    let created = broker
        .api_post_json(
            &token,
            "/v1/requests",
            &serde_json::to_value(&request).unwrap(),
        )
        .await;
    assert_unauthorized(&created);
    assert_eq!(broker.audit_events("request_created").await.len(), 0);
}

#[tokio::test]
async fn agent_credentials_are_refused_on_the_delegate_api() {
    let broker = TestBroker::new().await;
    let agent_key = broker.add_agent("build-agent").await;
    // The agent key works where it belongs.
    assert_eq!(
        broker.api_get(&agent_key, "/v1/grants").await.status,
        StatusCode::OK
    );

    assert_unauthorized(&broker.api_get(&agent_key, DELEGATE_ROUTE).await);
    let device = get(
        &broker,
        DELEGATE_ROUTE,
        &[
            ("Tailscale-User-Login", TEST_OWNER),
            ("Authorization", "WardenDevice build-agent"),
            (
                "Tailscale-App-Capabilities",
                r#"{"github.com/pecheriere/warden/device":[{"agent":"build-agent"}]}"#,
            ),
        ],
    )
    .await;
    assert_unauthorized(&device);
}

#[tokio::test]
async fn a_delegate_token_with_agent_signing_headers_is_refused() {
    let broker = TestBroker::new().await;
    let token = broker.add_delegate("phone-cards").await;
    let response = get(
        &broker,
        DELEGATE_ROUTE,
        &[
            ("Tailscale-User-Login", TEST_OWNER),
            ("Authorization", &bearer(&token)),
            ("Warden-Agent", "build-agent"),
        ],
    )
    .await;
    assert_unauthorized(&response);
}

#[tokio::test]
async fn a_delegate_must_present_one_token_as_the_owner() {
    let broker = TestBroker::new().await;
    let token = broker.add_delegate("phone-cards").await;
    let authorization = bearer(&token);

    let anonymous = get(
        &broker,
        DELEGATE_ROUTE,
        &[("Authorization", &authorization)],
    )
    .await;
    assert_eq!(
        anonymous.status,
        StatusCode::FORBIDDEN,
        "{}",
        anonymous.body
    );
    let stranger = get(
        &broker,
        DELEGATE_ROUTE,
        &[
            ("Tailscale-User-Login", "mallory@example.com"),
            ("Authorization", &authorization),
        ],
    )
    .await;
    assert_eq!(stranger.status, StatusCode::FORBIDDEN, "{}", stranger.body);

    let twice = get(
        &broker,
        DELEGATE_ROUTE,
        &[
            ("Tailscale-User-Login", TEST_OWNER),
            ("Authorization", &authorization),
            ("Authorization", &authorization),
        ],
    )
    .await;
    assert_unauthorized(&twice);
    assert_unauthorized(
        &get(
            &broker,
            DELEGATE_ROUTE,
            &[("Tailscale-User-Login", TEST_OWNER)],
        )
        .await,
    );
}

#[tokio::test]
async fn unknown_and_revoked_delegates_are_refused() {
    let broker = TestBroker::new().await;
    let token = broker.add_delegate("phone-cards").await;
    let unknown = format!("wdd_{}", "A".repeat(43));
    assert_unauthorized(&broker.api_get(&unknown, DELEGATE_ROUTE).await);

    broker.revoke_delegate("phone-cards").await;
    assert_unauthorized(&broker.api_get(&token, DELEGATE_ROUTE).await);
}

#[tokio::test]
async fn adding_a_delegate_is_audited_without_its_token() {
    let broker = TestBroker::new().await;
    // warden-4pk: the controller already holds its bearer. Even during a
    // stalled append, nobody may authenticate with the new verifier.
    let stall = broker.state().audit.stall_appends(|_| true);
    let enrollment = broker.add_delegate("phone-cards");
    tokio::pin!(enrollment);
    tokio::select! {
        () = stall.until_holding(1) => (),
        _ = &mut enrollment => panic!("enrollment completed before audit"),
    }
    let controllers = warden_broker::delegate::list(&broker.state().pool)
        .await
        .unwrap();
    drop(stall);
    assert_eq!(controllers, []);
    let token = enrollment.await;
    let added = broker.audit_events("delegate_added").await;
    assert_eq!(added.len(), 1, "{added:?}");
    assert_eq!(added[0]["delegate"], "phone-cards");
    let log = warden_broker::testkit::audit_text(&broker.state().pool).await;
    assert!(!log.contains(&token));
}

#[tokio::test]
async fn enrollment_reports_a_racing_operator_separately_from_storage_failure() {
    use warden_broker::audit::AuditLog;
    use warden_broker::delegate::{DelegateError, add_audited, list};
    use warden_broker_proto::DelegateName;

    let broker = TestBroker::new().await;
    let state = broker.state();
    let name = DelegateName::try_from("launcher".to_owned()).unwrap();
    let digest = "a".repeat(64);
    let stall = state.audit.stall_appends(|_| true);
    let adding = add_audited(&state.pool, &state.audit, &name, &digest, 11);
    tokio::pin!(adding);
    tokio::select! {
        () = stall.until_holding(1) => (),
        _ = &mut adding => panic!("enrollment completed before audit"),
    }
    // A second operator can finish while the first log handle is stalled.
    let other = AuditLog::open(&state.pool).await.unwrap();
    add_audited(&state.pool, &other, &name, &"b".repeat(64), 10)
        .await
        .unwrap();
    drop(stall);
    assert!(matches!(adding.await, Err(DelegateError::AlreadyExists)));

    sqlx::query(
        "CREATE TRIGGER fail_add BEFORE INSERT ON delegates
        FOR EACH ROW EXECUTE FUNCTION test_refuse()",
    )
    .execute(&state.pool)
    .await
    .unwrap();
    let second = DelegateName::try_from("second".to_owned()).unwrap();
    let failed = add_audited(&state.pool, &state.audit, &second, &digest, 12).await;
    assert!(matches!(failed, Err(DelegateError::Db(_))));
    let active = list(&state.pool).await.unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].created, 10);
    // Neither failed enrollment left an entry.
    assert_eq!(broker.audit_events("delegate_added").await.len(), 1);
    assert_eq!(broker.audit_events("error").await.len(), 0);
}
