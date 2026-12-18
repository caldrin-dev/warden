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
        serde_json::from_str(include_str!("fixtures/native-v1.json")).unwrap();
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
    assert_eq!(broker.audit_events("request_created").len(), 0);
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
    let token = broker.add_delegate("phone-cards").await;
    let added = broker.audit_events("delegate_added");
    assert_eq!(added.len(), 1, "{added:?}");
    assert_eq!(added[0]["delegate"], "phone-cards");
    let log = std::fs::read_to_string(broker.audit_path()).unwrap();
    assert!(!log.contains(&token));
}
