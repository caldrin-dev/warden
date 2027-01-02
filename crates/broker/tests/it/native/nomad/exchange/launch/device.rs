//! Same project and target as the signed fixture, distinct device authority.
use super::{Fixture, Id, StatusCode, TEST_START, TestResponse, Value, json, operation, request};
use axum::body::Body;
use http::Request;
use warden_broker::agents;
use warden_broker_proto::AgentName;

const LOGIN: &str = "WardenDevice workstation";
/// The name of the device.
pub(super) const NAME: &str = "workstation";
/// The header in which Serve says what the peer may be, and that of this device.
pub(super) const CAPABILITY: &str = "tailscale-app-capabilities";
pub(super) const CAP: &str = r#"{"github.com/pecheriere/warden/device":[{"agent":"workstation"}]}"#;

fn call(action: &str) -> http::request::Builder {
    Request::post(format!("/v1/launch/{action}")).header("Content-Type", "application/json")
}

pub(super) async fn post(f: &Fixture, action: &str, body: &Value) -> TestResponse {
    let req = call(action)
        .header("authorization", LOGIN)
        .header("tailscale-app-capabilities", CAP)
        .body(Body::from(body.to_string()))
        .unwrap();
    f.broker.api_send(req).await
}

pub(super) async fn enroll(f: &Fixture) -> AgentName {
    let state = f.broker.state();
    let agent = NAME.parse().unwrap();
    agents::add_device(&state.pool, &state.audit, &agent)
        .await
        .unwrap();
    agent
}

/// Let the device launch what the agent with a key may.
pub(super) async fn allow(f: &Fixture) {
    sqlx::query("INSERT INTO proxy_launcher_policy(agent,fingerprint,project,repository,target,origin)
        SELECT 'workstation','device:workstation',project,repository,target,origin FROM proxy_launcher_policy WHERE agent='launcher'")
        .execute(&f.broker.state().pool).await.unwrap();
}

#[tokio::test]
async fn device_needs_both_serve_and_policy_and_its_calls_are_its_own() {
    let f = Fixture::new().await;
    let broker = &f.broker;
    let state = broker.state();
    let agent = enroll(&f).await;
    let (reference, _, _) = f.propose().await;
    let signed = operation(&reference["operation_b64"]);
    let generation = Id::random();
    let registration = json!({"session":Id::random(),"generation":generation,
        "project":signed.scope().project,"repository":"example/service","target":"scheduler","goal":"inspect jobs"});
    assert_eq!(
        post(&f, "register", &registration).await.status,
        StatusCode::FORBIDDEN
    );
    allow(&f).await;
    for (login, capability) in [
        (LOGIN, None),
        ("WardenDevice launcher", Some(CAP)),
        ("Bearer invalid", Some(CAP)),
    ] {
        let mut req = call("register").header("authorization", login);
        if let Some(value) = capability {
            req = req.header("tailscale-app-capabilities", value);
        }
        let req = req.body(Body::from(registration.to_string())).unwrap();
        assert_eq!(broker.api_send(req).await.status, StatusCode::FORBIDDEN);
    }
    let mut mixed = broker.signed_request(
        &f.key,
        "launcher",
        "POST",
        "/v1/launch/register",
        registration.to_string().into_bytes(),
    );
    mixed
        .headers_mut()
        .insert("authorization", LOGIN.parse().unwrap());
    // The signature middleware rejects mixed credentials before route extraction.
    assert_eq!(
        broker.api_send(mixed).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post(&f, "register", &registration).await.status,
        StatusCode::OK
    );
    let body = json!({"generation":generation, "request":request()});
    let created = post(&f, "create", &body).await;
    assert_eq!(created.json()["status"], "pending");
    let url = broker.capture.next().await.url;
    let page = broker.get(url.path()).await;
    assert!(page.body.contains("Any process on this device"));
    f.approve(url.path()).await;
    let reference = json!({"operation_b64":created.json()["operation_b64"]});
    assert_eq!(
        post(&f, "status", &reference).await.json()["status"],
        "approved"
    );
    assert_eq!(
        f.post("status", &reference).await.status,
        StatusCode::FORBIDDEN
    );
    agents::revoke(&state.pool, &agent, TEST_START)
        .await
        .unwrap();
    assert_eq!(
        post(&f, "status", &reference).await.status,
        StatusCode::FORBIDDEN
    );
}
