//! Same project and target as the signed fixture, distinct device authority.
use super::{
    Fixture, Id, Operation, STANDARD, StatusCode, TEST_START, TestResponse, Value, automatic, json,
    request,
};
use axum::body::Body;
use base64::Engine as _;
use http::Request;
use warden_broker::agents;
use warden_broker_proto::AgentName;

const LOGIN: &str = "WardenDevice workstation";
const CAP: &str = r#"{"github.com/pecheriere/warden/device":[{"agent":"workstation"}]}"#;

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
    let agent = "workstation".parse().unwrap();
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
async fn device_needs_both_serve_and_policy_and_cannot_borrow_signed_rules() {
    let f = Fixture::new().await;
    let broker = &f.broker;
    let state = broker.state();
    let agent = enroll(&f).await;
    let (reference, url, digest) = f.propose().await;
    automatic::save(&f, &url, &digest, false).await;
    let signed = Operation::parse(
        &STANDARD
            .decode(reference["operation_b64"].as_str().unwrap())
            .unwrap(),
        TEST_START,
    )
    .unwrap();
    let generation = Id::random();
    let mut registration = json!({"session":Id::random(),"generation":generation,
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
    let op = Operation::parse(
        &STANDARD
            .decode(created.json()["operation_b64"].as_str().unwrap())
            .unwrap(),
        TEST_START,
    )
    .unwrap();
    let url = broker.capture.next().await.url;
    assert!(broker.get(url.path()).await.body.contains("Device-wide"));
    automatic::save(&f, url.path(), &op.digest().to_string(), false).await;
    assert!(broker.get("/grants").await.body.contains("Device-wide"));
    registration["generation"] = json!(Id::random());
    registration["session"] = json!(Id::random());
    assert_eq!(
        post(&f, "register", &registration).await.status,
        StatusCode::OK
    );
    let repeat = json!({"generation":registration["generation"], "request":request()});
    let approved = post(&f, "create", &repeat).await;
    assert_eq!(approved.json()["status"], "approved");
    let reference = json!({"operation_b64":approved.json()["operation_b64"]});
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
