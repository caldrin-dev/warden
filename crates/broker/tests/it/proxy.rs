//! The HTTP proxy route end to end: an agent with an approved api grant asks
//! the broker to call a local HTTPS upstream, which sees the secret; the
//! agent never does.

use std::time::Duration;

use crate::common::quiet;
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Value, json};
use warden_broker::policy::ApiSecretPolicy;
use warden_broker::proxy::ProxyLimits;
use warden_broker::testkit::{HttpsUpstream, TestBroker, TestResponse};
use warden_broker_proto::{Access, AgentName, Id, ProxyResponse, RequestStatus, Window};

mod audit_log;
mod forwarding;
mod grants;
mod limits;
mod policy;
pub(crate) mod trimmed;
mod upgraded;
mod upstream;

/// Has `/`, `+`, `=`, `&` and `~`, which every encoding spells differently.
const SECRET: &str = "pr0xy-Cred/+=en&tial~42";

/// The credential after rotation in 1Password.
const ROTATED: &str = "r0tated-Cred/+=second~99";

struct Setup {
    broker: TestBroker,
    upstream: HttpsUpstream,
    key: String,
    grant: Id,
}

async fn setup() -> Setup {
    setup_with(ProxyLimits::default(), |_| {}).await
}

/// A broker with secret `svc` for a fresh upstream (adjusted by `edit`
/// before approval) and agent `bot` holding an approved 30m grant for it.
async fn setup_with(limits: ProxyLimits, edit: impl FnOnce(&mut ApiSecretPolicy)) -> Setup {
    let broker = TestBroker::with_proxy_limits(limits).await;
    setup_on(broker, edit).await
}

/// Like [`setup`], with each grant held to `limit` calls a day.
async fn setup_daily(limit: u32) -> Setup {
    setup_on(TestBroker::with_proxy_calls_per_day(limit).await, |_| {}).await
}

async fn setup_on(broker: TestBroker, edit: impl FnOnce(&mut ApiSecretPolicy)) -> Setup {
    let upstream = HttpsUpstream::start().await;
    let mut policy = upstream.policy("svc");
    edit(&mut policy);
    broker.backend.set_api_secret(policy, SECRET);
    let key = broker.add_agent("bot").await;
    let grant = approve_api(&broker, "bot", "svc").await;
    Setup {
        broker,
        upstream,
        key,
        grant,
    }
}

/// Have `agent` request api access to `secret` and approve it.
async fn approve_api(broker: &TestBroker, agent: &str, secret: &str) -> Id {
    let req = TestBroker::api_request(secret, "call the test api", Window::M30);
    approve(broker, agent, req).await
}

/// Have `agent` request `methods` (and `path_prefix`) of `secret` and
/// approve it.
async fn approve_scoped(
    broker: &TestBroker,
    agent: &str,
    secret: &str,
    methods: &[&str],
    path_prefix: Option<&str>,
) -> Id {
    let mut req = TestBroker::api_request(secret, "call the test api", Window::M30);
    if let Access::Api {
        methods: wanted,
        path_prefix: prefix,
        ..
    } = &mut req.access
    {
        *wanted = Some(methods.iter().map(|m| (*m).to_owned()).collect());
        *prefix = path_prefix.map(str::to_owned);
    }
    approve(broker, agent, req).await
}

async fn approve(broker: &TestBroker, agent: &str, req: warden_broker_proto::CreateRequest) -> Id {
    let (created, token) = broker.create_request(agent, req).await;
    let done = broker.approve(&token, Window::M30).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let agent = AgentName::try_from(agent.to_owned()).unwrap();
    match broker
        .state()
        .requests
        .status(&agent, &created.id, Duration::ZERO)
        .await
        .unwrap()
    {
        RequestStatus::Approved(view) => view.grant_id,
        other => panic!("expected approved, got {other:?}"),
    }
}

async fn call_as(
    broker: &TestBroker,
    key: &str,
    grant: &Id,
    method: &str,
    url: &str,
    body: Option<&[u8]>,
) -> TestResponse {
    broker
        .api_post_json(
            key,
            &format!("/v1/grants/{grant}/http"),
            &json!({
                "method": method,
                "url": url,
                "headers": [["X-Trace", "1"]],
                "body_b64": body.map(|b| STANDARD.encode(b)),
            }),
        )
        .await
}

async fn get(s: &Setup, path: &str) -> TestResponse {
    call_as(
        &s.broker,
        &s.key,
        &s.grant,
        "GET",
        &s.upstream.url(path),
        None,
    )
    .await
}

/// The proxied response in a 200 from the broker, and its decoded body.
fn proxied(resp: &TestResponse) -> (ProxyResponse, Vec<u8>) {
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let proxied: ProxyResponse = serde_json::from_str(&resp.body).unwrap();
    let body = STANDARD.decode(&proxied.body_b64).unwrap();
    (proxied, body)
}

fn header<'a>(resp: &'a ProxyResponse, name: &str) -> Option<&'a str> {
    resp.headers
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

/// Every form of `value` a leak could take, computed independently of the
/// broker's redaction code.
fn encodings(value: &str) -> Vec<String> {
    let pct = utf8_percent_encode(value, NON_ALPHANUMERIC).to_string();
    let form: String = url::form_urlencoded::byte_serialize(value.as_bytes()).collect();
    vec![
        value.to_owned(),
        STANDARD.encode(value),
        STANDARD_NO_PAD.encode(value),
        URL_SAFE.encode(value),
        URL_SAFE_NO_PAD.encode(value),
        pct.to_ascii_lowercase(),
        pct,
        form,
        serde_json::to_string(value).unwrap().replace('/', "\\/"),
    ]
}

fn leaks(secret: &str) -> Vec<String> {
    let mut all = encodings(secret);
    all.extend(encodings(&format!("Bearer {secret}")));
    all
}

/// `text` holds no form of `secret`.
fn assert_clean(text: &str, secret: &str, what: &str) {
    for leak in leaks(secret) {
        assert!(!text.contains(&leak), "{what} leaks {leak:?}:\n{text}");
    }
}

/// Neither the broker's response (status line aside: headers and the JSON
/// as sent) nor anything decoded from it holds the secret.
fn assert_response_clean(resp: &TestResponse, secret: &str) {
    assert_clean(&resp.body, secret, "wire body");
    for (name, value) in &resp.headers {
        assert_clean(
            &format!("{name}: {}", String::from_utf8_lossy(value.as_bytes())),
            secret,
            "broker header",
        );
    }
    if let Ok(proxied) = serde_json::from_str::<ProxyResponse>(&resp.body) {
        let body = STANDARD.decode(&proxied.body_b64).unwrap();
        assert_clean(&String::from_utf8_lossy(&body), secret, "decoded body");
        for (name, value) in &proxied.headers {
            assert_clean(&format!("{name}: {value}"), secret, "proxied header");
        }
    }
}

/// Audit events of the given types, oldest first.
async fn audit_events(broker: &TestBroker, types: &[&str]) -> Vec<Value> {
    broker
        .audit_entries()
        .await
        .iter()
        .map(|entry| entry["event"].clone())
        .filter(|event| types.iter().any(|t| event["type"] == *t))
        .collect()
}

async fn proxy_calls(broker: &TestBroker) -> Vec<Value> {
    audit_events(broker, &["proxy_call"]).await
}

pub(crate) async fn device_post(broker: &TestBroker, path: &str, body: &Value) -> TestResponse {
    broker
        .api_send(
            http::Request::post(path)
                .header("Authorization", "WardenDevice build-agent")
                .header(
                    "Tailscale-App-Capabilities",
                    r#"{"github.com/pecheriere/warden/device":[{"agent":"build-agent"}]}"#,
                )
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .unwrap(),
        )
        .await
}

#[tokio::test]
async fn device_reads_require_exact_url_and_never_authorize_writes() {
    use warden_broker::agents;
    let broker = TestBroker::new().await;
    let upstream = HttpsUpstream::start().await;
    let state = broker.state();
    let agent = "build-agent".parse().unwrap();
    let url = upstream.url("/v1/hello");
    broker
        .backend
        .set_api_secret(upstream.policy("svc"), SECRET);
    agents::add_device_with_reads(
        &state.pool,
        &state.audit,
        &agent,
        &[format!("svc={url}").parse().unwrap()],
    )
    .await
    .unwrap();
    let mut request =
        serde_json::to_value(TestBroker::api_request("svc", "Check status", Window::H1)).unwrap();
    request["access"]["path_prefix"] = json!("/v1/hello");
    request["access"]["methods"] = json!(["GET"]);
    let first = device_post(&broker, "/v1/requests", &request).await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.body);
    let id = serde_json::from_value(first.json()["id"].clone()).unwrap();
    let RequestStatus::Approved(view) = state
        .requests
        .status(&agent, &id, Duration::ZERO)
        .await
        .unwrap()
    else {
        panic!("expected a read grant")
    };
    assert_eq!(view.not_after - view.not_before, 900);
    let page = broker.get("/grants").await;
    assert!(page.body.contains("Operator-approved GETs"));
    assert!(page.body.contains(&url));
    assert!(!page.body.contains("data-remove-rule"));
    let again = device_post(&broker, "/v1/requests", &request).await;
    assert_eq!(again.json()["id"], first.json()["id"]);
    assert_eq!(broker.capture.rung().len(), 0);
    let path = format!("/v1/grants/{}/http", view.grant_id);
    let ok = json!({"url":url,"method":"GET","headers":[],"body_b64":null});
    for (field, value) in [
        ("method", json!("POST")),
        ("url", json!(format!("{url}/child"))),
        ("url", json!(format!("{url}?other=1"))),
        ("headers", json!([["X-Trace", "abc"]])),
        ("body_b64", json!("AA==")),
    ] {
        let mut bad = ok.clone();
        bad[field] = value;
        assert_eq!(
            device_post(&broker, &path, &bad).await.status,
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(upstream.received().len(), 0);
    let result = device_post(&broker, &path, &ok).await;
    assert_eq!(proxied(&result).1, b"hello from upstream");
    assert_eq!(upstream.received().len(), 1);
    assert_eq!(broker.audit_events("device_read_approved").await.len(), 1);
    request["access"]["methods"] = json!(["POST"]);
    let pending = device_post(&broker, "/v1/requests", &request).await;
    let id = serde_json::from_value(pending.json()["id"].clone()).unwrap();
    assert_eq!(
        state
            .requests
            .status(&agent, &id, Duration::ZERO)
            .await
            .unwrap(),
        RequestStatus::Pending
    );
    state.requests.revoke_agent(&agent).await.unwrap();
    assert_eq!(
        device_post(&broker, &path, &ok).await.status,
        StatusCode::UNAUTHORIZED
    );
}

/// Asking again gives the same grant while it lives, so the refusal must say what gets
/// the device out of that.
#[tokio::test]
async fn a_device_whose_policy_changed_is_told_to_revoke_its_read() {
    let broker = TestBroker::new().await;
    let upstream = HttpsUpstream::start().await;
    let state = broker.state();
    let agent = "build-agent".parse().unwrap();
    let url = upstream.url("/v1/hello");
    let mut policy = upstream.policy("svc");
    broker.backend.set_api_secret(policy.clone(), SECRET);
    warden_broker::agents::add_device_with_reads(
        &state.pool,
        &state.audit,
        &agent,
        &[format!("svc={url}").parse().unwrap()],
    )
    .await
    .unwrap();
    let mut request =
        serde_json::to_value(TestBroker::api_request("svc", "Check status", Window::M15)).unwrap();
    request["access"]["path_prefix"] = json!("/v1/hello");
    request["access"]["methods"] = json!(["GET"]);
    let ask = async || {
        let asked = device_post(&broker, "/v1/requests", &request).await;
        assert_eq!(asked.status, StatusCode::CREATED, "{}", asked.body);
        let id = serde_json::from_value(asked.json()["id"].clone()).unwrap();
        let status = state.requests.status(&agent, &id, Duration::ZERO).await;
        let RequestStatus::Approved(view) = status.unwrap() else {
            panic!("expected a read grant");
        };
        view.grant_id
    };
    let call = async |grant: &Id| {
        let body = json!({"url":url,"method":"GET","headers":[],"body_b64":null});
        device_post(&broker, &format!("/v1/grants/{grant}/http"), &body).await
    };
    let old = ask().await;
    policy.header = "x-api-key".parse().unwrap();
    broker.backend.set_api_secret(policy, SECRET);
    assert_eq!(ask().await, old);
    let refused = call(&old).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(
        refused.json()["error"],
        "policy changed; revoke this grant, then request access again"
    );

    let revoked = device_post(&broker, &format!("/v1/grants/{old}/revoke"), &json!({})).await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT, "{}", revoked.body);
    let new = ask().await;
    assert_ne!(new, old);
    assert_eq!(proxied(&call(&new).await).1, b"hello from upstream");
}

async fn save_device_rule(broker: &TestBroker, token: &str) {
    let mut authenticator = broker.enroll_soft_passkey().await;
    let page = broker.get(&format!("/approve/{token}/automatic")).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let digest = page
        .body
        .split_once("data-digest=\"")
        .unwrap()
        .1
        .split_once('"')
        .unwrap()
        .0;
    let input = json!({
        "approval":{"token":token,"window":"15m"},
        "rule":{"agent":"build-agent","repositories":[],"cap":"15m","extras":null,"expires_at":null,"replace":null}
    });
    let begin = broker
        .post_json("/automatic/begin", &json!({"input":input, "digest":digest}))
        .await;
    let (ceremony, credential) = TestBroker::sign(&mut authenticator, &begin);
    let saved = broker
        .post_json(
            "/automatic/finish",
            &json!({"input":input,"ceremony":ceremony,"credential":credential}),
        )
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
}

#[tokio::test]
async fn device_get_falls_through_to_owner_rule_only_without_an_operator_read() {
    for enrolled in [false, true] {
        let broker = quiet(TestBroker::new()).await;
        let upstream = HttpsUpstream::start().await;
        let state = broker.state();
        let agent = "build-agent".parse().unwrap();
        let url = upstream.url("/v1/hello");
        broker
            .backend
            .set_api_secret(upstream.policy("svc"), SECRET);
        let reads = if enrolled {
            vec![format!("svc={url}").parse().unwrap()]
        } else {
            Vec::new()
        };
        warden_broker::agents::add_device_with_reads(&state.pool, &state.audit, &agent, &reads)
            .await
            .unwrap();
        let mut request = TestBroker::api_request("svc", "Check status", Window::M15);
        if let Access::Api {
            methods,
            path_prefix,
            ..
        } = &mut request.access
        {
            *methods = Some(vec!["GET".to_owned()]);
            *path_prefix = Some("/v1/hello".to_owned());
        }
        // Seed the same owner rule even when the operator also approved
        // this URL. A regular device request would take the operator path.
        let (first, token) = broker.create_request("build-agent", request.clone()).await;
        save_device_rule(&broker, &token).await;
        let RequestStatus::Approved(original) = state
            .requests
            .status(&agent, &first.id, Duration::ZERO)
            .await
            .unwrap()
        else {
            panic!("expected owner approval");
        };
        state
            .requests
            .revoke_grant(&original.grant_id, "owner")
            .await
            .unwrap();

        let next = device_post(&broker, "/v1/requests", &json!(request)).await;
        assert_eq!(next.status, StatusCode::CREATED, "{}", next.body);
        let id = serde_json::from_value(next.json()["id"].clone()).unwrap();
        let RequestStatus::Approved(view) = state
            .requests
            .status(&agent, &id, Duration::ZERO)
            .await
            .unwrap()
        else {
            panic!("expected automatic approval");
        };
        assert_ne!(view.grant_id, original.grant_id);
        assert_eq!(
            broker.audit_events("device_read_approved").await.len(),
            usize::from(enrolled)
        );
        assert_eq!(
            broker.audit_events("automatically_approved").await.len(),
            usize::from(!enrolled)
        );
        let path = format!("/v1/grants/{}/http", view.grant_id);
        let mut call = json!({"url":url,"method":"GET","headers":[],"body_b64":null});
        assert_eq!(
            device_post(&broker, &path, &call).await.status,
            StatusCode::OK
        );
        call["url"] = json!(format!("{url}?page=2"));
        let expected = if enrolled {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::OK
        };
        assert_eq!(device_post(&broker, &path, &call).await.status, expected);
    }
}
