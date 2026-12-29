//! Calls to a service by its name: who gets one, with which credential, and what stops it.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use warden_broker::testkit::upstream::{Gate, Scripted};
use warden_broker::testkit::{HttpsUpstream, TestBroker, TestLaunch, TestLauncher};
use warden_broker_proto::Id;
use warden_broker_proto::launch::LIVE_SECS;
use warden_broker_proto::launch::call::CreateCall;
use warden_broker_proto::operation::Digest;

use super::StatusCode;
use super::endings::{APP, Cause, Kind, each_holds, happen, is_left_sent};
use super::github::approver::approved_call_on;
use super::github::held::until_called;
use super::github::{REPOSITORY, approved_as, hand_over, told, wait_for_owner};
use super::launches::{PROJECT, refused};

const SERVICE: &str = "status-api";
const CREDENTIAL: &str = "canary-4f1d7c";
const STATUS: &str = "/v1/status/a";

/// An entry for each of `calls`, a method and a prefix of the service.
pub(super) fn may_call(calls: &[(&str, &str)]) -> Value {
    let entries = calls.iter().map(|(method, prefix)| {
        json!({"project": PROJECT, "repository": REPOSITORY,
               "permission": {"kind": "api", "service": SERVICE, "method": method,
                              "prefix": prefix}})
    });
    entries.collect()
}

/// Have the service of `broker` be `upstream`.
pub(super) fn serves(broker: &TestBroker, upstream: &HttpsUpstream) {
    let policy = upstream.policy(SERVICE);
    broker.backend.set_api_secret(policy, CREDENTIAL);
}

/// What is handed over for a call with `query`, `headers` and `body`.
fn bytes_of(query: &str, headers: &Value, body: &str) -> Vec<u8> {
    let mut payload = json!({"headers": headers});
    if !query.is_empty() {
        payload["query"] = json!(query);
    }
    if !body.is_empty() {
        payload["body_b64"] = json!(STANDARD.encode(body));
    }
    payload.to_string().into_bytes()
}

/// The JSON that asks for the call which `bytes` make: `call` has all but its kind.
fn asks(launch: &TestLaunch, mut call: Value, bytes: &[u8]) -> Value {
    call["kind"] = json!("api");
    json!({
        "generation": launch.generation, "nonce": Id::random(), "repository": REPOSITORY,
        "call": call, "digest": Digest::of(bytes),
    })
}

/// A call of `method` to `path` of the service, with nothing else, and its bytes.
fn plain(launch: &TestLaunch, method: &str, path: &str) -> (Value, Vec<u8>) {
    let bytes = bytes_of("", &json!([]), "");
    let call = json!({
        "service": SERVICE, "method": method, "path": path, "query": "", "headers": [],
        "body": {"bytes": 0, "sha256": Digest::of(b""), "text": ""},
    });
    (asks(launch, call, &bytes), bytes)
}

/// What reads the status, for the matrix of what ends a call.
pub(super) fn reading(launch: &TestLaunch) -> (CreateCall, Vec<u8>) {
    let (asked, bytes) = plain(launch, "GET", STATUS);
    (serde_json::from_value(asked).unwrap(), bytes)
}

/// A broker with the service at `upstream`, and a launch that may read below `/v1/status`.
async fn reader(broker: &TestBroker) -> (TestLauncher<'_>, TestLaunch) {
    let entries = may_call(&[("GET", "/v1/status")]);
    let launcher = TestLauncher::new(broker, APP, &entries).await;
    let launch = launcher.register(&Id::random()).await;
    (launcher, launch)
}

async fn approved_reading(broker: &TestBroker, launch: &TestLaunch) -> (Id, Vec<u8>) {
    let (asked, bytes) = reading(launch);
    (approved_as(broker, launch, &asked).await, bytes)
}

#[tokio::test]
async fn a_named_service_is_called_with_its_credential_and_redacted() {
    let (upstream, other) = (HttpsUpstream::start().await, HttpsUpstream::start().await);
    let broker = TestBroker::new().await;
    serves(&broker, &upstream);
    let policy = other.policy("other-api");
    broker.backend.set_api_secret(policy, "canary-other");
    let launcher = TestLauncher::new(&broker, APP, &may_call(&[("POST", "/echo")])).await;
    let launch = launcher.register(&Id::random()).await;
    let headers = json!([["x-note", "a note"]]);
    let body = r#"{"state":"on"}"#;
    let bytes = bytes_of("limit=5", &headers, body);
    let call = json!({
        "service": SERVICE, "method": "POST", "path": "/echo", "query": "limit=5",
        "headers": headers,
        "body": {"bytes": body.len(), "sha256": Digest::of(body.as_bytes()), "text": body},
    });
    let asked = serde_json::from_value(asks(&launch, call, &bytes)).unwrap();
    let operation = approved_as(&broker, &launch, &asked).await;
    assert!(upstream.received().is_empty());

    let answer = hand_over(&broker, &launch, operation.as_str(), bytes.clone()).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let said = answer.json();
    assert_eq!(said["status"], 200, "{said}");
    let echoed = STANDARD.decode(said["body_b64"].as_str().unwrap()).unwrap();
    for text in [answer.body.as_str(), &String::from_utf8_lossy(&echoed)] {
        assert!(!text.contains(CREDENTIAL), "the answer has the credential");
    }

    let received = upstream.received();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].path_and_query, "/echo?limit=5");
    assert_eq!(
        received[0].headers["authorization"],
        format!("Bearer {CREDENTIAL}")
    );
    assert_eq!(received[0].headers["x-note"], "a note");
    assert!(other.received().is_empty());

    assert_eq!(
        told(&broker, &launch, &operation).await["status"],
        "completed"
    );
    let again = hand_over(&broker, &launch, operation.as_str(), bytes).await;
    refused(&again, StatusCode::CONFLICT, "conflict");
    assert_eq!(upstream.received().len(), 1);
}

#[tokio::test]
async fn a_service_call_outside_method_or_prefix_asks_nobody() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    serves(&broker, &upstream);
    let (_launcher, launch) = reader(&broker).await;
    // The owner is told of the app and its launcher role too.
    let before = broker.capture.rung().len();
    let other = {
        let (mut asked, _) = plain(&launch, "GET", STATUS);
        asked["call"]["service"] = json!("other-api");
        asked
    };
    for asked in [
        plain(&launch, "POST", STATUS).0,
        plain(&launch, "GET", "/v1/statusx").0,
        other,
    ] {
        let answer = launch.post(&broker, "/v1/launch/create", &asked).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        let not_enrolled = json!({"status": "refused", "reason": "not_enrolled"});
        assert_eq!(answer.json(), not_enrolled, "{asked}");
    }
    for path in [
        "/v1/status/../admin",
        "/v1/status/%2e",
        "/v1/status/%2e%2e/admin",
    ] {
        let (asked, _) = plain(&launch, "GET", path);
        let answer = launch.post(&broker, "/v1/launch/create", &asked).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{path}");
        refused(&answer, StatusCode::BAD_REQUEST, "invalid");
    }
    // The launcher gives no credential of its own, whatever the owner would say.
    let (mut asked, _) = plain(&launch, "GET", STATUS);
    asked["call"]["headers"] = json!([["authorization", "Bearer mine"]]);
    let answer = launch.post(&broker, "/v1/launch/create", &asked).await;
    refused(&answer, StatusCode::FORBIDDEN, "denied");
    assert_eq!(broker.capture.rung().len(), before);

    wait_for_owner(&broker, &launch, &reading(&launch).0).await;
    assert_eq!(broker.capture.rung().len(), before + 1);
    assert!(upstream.received().is_empty());
}

/// What an approved call rests on, as it is when the bytes are handed over.
#[tokio::test]
async fn a_service_that_changed_after_the_approval_is_not_called() {
    let (upstream, other) = (HttpsUpstream::start().await, HttpsUpstream::start().await);
    let broker = TestBroker::new().await;
    serves(&broker, &upstream);
    let (launcher, launch) = reader(&broker).await;
    let (operation, bytes) = approved_reading(&broker, &launch).await;
    let using = || hand_over(&broker, &launch, operation.as_str(), bytes.clone());

    serves(&broker, &other);
    refused(&using().await, StatusCode::CONFLICT, "changed");
    broker.backend.remove_api_secret(SERVICE);
    refused(&using().await, StatusCode::CONFLICT, "changed");
    serves(&broker, &upstream);

    let lie = bytes_of("all=1", &json!([]), "");
    let answer = hand_over(&broker, &launch, operation.as_str(), lie).await;
    refused(&answer, StatusCode::BAD_REQUEST, "invalid");

    launcher.enrol(&may_call(&[("GET", "/v1/other")])).await;
    refused(&using().await, StatusCode::FORBIDDEN, "not_enrolled");
    assert_eq!(
        told(&broker, &launch, &operation).await["status"],
        "approved"
    );
    assert!(upstream.received().is_empty() && other.received().is_empty());
}

/// The owner approves what the launcher says of its bytes. A lie shows once the bytes are there, and
/// then nothing is sent. What is true is, also if the owner saw only the size and hash of its body.
#[tokio::test]
async fn a_service_call_that_was_described_falsely_is_not_sent() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    serves(&broker, &upstream);
    let launcher = TestLauncher::new(&broker, APP, &may_call(&[("POST", "/v1")])).await;
    let launch = launcher.register(&Id::random()).await;
    let bytes = bytes_of("on=1", &json!([["x-note", "a note"]]), "a body");
    let size = "a body".len();
    let is = json!({
        "service": SERVICE, "method": "POST", "path": STATUS, "query": "on=1",
        "headers": [["x-note", "a note"]],
        "body": {"bytes": size, "sha256": Digest::of(b"a body")},
    });
    for (field, lie) in [
        ("query", json!("")),
        ("query", json!("on=0")),
        ("headers", json!([])),
        ("headers", json!([["x-note", "another"]])),
        ("headers", json!([["x-note", "a note"], ["x-more", "more"]])),
        (
            "body",
            json!({"bytes": size, "sha256": Digest::of(b"b body"), "text": "b body"}),
        ),
        (
            "body",
            json!({"bytes": size, "sha256": Digest::of(b"b body")}),
        ),
        (
            "body",
            json!({"bytes": 0, "sha256": Digest::of(b""), "text": ""}),
        ),
    ] {
        let mut call = is.clone();
        call[field] = lie;
        let said = call.to_string();
        let asked = serde_json::from_value(asks(&launch, call, &bytes)).unwrap();
        let operation = approved_as(&broker, &launch, &asked).await;
        let answer = hand_over(&broker, &launch, operation.as_str(), bytes.clone()).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{said}");
        refused(&answer, StatusCode::BAD_REQUEST, "invalid");
        assert!(upstream.received().is_empty(), "{said}");
        let cancel = json!({"generation": launch.generation, "operation": operation});
        let answer = launch.post(&broker, "/v1/launch/cancel", &cancel).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    }

    let asked = serde_json::from_value(asks(&launch, is, &bytes)).unwrap();
    let operation = approved_as(&broker, &launch, &asked).await;
    upstream.script_route(STATUS, Scripted::with_body(200, "on"));
    let answer = hand_over(&broker, &launch, operation.as_str(), bytes).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(upstream.received()[0].body, b"a body");
}

#[tokio::test]
async fn a_day_has_its_uses_of_services() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::with_proxy_calls_per_day(1).await;
    serves(&broker, &upstream);
    let (_launcher, launch) = reader(&broker).await;
    let (first, bytes) = approved_reading(&broker, &launch).await;
    let (second, _) = approved_reading(&broker, &launch).await;
    upstream.script_route(STATUS, Scripted::with_body(200, "up"));
    let answer = hand_over(&broker, &launch, first.as_str(), bytes.clone()).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let answer = hand_over(&broker, &launch, second.as_str(), bytes).await;
    refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
    assert_eq!(told(&broker, &launch, &second).await["status"], "approved");
    assert_eq!(upstream.received().len(), 1);
}

/// What ends a call that the service has and did not answer. `None` is the end of its 5 minutes.
const CUTS: [Option<Cause>; 6] = [
    Some(Cause::LaunchClosed),
    Some(Cause::Revoked),
    Some(Cause::AppRemoved),
    Some(Cause::Withdrawn),
    Some(Cause::DeviceRemoved),
    None,
];

#[tokio::test]
async fn a_service_call_cut_in_the_middle_is_uncertain() {
    let cells = CUTS.map(|cut| (format!("{cut:?}"), Box::pin(is_cut(cut))));
    each_holds(cells.into()).await;
}

async fn is_cut(cut: Option<Cause>) {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    serves(&broker, &upstream);
    let (launcher, launch) = reader(&broker).await;
    let approver = match cut {
        Some(Cause::DeviceRemoved) => "a device",
        _ => "a passkey",
    };
    let (asked, bytes) = reading(&launch);
    let (operation, approver) = approved_call_on(approver, &broker, &launch, &asked).await;
    let named = (&launch, &operation);
    let gate = Gate::new();
    upstream.script_route(STATUS, Scripted::with_body(200, "up").held_by(&gate));
    let change = async {
        until_called(&upstream).await;
        if let Some(cause) = cut {
            happen(cause, &launcher, &broker, named, Some(approver)).await;
        } else {
            broker.clock.advance(LIVE_SECS);
        }
    };
    // The answer comes once the broker is done with the call.
    let using = hand_over(&broker, &launch, operation.as_str(), bytes);
    let (answer, ()) = tokio::join!(using, change);
    refused(&answer, StatusCode::BAD_GATEWAY, "uncertain");
    gate.open();
    // The end of the 5 minutes leaves of a spent approval what the loss of its approver does.
    let cause = cut.unwrap_or(Cause::PasskeyRemoved);
    is_left_sent(Kind::Service, &broker, named, cause).await;
    assert_eq!(upstream.received().len(), 1);
    let entries = broker.audit_events("proxy_operation").await;
    let has = |what: &str| entries.iter().any(|entry| entry["outcome"] == what);
    assert!(has("consumed") && !has("completed"), "{entries:?}");
}
