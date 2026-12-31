//! The credential of a launch that a trusted device registered: as for the registration, Serve has to
//! say that the call comes from that device. Only what ends something needs the credential alone.

use axum::body::Body;
use futures_util::{SinkExt as _, StreamExt as _};
use http::{HeaderValue, Request};
use tokio_tungstenite::tungstenite::Message;
use warden_broker::requests::sha256_hex;
use warden_broker_proto::AgentName;

use super::credential::{call, calls, is_denied, lease_end, only_ends, recorded, register};
use super::device::{CAP, CAPABILITY};
use super::streaming::{self, LOGS, control, listener, open};
use super::{Fixture, Id, Scripted, StatusCode, TEST_START, Value, json, request};

/// The launch of a device, which has a credential.
async fn launched() -> Fixture {
    let mut f = Fixture::of(true).await;
    f.registration["protocol"] = json!(3);
    f.generation = Id::random();
    f.registration["generation"] = json!(f.generation);
    register(&mut f).await;
    f
}

/// A call to `path` by the credential of `f`, with each of `capabilities` as Serve would set it.
fn from_peer(
    f: &Fixture,
    capabilities: &[&'static str],
    method: &str,
    path: &str,
    body: &Value,
) -> Request<Body> {
    let mut call = call(f.credential.as_deref().unwrap(), method, path, body);
    for capability in capabilities {
        let value = HeaderValue::from_static(capability);
        call.headers_mut().append(CAPABILITY, value);
    }
    call
}

const OTHER: &str = r#"{"github.com/pecheriere/warden/device":[{"agent":"other"}]}"#;
const BOTH: &str =
    r#"{"github.com/pecheriere/warden/device":[{"agent":"workstation"},{"agent":"other"}]}"#;

#[tokio::test]
async fn a_devices_credential_is_refused_from_elsewhere_on_every_route() {
    let f = launched().await;
    let (reference, url, _) = f.propose().await;
    f.approve(&url).await;
    let send = json!({"operation_b64": reference["operation_b64"], "request": request()});
    let stream = format!("stream/{}", sha256_hex("{}"));
    let mut routes: Vec<(&str, &str, Value)> = calls(&f, &send)
        .into_iter()
        .filter(|(action, _)| !only_ends(action))
        .map(|(action, body)| ("POST", action, body))
        .collect();
    routes.push(("POST", "renew", json!({})));
    routes.push(("GET", &stream, Value::Null));
    assert_eq!(routes.len(), 8);
    // Late enough for a renewal to change something.
    f.broker.clock.advance(240);
    let other: AgentName = "other".parse().unwrap();
    let state = f.broker.state();
    warden_broker::agents::add_device(&state.pool, &state.audit, &other)
        .await
        .unwrap();
    let before = recorded(&f).await;
    for (method, action, body) in routes {
        let path = format!("/v1/launch/{action}");
        for capabilities in [
            &[][..],
            &[OTHER],
            &[BOTH],
            &[CAP, CAP],
            &[CAP, OTHER],
            &["{}"],
        ] {
            let req = from_peer(&f, capabilities, method, &path, &body);
            let answer = f.broker.api_send(req).await;
            is_denied(&answer, &format!("{action} {capabilities:?}"));
        }
    }
    assert_eq!(recorded(&f).await, before);
    assert_eq!(lease_end(&f).await, TEST_START + 900);
    assert!(f.upstream.received().is_empty());
    // The device itself goes on as before.
    assert_eq!(f.status(&reference).await, "approved");
    f.renew().await;
    assert_eq!(lease_end(&f).await, TEST_START + 1140);
}

#[tokio::test]
async fn a_devices_credential_streams_for_the_device() {
    let f = launched().await;
    let (addr, listener) = listener(&f).await;
    let (reference, exact) = streaming::approved(&f, "http", LOGS).await;
    let login = Scripted::with_body(200, f.token().to_string());
    f.upstream.script_route("/v1/acl/login", login);
    f.upstream
        .script_route(LOGS, Scripted::with_body(200, "running\n"));
    let exact = exact.to_string();
    let mut ws = open(&f, addr, &exact).await;
    ws.send(Message::Text(exact.into())).await.unwrap();
    assert_eq!(control(&mut ws).await["status"], 200);
    let logs = ws.next().await.unwrap().unwrap();
    assert_eq!(logs, Message::Binary(b"running\n"[..].into()));
    assert_eq!(control(&mut ws).await["kind"], "end");
    assert_eq!(f.status(&reference).await, "completed");
    listener.shutdown().await;
}

/// A launcher whose device lost the capability can still end what it asked for.
#[tokio::test]
async fn a_devices_credential_ends_things_from_anywhere() {
    let f = launched().await;
    let (cancelled, _, _) = f.propose().await;
    let (abandoned, url, _) = f.propose().await;
    f.approve(&url).await;
    let post = async |action: &str, body: &Value| {
        let path = format!("/v1/launch/{action}");
        let req = from_peer(&f, &[], "POST", &path, body);
        f.broker.api_send(req).await
    };
    for (action, reference, status) in [
        ("cancel", &cancelled, "cancelled"),
        ("abandon", &abandoned, "revoked"),
    ] {
        let answer = post(action, reference).await;
        assert_eq!(answer.status, StatusCode::OK, "{action}: {}", answer.body);
        assert_eq!(answer.json()["status"], status, "{action}");
    }
    let closed = post("close", &json!({"generation": f.generation})).await;
    assert_eq!(closed.status, StatusCode::NO_CONTENT, "{}", closed.body);
    is_denied(&f.post("renew", &json!({})).await, "closed");
}

/// Serve can set the header for any peer, and it says nothing of an agent with a key.
#[tokio::test]
async fn an_agent_with_a_key_needs_no_capability() {
    let f = Fixture::speaking(Some(3)).await;
    let (reference, _, _) = f.propose().await;
    for capabilities in [&[][..], &[OTHER]] {
        let path = "/v1/launch/status";
        let req = from_peer(&f, capabilities, "POST", path, &reference);
        let answer = f.broker.api_send(req).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    }
}
