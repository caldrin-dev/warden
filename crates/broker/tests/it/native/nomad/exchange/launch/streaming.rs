//! Use a real HTTP/1 upgrade, including the signed agent middleware and
//! the listener's connection slots. The only external service is local.
use super::{Fixture, Scripted, request, token};
use futures_util::{SinkExt as _, StreamExt as _};
use http::StatusCode;
use serde_json::{Value, json};
use std::net::SocketAddr;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::oneshot,
};
use tokio_tungstenite::{
    WebSocketStream, client_async,
    tungstenite::{Message, client::IntoClientRequest as _},
};
use warden_broker::{
    build_routers,
    requests::sha256_hex,
    serve::{ServeLimits, serve},
};

pub(super) const LOGS: &str = "/v1/client/fs/logs/11111111-1111-4111-8111-111111111111?task=app&type=stdout&plain=true&follow=true&namespace=build&region=west";

pub(super) struct Listener {
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Listener {
    pub(super) async fn shutdown(self) {
        self.stop.send(()).unwrap();
        self.task.await.unwrap();
    }
}

pub(super) async fn listener(f: &Fixture) -> (SocketAddr, Listener) {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = tcp.local_addr().unwrap();
    let (stop, stopping) = oneshot::channel();
    let (api, _) = build_routers(f.broker.state().clone());
    let task = tokio::spawn(serve("stream-test", tcp, api, ServeLimits::API, async {
        let _ = stopping.await;
    }));
    (address, Listener { stop, task })
}

pub(super) async fn open(f: &Fixture, addr: SocketAddr, sign: &str) -> WebSocketStream<TcpStream> {
    let path = format!("/v1/launch/stream/{}", sha256_hex(sign));
    let request = match &f.credential {
        Some(shown) => f.shown(shown, "GET", &path, &Value::Null),
        None => f
            .broker
            .signed_request(&f.key, f.agent.as_str(), "GET", &path, Vec::new()),
    };
    let mut upgrade = format!("ws://{addr}{path}").into_client_request().unwrap();
    upgrade.headers_mut().extend(request.headers().clone());
    let stream = TcpStream::connect(addr).await.unwrap();
    client_async(upgrade, stream).await.unwrap().0
}

pub(super) async fn approved(f: &Fixture, transport: &str, path: &str) -> (Value, Value) {
    let mut raw = request();
    raw["path_and_query"] = json!(path);
    raw["transport"] = json!(transport);
    let (reference, url, _) = f.propose_request(&raw).await;
    f.approve(&url).await;
    let execute = json!({"operation_b64":reference["operation_b64"],"request":raw});
    (reference, execute)
}

pub(super) async fn control(ws: &mut WebSocketStream<TcpStream>) -> Value {
    loop {
        match ws.next().await.unwrap().unwrap() {
            Message::Text(msg) => return serde_json::from_str(&msg).unwrap(),
            Message::Pong(_) => {}
            _ => panic!("missing control"),
        }
    }
}

#[tokio::test]
async fn stream_review_requires_an_opening_that_fits_the_message_limit() {
    // warden-wnic.13: measure the actual wire JSON including its envelope.
    let f = Fixture::new().await;
    let mut raw = request();
    raw["path_and_query"] = json!(LOGS);
    raw["headers"]
        .as_array_mut()
        .unwrap()
        .push(json!(["x", ""]));
    let (reference, _, _) = f.propose_request(&raw).await;
    for (size, status) in [(65_536, StatusCode::OK), (65_537, StatusCode::FORBIDDEN)] {
        raw["headers"][1] = json!(["x", ""]);
        let mut opening = json!({"operation_b64":reference["operation_b64"],"request":raw});
        let extra = size - opening.to_string().len();
        raw["headers"][1] = json!(["x".repeat(1 + extra % 4), "YWFh".repeat(extra / 4)]);
        opening["request"] = raw.clone();
        assert_eq!(opening.to_string().len(), size);
        let result = f
            .post("create", &json!({"generation":f.generation,"request":raw}))
            .await;
        assert_eq!(result.status, status);
    }
    assert_eq!(f.broker.capture.rung().len(), 2);
}

#[tokio::test]
async fn ordinary_approval_cannot_be_spent_on_a_stream() {
    let f = Fixture::new().await;
    let (addr, listener) = listener(&f).await;
    let (reference, execute) = approved(&f, "http", "/v1/jobs").await;
    let exact = execute.to_string();
    let mut ws = open(&f, addr, &exact).await;
    ws.send(Message::Text(exact.into())).await.unwrap();
    assert!(!matches!(
        ws.next().await,
        Some(Ok(Message::Text(_) | Message::Binary(_)))
    ));
    assert!(f.upstream.received().is_empty());
    assert_eq!(
        f.post("status", &reference).await.json()["status"],
        "approved"
    );
    listener.shutdown().await;
}

/// What ends a stream that the provider keeps open.
#[derive(Debug, Clone, Copy)]
enum End {
    Revoked,
    TimeOver,
}

#[tokio::test]
async fn revoking_a_stalled_stream_after_head_closes_without_end() {
    Box::pin(stalled_stream_ends_with(End::Revoked)).await;
}

#[tokio::test]
async fn a_stream_ends_5_minutes_after_approval() {
    Box::pin(stalled_stream_ends_with(End::TimeOver)).await;
}

async fn stalled_stream_ends_with(end: End) {
    let _often = warden_broker::testkit::look_at_calls_every(50);
    let f = Fixture::new().await;
    let (addr, listener) = listener(&f).await;
    let (_, execute) = approved(&f, "http", LOGS).await;
    if matches!(end, End::TimeOver) {
        f.broker.clock.advance(299);
    }
    f.upstream.script_route(
        "/v1/acl/login",
        Scripted::with_body(200, f.token().to_string()),
    );
    let mut stalled = Scripted::with_body(200, "");
    stalled.stall_body = true;
    f.upstream.script_route(LOGS, stalled);
    let exact = execute.to_string();
    let mut ws = open(&f, addr, &exact).await;
    ws.send(Message::Text(exact.into())).await.unwrap();
    assert_eq!(control(&mut ws).await["status"], 200);
    match end {
        End::Revoked => f.revoke(&execute["operation_b64"]).await,
        End::TimeOver => f.broker.clock.advance(1),
    }
    let closed = tokio::time::timeout(warden_broker::test_wait::HANG, ws.next())
        .await
        .unwrap();
    assert!(!matches!(
        closed,
        Some(Ok(Message::Text(_) | Message::Binary(_)))
    ));
    listener.shutdown().await;
}

#[tokio::test]
async fn signed_upgrade_requires_exact_first_frame_and_confirms_completion() {
    let f = Fixture::new().await;
    let (addr, listener) = listener(&f).await;
    let (reference, execute) = approved(&f, "http", LOGS).await;
    assert_eq!(f.post("use", &execute).await.status, StatusCode::FORBIDDEN);
    let exact = execute.to_string();
    let mut changed = open(&f, addr, &exact).await;
    changed
        .send(Message::Text(format!("{exact} ").into()))
        .await
        .unwrap();
    assert!(!matches!(
        changed.next().await,
        Some(Ok(Message::Text(_) | Message::Binary(_)))
    ));
    assert!(f.upstream.received().is_empty());
    assert_eq!(
        f.post("status", &reference).await.json()["status"],
        "approved"
    );

    f.upstream.script_route(
        "/v1/acl/login",
        Scripted::with_body(200, token().to_string()),
    );
    f.upstream
        .script_route(LOGS, Scripted::with_body(200, "running\n"));
    let mut ws = open(&f, addr, &exact).await;
    // warden-wnic.13: a heartbeat must not abort the in-flight spend.
    ws.feed(Message::Text(exact.into())).await.unwrap();
    ws.send(Message::Ping(axum::body::Bytes::new()))
        .await
        .unwrap();
    let head = control(&mut ws).await;
    assert_eq!(head["kind"], "head");
    assert_eq!(head["status"], 200);
    let mut bytes = Vec::new();
    while let Some(frame) = ws.next().await {
        match frame.unwrap() {
            Message::Binary(data) => bytes.extend_from_slice(&data),
            Message::Text(msg) => {
                assert_eq!(
                    serde_json::from_str::<Value>(&msg).unwrap(),
                    json!({"kind":"end"})
                );
                assert_eq!(bytes, b"running\n");
                assert_eq!(
                    f.post("status", &reference).await.json()["status"],
                    "completed"
                );
                assert!(!f.broker.holds_calls());
                listener.shutdown().await;
                return;
            }
            _ => break,
        }
    }
    panic!("missing stream confirmation")
}

#[tokio::test]
async fn history_says_that_nomad_refused_a_stream() {
    let f = Fixture::new().await;
    let (addr, listener) = listener(&f).await;
    let (_, execute) = approved(&f, "http", LOGS).await;
    f.upstream.script_route(
        "/v1/acl/login",
        Scripted::with_body(200, token().to_string()),
    );
    f.upstream.script_route(LOGS, Scripted::status(403));
    let exact = execute.to_string();
    let mut ws = open(&f, addr, &exact).await;
    ws.send(Message::Text(exact.into())).await.unwrap();
    assert_eq!(control(&mut ws).await["status"], 403);
    assert_eq!(control(&mut ws).await["kind"], "end");
    let page = super::access::history(&f).await;
    assert!(
        page.contains("<span>Nomad refused it (403)</span>"),
        "{page}"
    );
    listener.shutdown().await;
}

#[tokio::test]
async fn exec_bridges_one_binary_input_to_a_tls_websocket() {
    const EXEC: &str = "/v1/client/allocation/11111111-1111-4111-8111-111111111111/exec?namespace=build&region=west&task=app&tty=false&command=%5B%22pwd%22%5D";
    let f = Fixture::new().await;
    let (addr, listener) = listener(&f).await;
    let (_, execute) = approved(&f, "web_socket", &format!("{EXEC}&stdin=true")).await;
    f.upstream.script_route(
        "/v1/acl/login",
        Scripted::with_body(200, token().to_string()),
    );
    f.upstream.script_route(
        EXEC,
        Scripted::with_body(101, r#"{"exited":true,"result":{"exit_code":7}}"#),
    );
    let exact = execute.to_string();
    let mut ws = open(&f, addr, &exact).await;
    ws.send(Message::Text(exact.into())).await.unwrap();
    assert_eq!(control(&mut ws).await["status"], 101);
    ws.send(Message::binary(br#"{"stdin":{"data":"aGk="}}"#.to_vec()))
        .await
        .unwrap();
    let Message::Binary(reply) = ws.next().await.unwrap().unwrap() else {
        panic!("expected exec reply")
    };
    assert_eq!(
        serde_json::from_slice::<Value>(&reply).unwrap()["result"]["exit_code"],
        7
    );
    assert_eq!(control(&mut ws).await["kind"], "end");
    listener.shutdown().await;
}

#[tokio::test]
async fn upgrade_requires_launcher_identity_and_no_browser_or_subprotocol() {
    let f = Fixture::new().await;
    let (addr, listener) = listener(&f).await;
    let other = f
        .broker
        .add_signing_agent("other", ssh_key::Algorithm::Ed25519)
        .await;
    let path = format!("/v1/launch/stream/{}", sha256_hex("{}"));
    for (key, agent, extra) in [
        (&other, "other", None),
        (
            &f.key,
            "launcher",
            Some(("origin", "https://other.example")),
        ),
        (
            &f.key,
            "launcher",
            Some(("sec-websocket-protocol", "other")),
        ),
    ] {
        let signed = f
            .broker
            .signed_request(key, agent, "GET", &path, Vec::new());
        let mut upgrade = format!("ws://{addr}{path}").into_client_request().unwrap();
        upgrade.headers_mut().extend(signed.headers().clone());
        if let Some((name, value)) = extra {
            upgrade.headers_mut().insert(name, value.parse().unwrap());
        }
        let stream = TcpStream::connect(addr).await.unwrap();
        let Err(tokio_tungstenite::tungstenite::Error::Http(response)) =
            client_async(upgrade, stream).await
        else {
            panic!("expected HTTP refusal before switching protocols");
        };
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    listener.shutdown().await;
}

#[tokio::test]
async fn listener_shutdown_stops_a_waiting_upgrade() {
    let f = Fixture::new().await;
    let (addr, stop) = listener(&f).await;
    let mut ws = open(&f, addr, "{}").await;
    stop.shutdown().await;
    assert!(!matches!(
        tokio::time::timeout(std::time::Duration::from_secs(2), ws.next())
            .await
            .unwrap(),
        Some(Ok(Message::Text(_) | Message::Binary(_)))
    ));
}

/// Only a call to AWS has a host.
#[tokio::test]
async fn a_host_is_refused_when_a_call_of_another_launch_is_used() {
    let f = Fixture::new().await;
    let (reference, mut execute) = approved(&f, "http", "/v1/jobs").await;
    execute["request"]["host"] = json!("iam.amazonaws.com");
    let refused = f.post("use", &execute).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert!(f.upstream.received().is_empty());
    assert_eq!(
        f.post("status", &reference).await.json()["status"],
        "approved"
    );
}

/// A stream has no status to answer with once it is open: it ends, and the approval is not spent.
#[tokio::test]
async fn a_host_is_refused_when_a_call_of_another_launch_is_streamed() {
    let f = Fixture::new().await;
    let (addr, listener) = listener(&f).await;
    let (reference, mut execute) = approved(&f, "http", LOGS).await;
    execute["request"]["host"] = json!("iam.amazonaws.com");
    let exact = execute.to_string();
    let mut ws = open(&f, addr, &exact).await;
    ws.send(Message::Text(exact.into())).await.unwrap();
    assert!(!matches!(
        ws.next().await,
        Some(Ok(Message::Text(_) | Message::Binary(_)))
    ));
    assert!(f.upstream.received().is_empty());
    assert_eq!(
        f.post("status", &reference).await.json()["status"],
        "approved"
    );
    listener.shutdown().await;
}
