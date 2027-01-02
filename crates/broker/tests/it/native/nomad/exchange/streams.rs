use super::{
    Ledger, PathAndQuery, Request, Scripted, TOKEN, Transport, approved, classify, jobs, setup,
    token,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use tokio::sync::mpsc;
use warden_broker::operation::nomad::{Frame, stream};

const EXEC: &str = "/v1/client/allocation/11111111-1111-4111-8111-111111111111/exec?namespace=build&region=west&task=app&tty=false&command=%5B%22pwd%22%5D";
const LOGS: &str = "/v1/client/fs/logs/11111111-1111-4111-8111-111111111111?namespace=build&region=west&task=app&type=stdout&follow=true";

fn request(path: &PathAndQuery) -> Request<'_> {
    Request {
        transport: if path.path().ends_with("/exec") {
            Transport::WebSocket
        } else {
            Transport::Http
        },
        ..jobs(path)
    }
}

#[test]
fn stream_approval_pins_command_input_and_task() {
    let plain = classify(request(&EXEC.parse().unwrap())).unwrap();
    let interactive = classify(request(&format!("{EXEC}&stdin=true").parse().unwrap())).unwrap();
    assert_ne!(plain.authority, interactive.authority);
    assert!(interactive.effects.contains("pwd"));
    for path in [
        format!("{EXEC}&stdin=true&stdin=true"),
        format!("{EXEC}&command=other"),
        format!("{EXEC}&task=other"),
        EXEC.replace("tty=false", "tty=true"),
        EXEC.replace("pwd", "%5Cu202e"),
        format!("{LOGS}&type=stderr"),
        format!("{LOGS}&plain=yes"),
    ] {
        assert!(classify(request(&path.parse().unwrap())).is_err());
    }
}

// Share the database inside one table only. Every row still needs its own
// approval, dispatch deadline, and upstream response.
async fn sender(initial: &str) -> impl AsyncFnMut(&str, Scripted, &str) -> (bool, Vec<Frame>) {
    use warden_broker::requests::Clock as _;
    let (server, upstream, broker, base, _) = setup(request(&initial.parse().unwrap())).await;
    async move |path: &str, reply: Scripted, stdin: &str| {
        let _keep_alive = &server;
        let path: PathAndQuery = path.parse().unwrap();
        let request = request(&path);
        let policy = classify(request).unwrap();
        let mut scope = base.clone();
        scope.operation = super::Id::random();
        scope.nonce = super::Id::random();
        scope.authority = policy.authority;
        scope.output = policy.output;
        scope.issued = broker.clock.now();
        // warden-wnic.12: active streams outlive the initial dispatch deadline.
        scope.dispatch_before = scope.issued + 60;
        scope.end_before = scope.issued + 300;
        let elapsed = scope.issued - base.issued;
        let mut login = token();
        login["CreateTime"] = super::time(elapsed).into();
        login["ExpirationTime"] = super::time(elapsed + 120).into();
        let ledger = Ledger::new(broker.state());
        let op = approved(&broker, &scope, request).await;
        upstream.script_route("/v1/acl/login", Scripted::with_body(200, login.to_string()));
        let revoke_after_head = reply.stall_body;
        upstream.script_route(path.as_str().trim_end_matches("&stdin=true"), reply);
        let dispatch = ledger.consume(&op, &scope, request).await.unwrap();
        let (tx, input) = mpsc::channel(1);
        let (output, mut rx) = mpsc::channel(2);
        let run = dispatch.run(
            || async { Some(scope.clone()) },
            async |guard| stream(guard, request, input, output).await,
        );
        let receive = async {
            let mut frames = Vec::new();
            while let Some(frame) = rx.recv().await {
                if revoke_after_head && matches!(frame, Frame::Head { .. }) {
                    ledger.revoke(&op).await.unwrap();
                } else if matches!(frame, Frame::Head { status: 101, .. }) {
                    broker.clock.advance(60);
                    tx.send(stdin.as_bytes().to_vec()).await.unwrap();
                }
                frames.push(frame);
            }
            frames
        };
        let (result, frames) = tokio::join!(run, receive);
        (result.is_ok(), frames)
    }
}

#[tokio::test]
async fn revocation_stops_stalled_log_stream() {
    let _often = warden_broker::testkit::look_at_calls_every(50);
    let mut send = sender(LOGS).await;
    let mut response = Scripted::status(200);
    response.stall_body = true;
    // Boxed, as it is large.
    let sending = Box::pin(send(LOGS, response, ""));
    let (ok, frames) = tokio::time::timeout(warden_broker::test_wait::HANG, sending)
        .await
        .unwrap();
    assert!(!ok);
    assert!(matches!(
        frames.as_slice(),
        [Frame::Head { status: 200, .. }]
    ));
}

#[tokio::test]
async fn exec_requires_explicit_interactive_permission_before_sending_input() {
    let reply = || Scripted::with_body(101, r#"{"exited":true,"result":{"exit_code":7}}"#);
    let bytes = r#"{"stdin":{"data":"aGk="}}"#;
    let close = r#"{"stdin":{"close":true}}"#;
    let interactive = format!("{EXEC}&stdin=true");
    let tty = interactive.replace("tty=false", "tty=true");
    let resize = r#"{"tty_size":{"height":30,"width":100}}"#;
    let mut send = sender(EXEC).await;
    for (url, data, ok) in [
        (EXEC, close, true),
        (EXEC, bytes, false),
        (EXEC, r#"{"STDIN":{"data":"aGk="}}"#, false),
        (&interactive, bytes, true),
        (
            &interactive,
            r#"{"stdin":{"data":"aGk=","close":true}}"#,
            false,
        ),
        (&interactive, resize, false),
        (&tty, resize, true),
    ] {
        let scripted = if ok {
            let expected = if data == bytes {
                r#"{"stdin":{"data":"aGk=","close":false}}"#
            } else {
                data
            };
            reply().header("expected-input", expected)
        } else {
            reply()
        };
        let (success, frames) = send(url, scripted, data).await;
        assert_eq!(success, ok);
        if ok {
            let [
                Frame::Head { status: 101, .. },
                Frame::Data(output),
                Frame::End,
            ] = frames.as_slice()
            else {
                panic!("missing exec result")
            };
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(output).unwrap()["result"]["exit_code"],
                7
            );
        } else {
            assert!(matches!(
                frames.as_slice(),
                [Frame::Head { status: 101, .. }]
            ));
        }
    }
}

#[tokio::test]
async fn stock_nomad_omits_zero_exit_code_but_requires_the_terminal_result() {
    // warden-wnic.18: stock Nomad 2.1.1 uses the protobuf JSON zero value.
    let close = r#"{"stdin":{"close":true}}"#;
    let mut send = sender(EXEC).await;
    let (ok, frames) = send(
        EXEC,
        Scripted::with_body(101, r#"{"exited":true,"result":{}}"#),
        close,
    )
    .await;
    assert!(ok);
    let [
        Frame::Head { status: 101, .. },
        Frame::Data(data),
        Frame::End,
    ] = frames.as_slice()
    else {
        panic!("missing terminal sequence")
    };
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(data).unwrap(),
        serde_json::json!({"exited":true,"result":{"exit_code":0}})
    );
}

#[tokio::test]
async fn exec_counts_all_upstream_frames_against_one_mib() {
    // Sixteen valid 64 KiB heartbeat messages consume the entire budget.
    // The tiny normalized output must not make room for a final exit.
    let heartbeat = format!("{{}}{}\n", " ".repeat(65534));
    let exit = r#"{"exited":true,"result":{"exit_code":0}}"#;
    let close = r#"{"stdin":{"close":true}}"#;
    let script = heartbeat.repeat(16) + exit;
    let mut send = sender(EXEC).await;
    let (ok, frames) = send(EXEC, Scripted::with_body(101, script), close).await;
    assert!(!ok);
    assert!(matches!(
        frames.first(),
        Some(Frame::Head { status: 101, .. })
    ));
    assert_eq!(frames.len(), 17);
    assert!(frames[1..].iter().all(|f| matches!(f, Frame::Data(_))));
}

#[tokio::test]
async fn exec_refuses_bad_handshake_conflicting_operations_and_oversize_frames() {
    let exit = r#"{"exited":true,"result":{"exit_code":0}}"#;
    let close = r#"{"stdin":{"close":true}}"#;
    let invalid = Scripted::with_body(101, exit).header("sec-websocket-accept", "incorrect");
    let mut send = sender(EXEC).await;
    let (ok, frames) = send(EXEC, invalid, close).await;
    assert!(!ok && frames.is_empty());
    let large = format!("{exit}{}", " ".repeat(65536));
    let input = format!("{close}{}", " ".repeat(65536));
    for (output, data) in [
        (r#"{"exited":true,"result":[]}"#, close),
        (r#"{"exited":true,"result":[7]}"#, close),
        ("[null,null,true,{}]", close),
        (r#"{"exited":true}"#, close),
        (r#"{"exited":true,"result":null}"#, close),
        (r#"{"exited":true,"result":{"other":7}}"#, close),
        (r#"{"exited":true,"result":{"exit_code":null}}"#, close),
        (r#"{"result":{}}"#, close),
        (
            r#"{"stdout":{"data":"aGk="},"exited":true,"result":{"exit_code":0}}"#,
            close,
        ),
        (r#"{"stdout":{"data":"aGk=","close":true}}"#, close),
        (&large, close),
        (exit, &input),
    ] {
        let (ok, frames) = send(EXEC, Scripted::with_body(101, output), data).await;
        assert!(!ok);
        assert!(matches!(
            frames.as_slice(),
            [Frame::Head { status: 101, .. }]
        ));
    }
}

#[tokio::test]
async fn logs_forward_only_bounded_data_and_reject_split_credentials() {
    let mut send = sender(LOGS).await;
    let plain = format!("{LOGS}&plain=true");
    let (ok, frames) = send(&plain, Scripted::with_body(200, "hello"), "").await;
    assert!(ok);
    assert!(
        matches!(frames.as_slice(),[Frame::Head{status:200,..},Frame::Data(data),Frame::End] if data==b"hello")
    );
    let encoded =
        |s: &str| serde_json::json!({"Data":STANDARD.encode(s),"File":"private"}).to_string();
    let (ok, frames) = send(LOGS, Scripted::with_body(200, encoded("hi")), "").await;
    assert!(ok);
    assert!(
        matches!(frames.as_slice(),[Frame::Head{status:200,..},Frame::Data(data),Frame::End] if data==b"{\"Data\":\"aGk=\"}\n")
    );
    // A whole record still takes several chunks, and the largest body many.
    let chunks = |body: String| Scripted::with_body(200, body).in_chunks_of(16 * 1024);
    let full = "x".repeat(65536);
    let (ok, frames) = send(LOGS, chunks(encoded(&full)), "").await;
    assert!(ok);
    let [
        Frame::Head { .. },
        Frame::Data(first),
        Frame::Data(last),
        Frame::End,
    ] = frames.as_slice()
    else {
        panic!("missing full log record")
    };
    assert!(first.len() <= 65536 && last.len() <= 65536);
    let data: serde_json::Value =
        serde_json::from_slice(&[first.as_slice(), last.as_slice()].concat()).unwrap();
    assert_eq!(
        STANDARD.decode(data["Data"].as_str().unwrap()).unwrap(),
        full.as_bytes()
    );
    let split = encoded(&TOKEN[..15]) + &encoded(&TOKEN[15..]);
    // Only its last byte is in the second record, and what comes before it does not fit in what
    // is kept of the first.
    let (most, last) = TOKEN.split_at(TOKEN.len() - 1);
    let late = encoded(&("x".repeat(1024) + most)) + &encoded(last);
    for (path, body) in [
        (LOGS, split),
        (LOGS, late),
        (LOGS, encoded(&"x".repeat(65537))),
        (LOGS, "{".to_owned()),
        (&plain, TOKEN.to_owned()),
        (&plain, "x".repeat(1024 * 1024 + 1)),
    ] {
        let (ok, frames) = send(path, chunks(body), "").await;
        assert!(!ok);
        assert!(!matches!(frames.last(), Some(Frame::End)));
    }
}
