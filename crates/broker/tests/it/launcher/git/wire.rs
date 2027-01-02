//! What the app sees of a fetch on its connection, through the listener as it runs in production. In
//! HTTP/1.1 only the last chunk says that an answer is whole. HTTP/1.0 has nothing that says so.

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use super::*;

/// What ends a body in chunks.
const LAST_CHUNK: &[u8] = b"\r\n0\r\n\r\n";

/// Hand over the bytes of a fetch as those of `operation`, in `version` of HTTP, on a connection of
/// its own to the real listener. Without `has_body`, they are announced and never come.
async fn connected(
    broker: &TestBroker,
    launch: &TestLaunch,
    operation: &Id,
    version: &str,
    has_body: bool,
) -> TcpStream {
    let api = broker.spawn().await.api;
    let request = handing_over(launch, operation.as_str(), Body::empty());
    let mut lines = vec![
        format!("POST {} {version}", request.uri()),
        "host: warden".to_owned(),
        "connection: close".to_owned(),
        format!("content-length: {}", ADVERTISE.len()),
    ];
    for (name, value) in request.headers() {
        lines.push(format!("{name}: {}", value.to_str().unwrap()));
    }
    let sent = lines.join("\r\n") + "\r\n\r\n";
    let mut stream = TcpStream::connect(("127.0.0.1", api.port().unwrap()))
        .await
        .unwrap();
    stream.write_all(sent.as_bytes()).await.unwrap();
    if has_body {
        stream.write_all(ADVERTISE).await.unwrap();
    }
    stream
}

/// All that comes until the broker closes the connection, after what is in `answer`.
async fn to_the_end(stream: &mut TcpStream, answer: &mut Vec<u8>) {
    let read = within_hang("the end of the connection", stream.read_to_end(answer));
    read.await.unwrap();
}

#[tokio::test]
async fn a_fetch_over_http_1_0_is_refused_and_keeps_its_approval() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = fetcher(&broker, "desk-app").await;
    let operation = approved(&broker, &launch, ADVERTISE).await;
    // It would be answered, if it were sent.
    answers(&broker, &upstream, Scripted::with_body(200, "0000"));
    for has_body in [true, false] {
        let mut stream = connected(&broker, &launch, &operation, "HTTP/1.0", has_body).await;
        let mut answer = Vec::new();
        to_the_end(&mut stream, &mut answer).await;
        let answer = String::from_utf8(answer).unwrap();
        assert!(answer.starts_with("HTTP/1.0 505 "), "{answer}");
        assert!(answer.contains(r#""code":"http_version""#), "{answer}");
        assert!(upstream.received().is_empty());
        let status = told(&broker, &launch, &operation).await;
        assert_eq!(status["status"], "approved");
    }

    let mut stream = connected(&broker, &launch, &operation, "HTTP/1.1", true).await;
    let mut answer = Vec::new();
    to_the_end(&mut stream, &mut answer).await;
    assert!(answer.starts_with(b"HTTP/1.1 200 "));
    assert!(answer.ends_with(LAST_CHUNK));
    let status = told(&broker, &launch, &operation).await;
    assert_eq!(status["status"], "completed");
}

#[tokio::test]
async fn only_a_whole_fetch_has_a_last_chunk() {
    let _few = warden_broker::testkit::few_sessions();
    let _sooner = warden_broker::testkit::look_at_calls_every(50);
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = fetcher(&broker, "desk-app").await;
    let mut scenes = broker.into_scenes().await;
    for is_cut in [false, true] {
        let broker = scenes.next().await;
        upstream.forget();
        let operation = approved(&broker, &launch, ADVERTISE).await;
        let held = Held::new();
        answers(&broker, &upstream, held.answer(START, "b"));
        let mut stream = connected(&broker, &launch, &operation, "HTTP/1.1", true).await;
        let mut answer = Vec::new();
        within_hang("the start of the pack", async {
            while !answer.ends_with(b"aaaa") {
                assert_ne!(stream.read_buf(&mut answer).await.unwrap(), 0);
            }
        })
        .await;
        if is_cut {
            owner_revokes(&broker, &launch, &operation).await;
        } else {
            held.gate.open();
        }
        to_the_end(&mut stream, &mut answer).await;
        assert!(answer.starts_with(b"HTTP/1.1 200 "));
        let start = String::from_utf8_lossy(&answer[..400]).to_lowercase();
        assert!(start.contains("transfer-encoding: chunked"), "{start}");
        assert_eq!(answer.ends_with(LAST_CHUNK), !is_cut);
        let status = told(&broker, &launch, &operation).await;
        let expected = if is_cut { "uncertain" } else { "completed" };
        assert_eq!(status["status"], expected);
    }
}
