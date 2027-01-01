use std::{convert::Infallible, time::Duration};

use http_body_util::{BodyExt as _, Full};
use hyper::{Response, StatusCode, body::Bytes};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _, duplex},
    sync::Notify,
    time::{sleep, timeout},
};

use super::{serve, while_pending};

async fn exchange(
    wrangler: bool,
    request: &str,
    status: StatusCode,
    delay: u64,
    first_frame: Option<&str>,
) -> String {
    let (server, mut client) = duplex(1024);
    client.write_all(request.as_bytes()).await.unwrap();
    let release = &Notify::new();
    let connection = serve(server, wrangler, |_req, progress| async move {
        while_pending(progress, async {
            tokio::join!(sleep(Duration::from_secs(delay)), release.notified());
        })
        .await
        .unwrap();
        let mut reply = Response::new(Full::new(Bytes::from_static(b"final")).boxed_unsync());
        *reply.status_mut() = status;
        Ok::<_, Infallible>(reply)
    });
    let read = async {
        let mut received = String::new();
        if let Some(frame) = first_frame {
            let mut bytes = vec![0; frame.len()];
            timeout(Duration::from_secs(61), client.read_exact(&mut bytes))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(bytes, frame.as_bytes());
            received.push_str(frame);
        }
        release.notify_one();
        client.read_to_string(&mut received).await.unwrap();
        received
    };
    let (connection_result, received) = tokio::join!(connection, read);
    connection_result.unwrap();
    received
}

const REQUEST: &str = "POST /test HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n";

// warden-3kzw: Wrangler drops the connection after five minutes without headers.
#[tokio::test(start_paused = true)]
async fn wrangler_keeps_one_request_until_the_final_response() {
    for status in [StatusCode::OK, StatusCode::FORBIDDEN] {
        let frame = "HTTP/1.1 102 Processing\r\n\r\n";
        let received = exchange(true, REQUEST, status, 321, Some(frame)).await;
        let prefix = frame.repeat(5);
        assert!(
            received.starts_with(&format!("{prefix}HTTP/1.1 {status}\r\n")),
            "{received}"
        );
        assert!(received.ends_with("\r\n\r\nfinal"));
    }
}

#[tokio::test(start_paused = true)]
async fn other_tools_short_waits_and_ineligible_requests_get_only_the_final_reply() {
    for (wrangler, request, delay) in [
        (false, REQUEST, 321),
        (true, REQUEST, 59),
        (true, "GET / HTTP/1.0\r\n\r\n", 321),
        (
            true,
            "GET / HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\n\r\n",
            321,
        ),
        (
            true,
            "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\r\n",
            321,
        ),
    ] {
        let answer = exchange(wrangler, request, StatusCode::OK, delay, None).await;
        assert!(!answer.contains("102 Processing"), "{answer}");
        assert!(answer.ends_with("\r\n\r\nfinal"));
    }
}

#[tokio::test(start_paused = true)]
async fn stalled_progress_closes_the_connection_without_appending_a_reply() {
    let (server, mut client) = duplex(8);
    let request = async {
        client.write_all(REQUEST.as_bytes()).await.unwrap();
        sleep(Duration::from_secs(90)).await;
        let mut bytes = Vec::new();
        let _ = client.read_to_end(&mut bytes).await;
        bytes
    };
    let cleaned = &std::sync::atomic::AtomicBool::new(false);
    let connection = serve(server, true, |_req, progress| async move {
        let waited = while_pending(progress, sleep(Duration::from_secs(100))).await;
        assert!(waited.is_err());
        // Abandoning the proposal needs another poll before Hyper gets the denial.
        tokio::task::yield_now().await;
        cleaned.store(true, std::sync::atomic::Ordering::Release);
        Ok(Response::new(
            Full::new(Bytes::from_static(b"denied")).boxed_unsync(),
        ))
    });
    let (connection_result, received) = tokio::join!(connection, request);
    assert!(connection_result.is_err());
    assert!(cleaned.load(std::sync::atomic::Ordering::Acquire));
    assert_eq!(received, b"HTTP/1.1");
}
