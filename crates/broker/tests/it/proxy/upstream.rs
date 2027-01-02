//! Upstreams that misbehave: oversized, compressed or slow responses, a lost
//! connection, a stalled handshake, and an untrusted certificate. A call that may
//! have reached the upstream says so in its error, and one that cannot have does
//! not.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::common::quiet;
use axum::http::StatusCode;
use serde_json::Value;
use warden_broker::audit;
use warden_broker::proxy::ProxyLimits;
use warden_broker::testkit::upstream::{HUGE_BYTES, SLOW_PREFIX};
use warden_broker::testkit::wait::{self, HANG};
use warden_broker::testkit::{ClosedPort, HttpsUpstream, TestResponse};

use super::{
    SECRET, Setup, assert_clean, audit_events, call_as, get, proxied, proxy_calls, setup,
    setup_with,
};

#[tokio::test]
async fn oversized_response_is_refused_whole() {
    const MESSAGE: &str = "response exceeds 1048576 bytes; the call may have taken effect: find \
                           out before repeating it";
    let s = setup().await;
    for path in ["/huge", "/huge-chunked"] {
        let resp = get(&s, path).await;
        assert_eq!(
            resp.status,
            StatusCode::BAD_GATEWAY,
            "{path}: {}",
            resp.body
        );
        assert_eq!(resp.body, format!(r#"{{"error":"{MESSAGE}"}}"#));
    }
    let calls = proxy_calls(&s.broker).await;
    assert_eq!(calls.len(), 2);
    for call in &calls {
        assert_eq!(call["outcome"], MESSAGE);
        assert_eq!(call["status"], 200);
    }

    // A larger configured limit lets the same body through.
    let roomy = ProxyLimits {
        max_response_bytes: HUGE_BYTES,
        ..ProxyLimits::default()
    };
    let s = setup_with(roomy, |_| {}).await;
    let (proxied, body) = proxied(&get(&s, "/huge-chunked").await);
    assert_eq!(proxied.status, 200);
    assert_eq!(body.len(), HUGE_BYTES);
}

#[tokio::test]
async fn compressed_response_is_refused() {
    const MESSAGE: &str = "compressed responses are not supported; the call may have taken \
                           effect: find out before repeating it";
    let s = setup().await;
    let resp = get(&s, "/gzip").await;
    assert_eq!(resp.status, StatusCode::BAD_GATEWAY, "{}", resp.body);
    assert_eq!(resp.body, format!(r#"{{"error":"{MESSAGE}"}}"#));
    let call = &proxy_calls(&s.broker).await[0];
    assert_eq!(call["outcome"], MESSAGE);
    assert_eq!(call["status"], 200);
}

#[tokio::test]
async fn response_in_an_unreadable_charset_is_refused() {
    const MESSAGE: &str = "the response's charset is not supported, ask for utf-8; the call may \
                           have taken effect: find out before repeating it";
    let s = setup().await;
    let resp = get(&s, "/ebcdic").await;
    assert_eq!(resp.status, StatusCode::BAD_GATEWAY, "{}", resp.body);
    assert_eq!(resp.body, format!(r#"{{"error":"{MESSAGE}"}}"#));
    let call = &proxy_calls(&s.broker).await[0];
    assert_eq!(call["outcome"], MESSAGE);
    assert_eq!(call["status"], 200);
}

#[tokio::test]
async fn partial_response_is_refused() {
    const MESSAGE: &str = "partial responses are not supported; the call may have taken effect: \
                           find out before repeating it";
    let s = setup().await;
    let resp = get(&s, "/status/206").await;
    assert_eq!(resp.status, StatusCode::BAD_GATEWAY, "{}", resp.body);
    assert_eq!(resp.body, format!(r#"{{"error":"{MESSAGE}"}}"#));
    let call = &proxy_calls(&s.broker).await[0];
    assert_eq!(call["outcome"], MESSAGE);
    assert_eq!(call["status"], 206);
}

/// The request was sent and the time limit passes, before any answer or in the
/// middle of one. The clock is moved once the call is that far, so the limit
/// cannot pass while it still connects.
#[tokio::test]
async fn a_timeout_after_sending_says_the_call_may_have_taken_effect() {
    const MESSAGE: &str =
        "upstream timed out; the call may have taken effect: find out before repeating it";
    let answered = u64::try_from(SLOW_PREFIX.len()).unwrap();
    for (path, arrived, status) in [
        ("/hang", 0, Value::Null),
        ("/slow", answered, Value::from(200)),
    ] {
        let s = setup().await;
        let (resp, ()) = tokio::join!(get(&s, path), async {
            sent(&s, arrived).await;
            tokio::time::pause();
            tokio::time::advance(ProxyLimits::default().timeout + Duration::from_secs(1)).await;
            tokio::time::resume();
        });
        assert_eq!(resp.status, StatusCode::GATEWAY_TIMEOUT, "{}", resp.body);
        assert_eq!(resp.body, format!(r#"{{"error":"{MESSAGE}"}}"#), "{path}");
        let calls = proxy_calls(&s.broker).await;
        assert_eq!(calls.len(), 1, "{path}");
        assert_eq!(calls[0]["outcome"], MESSAGE, "{path}");
        assert_eq!(calls[0]["status"], status, "{path}");
        assert_eq!(calls[0]["response_bytes"], arrived, "{path}");
    }
}

/// The request was sent and the upstream closes the connection, before any
/// answer or in the middle of one.
#[tokio::test]
async fn a_connection_lost_after_sending_says_the_call_may_have_taken_effect() {
    const MESSAGE: &str = "upstream connection failed; the call may have taken effect: find out \
                           before repeating it";
    let answered = u64::try_from(SLOW_PREFIX.len()).unwrap();
    for (path, arrived, status) in [
        ("/hang", 0, Value::Null),
        ("/slow", answered, Value::from(200)),
    ] {
        let mut s = setup().await;
        let url = s.upstream.url(path);
        let (broker, key, grant) = (&s.broker, &s.key, &s.grant);
        let upstream = &mut s.upstream;
        let (resp, ()) = tokio::join!(call_as(broker, key, grant, "GET", &url, None), async {
            wait::until("the call reaching the upstream", || {
                !upstream.received().is_empty()
                    && broker
                        .state()
                        .requests
                        .proxy_calls()
                        .response_bytes_in_flight()
                        >= arrived
            })
            .await;
            // Dropping the old one closes its connections.
            *upstream = HttpsUpstream::start().await;
        });
        assert_eq!(resp.status, StatusCode::BAD_GATEWAY, "{}", resp.body);
        assert_eq!(resp.body, format!(r#"{{"error":"{MESSAGE}"}}"#), "{path}");
        let calls = proxy_calls(broker).await;
        assert_eq!(calls.len(), 1, "{path}");
        assert_eq!(calls[0]["outcome"], MESSAGE, "{path}");
        assert_eq!(calls[0]["status"], status, "{path}");
        assert_eq!(calls[0]["response_bytes"], arrived, "{path}");
    }
}

/// Wait until the upstream has the call and `arrived` bytes of its answer are back.
async fn sent(s: &Setup, arrived: u64) {
    let calls = s.broker.state().requests.proxy_calls();
    wait::until("the call reaching the upstream", || {
        !s.upstream.received().is_empty() && calls.response_bytes_in_flight() >= arrived
    })
    .await;
}

/// An origin that accepts TCP connections but never answers the TLS handshake,
/// so that no request can reach it.
struct Silent {
    port: u16,
    accepted: Arc<AtomicUsize>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Silent {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Silent {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&accepted);
        let server = tokio::spawn(async move {
            let mut open = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                open.push(stream);
                count.store(open.len(), Ordering::Relaxed);
            }
        });
        Self {
            port,
            accepted,
            server,
        }
    }

    /// A broker whose secret `svc` is for this origin.
    async fn setup(&self, limits: ProxyLimits) -> Setup {
        setup_with(limits, |p| p.origin = loopback(self.port)).await
    }

    async fn get(&self, s: &Setup) -> TestResponse {
        get_from(s, self.port).await
    }
}

fn loopback(port: u16) -> url::Origin {
    url::Url::parse(&format!("https://127.0.0.1:{port}"))
        .unwrap()
        .origin()
}

async fn get_from(s: &Setup, port: u16) -> TestResponse {
    let url = format!("https://127.0.0.1:{port}/v1/hello");
    call_as(&s.broker, &s.key, &s.grant, "GET", &url, None).await
}

/// An origin that never answers the TLS handshake hits the connect timeout
/// (which covers TCP and TLS), or the call's overall limit if that is shorter.
/// Nothing was sent, and the answer does not say otherwise.
#[tokio::test]
async fn a_timeout_before_sending_does_not_say_the_call_may_have_taken_effect() {
    let silent = Silent::start().await;
    let short = Duration::from_millis(50);
    let long = Duration::from_secs(600);
    let times_out = async |connect_timeout, timeout| {
        let s = silent
            .setup(ProxyLimits {
                connect_timeout,
                timeout,
                ..ProxyLimits::default()
            })
            .await;
        // Far short of the other timeout, which would answer the same.
        let resp = tokio::time::timeout(HANG, silent.get(&s))
            .await
            .expect("the timeout never fired");
        assert_eq!(resp.status, StatusCode::GATEWAY_TIMEOUT, "{}", resp.body);
        assert_eq!(resp.body, r#"{"error":"upstream timed out"}"#);
        let calls = proxy_calls(&s.broker).await;
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0]["status"], Value::Null);
        assert_eq!(calls[0]["outcome"], "upstream timed out");
        assert_eq!(
            audit_events(&s.broker, &["proxy_call_started"]).await.len(),
            1
        );
        audit::verify(&s.broker.state().pool).await.unwrap();
        assert_clean(&resp.body, SECRET, "timeout response");
    };
    tokio::join!(times_out(short, long), times_out(long, short));
}

#[tokio::test]
async fn a_refused_connection_does_not_say_the_call_may_have_taken_effect() {
    let closed = ClosedPort::hold();
    let port = closed.addr().port();
    let s = setup_with(ProxyLimits::default(), |p| p.origin = loopback(port)).await;
    let resp = get_from(&s, port).await;
    assert_eq!(resp.status, StatusCode::BAD_GATEWAY, "{}", resp.body);
    assert_eq!(resp.body, r#"{"error":"upstream unreachable"}"#);
    assert_eq!(
        proxy_calls(&s.broker).await[0]["outcome"],
        "upstream unreachable"
    );
}

/// A call stopped while it still connects never went out: the agent is told what a
/// call refused at the door is told, not that the grant ended "during the call",
/// which stands for a call that may have taken effect.
#[tokio::test]
async fn a_call_stopped_before_it_was_sent_is_answered_like_one_refused() {
    let silent = Silent::start().await;
    let patient = ProxyLimits {
        connect_timeout: Duration::from_secs(600),
        timeout: Duration::from_secs(600),
        ..ProxyLimits::default()
    };
    let s = silent.setup(patient).await;
    let (resp, ()) = tokio::join!(silent.get(&s), async {
        wait::until("the call connecting", || {
            silent.accepted.load(Ordering::Relaxed) > 0
        })
        .await;
        let requests = &s.broker.state().requests;
        requests.revoke_grant(&s.grant, "owner").await.unwrap();
    });
    assert_eq!(resp.status, StatusCode::CONFLICT, "{}", resp.body);
    assert_eq!(resp.body, r#"{"error":"grant revoked"}"#);
    let call = &proxy_calls(&s.broker).await[0];
    assert_eq!(call["outcome"], "grant revoked");
    assert_eq!(call["aborted"], "revoked");
    assert_eq!(call["status"], Value::Null);
}

#[tokio::test]
async fn untrusted_cert_refused_without_ca_pem() {
    // System roots only: the test CA is not among them.
    let s = quiet(setup_with(ProxyLimits::default(), |p| p.ca_pem = None)).await;
    let resp = get(&s, "/v1/hello").await;
    assert_eq!(resp.status, StatusCode::BAD_GATEWAY, "{}", resp.body);
    assert_eq!(resp.body, r#"{"error":"upstream unreachable"}"#);
    assert!(s.upstream.received().is_empty());

    // The right CA, but a name the certificate does not cover: the host
    // name is always verified.
    let s = quiet(setup_with(ProxyLimits::default(), |p| {
        let named = p
            .origin
            .ascii_serialization()
            .replace("127.0.0.1", "localhost");
        p.origin = url::Url::parse(&named).unwrap().origin();
    }))
    .await;
    let named_url = s
        .upstream
        .url("/v1/hello")
        .replace("127.0.0.1", "localhost");
    let resp = call_as(&s.broker, &s.key, &s.grant, "GET", &named_url, None).await;
    assert_eq!(resp.status, StatusCode::BAD_GATEWAY, "{}", resp.body);
    assert_eq!(resp.body, r#"{"error":"upstream unreachable"}"#);
    assert!(s.upstream.received().is_empty());

    // Another CA pinned is no better.
    let other = HttpsUpstream::start().await;
    let pem = other.ca_pem().to_owned();
    let s = quiet(setup_with(ProxyLimits::default(), move |p| {
        p.ca_pem = Some(pem);
    }))
    .await;
    let resp = get(&s, "/v1/hello").await;
    assert_eq!(resp.status, StatusCode::BAD_GATEWAY, "{}", resp.body);
    assert_eq!(resp.body, r#"{"error":"upstream unreachable"}"#);
    assert!(s.upstream.received().is_empty());
}
