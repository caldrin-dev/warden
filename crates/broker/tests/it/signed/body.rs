//! Bodies refused before verification: oversized, never arriving, or beyond
//! what may be read at once. None of it tells whether an agent name exists.

use std::convert::Infallible;
use std::io;
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::http::{Request, StatusCode};
use http_body_util::channel::Channel;
use ssh_key::{Algorithm, HashAlg, PrivateKey};
use tokio::sync::{Notify, mpsc};
use tokio_stream::Stream;
use warden_broker::agents;
use warden_broker::load::{MAX_UNVERIFIED_BODIES_PER_KEY, PRE_SIGNATURE_BODY_SHARE};
use warden_broker::signed::BodyReadTimeout;
use warden_broker::test_keys::random_key;
use warden_broker::testkit::wait::{HANG, pass};
use warden_broker::testkit::{TestBroker, TestResponse};
use warden_broker_proto::signing::NAMESPACE;

use super::{
    BODY_LIMIT, UNAUTHORIZED, again, create_body, head, name, nonce_rows, set_signature, sign_with,
};

/// The body of a 503 for want of room.
const BUSY: &str = r#"{"error":"broker busy; try again"}"#;

/// A body that can be signed and is no request.
const NO_REQUEST: &[u8] = br#"{"no":"request"}"#;

/// A route with the largest body limit, 2 MiB.
const LARGE_ROUTE: &str = "/v1/commit-signing/sign";

/// A body with no length, so it is counted at its route's limit, that arrives
/// only as the test sends it. It tells when the broker first waits for it.
struct Fed {
    polled: Arc<Notify>,
    chunks: mpsc::UnboundedReceiver<io::Result<Bytes>>,
}

impl Stream for Fed {
    type Item = io::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.polled.notify_one();
        self.chunks.poll_recv(cx)
    }
}

/// A request whose body the broker reads. A future that is not polled never
/// reaches its time limit, so it waits until this is polled or dropped.
struct Held<'a> {
    answer: Pin<Box<dyn Future<Output = TestResponse> + 'a>>,
    body: mpsc::UnboundedSender<io::Result<Bytes>>,
}

/// What became of a request with a [`Fed`] body.
enum Sent<'a> {
    /// Answered without waiting for the body.
    Answered(TestResponse),
    /// The broker waits for the body.
    Reading(Held<'a>),
}

/// Send `POST target` for `agent` signed by `key`, with nothing of its body.
async fn send_unsent<'a>(
    broker: &'a TestBroker,
    key: &PrivateKey,
    agent: &str,
    target: &str,
) -> Sent<'a> {
    send_fed(broker, key, agent, target, b"").await
}

/// Send `POST target` for `agent` signed by `key` over `content`, with a
/// [`Fed`] body.
async fn send_fed<'a>(
    broker: &'a TestBroker,
    key: &PrivateKey,
    agent: &str,
    target: &str,
    content: &[u8],
) -> Sent<'a> {
    let polled = Arc::new(Notify::new());
    let (body, chunks) = mpsc::unbounded_channel();
    let parts = head(broker.signed_request(key, agent, "POST", target, content.to_vec()));
    let fed = Fed {
        polled: Arc::clone(&polled),
        chunks,
    };
    let mut req = Request::post(target).body(Body::from_stream(fed)).unwrap();
    *req.headers_mut() = parts.headers;
    let mut answer: Pin<Box<dyn Future<Output = TestResponse> + 'a>> =
        Box::pin(broker.api_send(req));
    tokio::select! {
        resp = &mut answer => Sent::Answered(resp),
        () = polled.notified() => Sent::Reading(Held { answer, body }),
    }
}

/// Requests to `target` for `agent` signed by `key` whose bodies the broker is
/// waiting for, as many as it accepts.
async fn fill<'a>(
    broker: &'a TestBroker,
    key: &PrivateKey,
    agent: &str,
    target: &str,
) -> Vec<Held<'a>> {
    let mut reading = Vec::new();
    loop {
        match send_unsent(broker, key, agent, target).await {
            Sent::Answered(resp) => {
                assert_eq!(resp.status, StatusCode::SERVICE_UNAVAILABLE);
                assert_eq!(resp.body, BUSY);
                return reading;
            }
            Sent::Reading(held) => reading.push(held),
        }
    }
}

/// Whatever body comes with a request that does not verify, the answer is the
/// same for a live key-signed agent, a revoked one, one with a bearer key and
/// a name nobody has. It depends only on the key the signature carries.
#[tokio::test]
async fn answers_before_verification_do_not_depend_on_the_agent_name() {
    let timeout = BodyReadTimeout {
        floor: Duration::from_millis(10),
        bytes_per_sec: NonZeroU64::MAX,
    };
    let broker = TestBroker::with_body_read_timeout(timeout).await;
    let live = broker.add_signing_agent("live", Algorithm::Ed25519).await;
    let _other = broker.add_signing_agent("other", Algorithm::Ed25519).await;
    let revoked = broker
        .add_signing_agent("revoked", Algorithm::Ed25519)
        .await;
    agents::revoke(&broker.state().pool, &name("revoked"), 1)
        .await
        .unwrap();
    let _bearer = broker.add_agent("bearer").await;
    let stranger = random_key(Algorithm::Ed25519);

    let big = vec![b' '; BODY_LIMIT + 1];
    let refused = StatusCode::UNAUTHORIZED;
    for full in [false, true] {
        let held = if full {
            fill(&broker, &live, "live", LARGE_ROUTE).await
        } else {
            Vec::new()
        };
        assert_eq!(held.is_empty(), !full);
        for (whose, key, oversized, slow, altered) in [
            (
                "a live agent's key",
                &live,
                StatusCode::PAYLOAD_TOO_LARGE,
                StatusCode::REQUEST_TIMEOUT,
                refused,
            ),
            ("a revoked agent's key", &revoked, refused, refused, refused),
            ("a stranger's key", &stranger, refused, refused, refused),
        ] {
            let mut first = None;
            for agent in ["live", "other", "revoked", "bearer", "nobody"] {
                // Signed over an empty body, so none of these verifies.
                let post =
                    || head(broker.signed_request(key, agent, "POST", "/v1/requests", Vec::new()));
                let answers = [
                    broker.api_send(again(&post(), &big)).await,
                    match send_unsent(&broker, key, agent, "/v1/requests").await {
                        Sent::Answered(resp) => resp,
                        Sent::Reading(held) => tokio::time::timeout(HANG, held.answer)
                            .await
                            .expect("the body never timed out"),
                    },
                    broker.api_send(again(&post(), b"{}")).await,
                ]
                .map(|resp| (resp.status, resp.headers, resp.body));
                let what = format!("{whose}, {agent}, full: {full}");
                let expected = if full && whose == "a live agent's key" {
                    [StatusCode::SERVICE_UNAVAILABLE; 3]
                } else {
                    [oversized, slow, altered]
                };
                assert_eq!(answers.each_ref().map(|(s, ..)| *s), expected, "{what}");
                assert_eq!(&answers, first.get_or_insert(answers.clone()), "{what}");
            }
        }
    }
    assert_eq!(nonce_rows(&broker).await, 0);
}

/// One agent's bodies cannot use up what the broker reads at once: another
/// agent's are still read, and the first agent's are again once its own end.
#[tokio::test]
async fn one_agent_cannot_use_up_the_body_budget() {
    let broker = TestBroker::new().await;
    let busy = broker.add_signing_agent("busy", Algorithm::Ed25519).await;
    let other = broker.add_signing_agent("other", Algorithm::Ed25519).await;
    let post = async |key, agent| {
        broker
            .api_signed(key, agent, "POST", "/v1/requests", br#"{"no":"request"}"#)
            .await
            .status
    };

    // Bodies sent with its key count in its share, whatever name they come with.
    let mut held = fill(&broker, &busy, "other", LARGE_ROUTE).await;
    held.extend(fill(&broker, &busy, "busy", LARGE_ROUTE).await);
    assert_eq!(held.len(), PRE_SIGNATURE_BODY_SHARE / (2 * 1024 * 1024));
    assert_eq!(post(&busy, "busy").await, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(post(&other, "other").await, StatusCode::BAD_REQUEST);

    drop(held);
    assert_eq!(post(&busy, "busy").await, StatusCode::BAD_REQUEST);
}

/// Small bodies barely touch an agent's share of the bytes, so their number is
/// bounded too: with that many of one key's being read, the next is refused.
/// Requests without a body and other agents are served.
#[tokio::test]
async fn one_key_has_a_bounded_number_of_bodies_being_read() {
    let broker = TestBroker::new().await;
    let busy = broker.add_signing_agent("busy", Algorithm::Ed25519).await;
    let other = broker.add_signing_agent("other", Algorithm::Ed25519).await;
    let post = async |key, agent| {
        broker
            .api_signed(key, agent, "POST", "/v1/requests", NO_REQUEST)
            .await
    };

    let held = fill(&broker, &busy, "busy", "/v1/requests").await;
    assert_eq!(held.len(), MAX_UNVERIFIED_BODIES_PER_KEY);
    let refused = post(&busy, "busy").await;
    assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refused.body, BUSY);
    let listed = broker
        .api_signed(&busy, "busy", "GET", "/v1/requests", b"")
        .await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    assert_eq!(post(&other, "other").await.status, StatusCode::BAD_REQUEST);
    let others = fill(&broker, &other, "other", "/v1/requests").await;
    assert_eq!(others.len(), MAX_UNVERIFIED_BODIES_PER_KEY);

    drop(held);
    assert_eq!(post(&busy, "busy").await.status, StatusCode::BAD_REQUEST);
}

/// A body's place is free again once it is read, when reading it fails or times
/// out, and when its client goes away.
#[tokio::test]
async fn a_place_comes_back_however_reading_the_body_ends() {
    // Long enough that no body times out before the test has this time pass.
    let timeout = BodyReadTimeout {
        floor: Duration::from_secs(10),
        bytes_per_sec: NonZeroU64::MAX,
    };
    let broker = &TestBroker::with_body_read_timeout(timeout).await;
    let key = &broker.add_signing_agent("bot", Algorithm::Ed25519).await;
    let next = async || match send_fed(broker, key, "bot", "/v1/requests", NO_REQUEST).await {
        Sent::Reading(held) => held,
        Sent::Answered(resp) => panic!("refused: {} {}", resp.status, resp.body),
    };
    let mut held = fill(broker, key, "bot", "/v1/requests").await;

    // The client goes away.
    drop(held.pop());
    held.push(next().await);

    for (what, chunk, expected) in [
        (
            "read",
            Some(Ok(Bytes::from_static(NO_REQUEST))),
            StatusCode::BAD_REQUEST,
        ),
        (
            "failed",
            Some(Err(io::ErrorKind::BrokenPipe.into())),
            StatusCode::BAD_REQUEST,
        ),
        ("timed out", None, StatusCode::REQUEST_TIMEOUT),
    ] {
        let full = fill(broker, key, "bot", "/v1/requests").await;
        assert!(full.is_empty(), "{what}");
        let ending = held.pop().unwrap();
        // A body that is sent ends there, with its sender; one that is not
        // stays open.
        let open = match chunk {
            Some(chunk) => {
                let body = ending.body;
                body.send(chunk).unwrap();
                None
            }
            // The others keep their places: only what is polled finds its time over.
            None => {
                pass(timeout.floor).await;
                Some(ending.body)
            }
        };
        let resp = tokio::time::timeout(HANG, ending.answer)
            .await
            .expect("no answer");
        assert_eq!(resp.status, expected, "{what}: {}", resp.body);
        drop(open);
        held.push(next().await);
    }
}

/// Only reading takes a place: a request whose body is verified and that then
/// waits, as a long-poll does, holds none.
#[tokio::test]
async fn a_verified_long_poll_holds_no_place() {
    let broker = TestBroker::new().await;
    let key = broker.add_signing_agent("bot", Algorithm::Ed25519).await;
    let created = broker
        .api_signed(&key, "bot", "POST", "/v1/requests", &create_body("wait"))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let id = created.json()["id"].as_str().unwrap().to_owned();
    let target = format!("/v1/requests/{id}?wait=30");
    let mut poll = Box::pin(broker.api_signed(&key, "bot", "GET", &target, b"{}"));
    let bus = broker.state().requests.bus();
    let waiting = tokio::time::timeout(HANG, async {
        while bus.receiver_count() == 0 {
            tokio::task::yield_now().await;
        }
    });
    tokio::select! {
        resp = &mut poll => panic!("answered: {} {}", resp.status, resp.body),
        waiting = waiting => waiting.expect("the long-poll never waited"),
    }

    let held = fill(&broker, &key, "bot", "/v1/requests").await;
    assert_eq!(held.len(), MAX_UNVERIFIED_BODIES_PER_KEY);
}

/// A caller without an enrolled key holds none of the budget, whether it names
/// one real agent many times or a new name each time.
#[tokio::test]
async fn callers_without_an_enrolled_key_hold_no_budget() {
    let broker = TestBroker::new().await;
    let key = broker.add_signing_agent("bot", Algorithm::Ed25519).await;
    let stranger = random_key(Algorithm::Ed25519);
    for i in 0..64 {
        for agent in ["bot".to_owned(), format!("made-up-{i}")] {
            match send_unsent(&broker, &stranger, &agent, LARGE_ROUTE).await {
                Sent::Answered(resp) => {
                    assert_eq!(resp.status, StatusCode::UNAUTHORIZED, "{agent}");
                    assert_eq!(resp.body, UNAUTHORIZED, "{agent}");
                }
                Sent::Reading(_) => panic!("{agent}: the broker waits for the body"),
            }
        }
    }
    let resp = broker
        .api_signed(&key, "bot", "POST", "/v1/requests", br#"{"no":"request"}"#)
        .await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST, "{}", resp.body);
}

#[tokio::test]
async fn oversized_body_refused_before_verification() {
    let broker = TestBroker::new().await;
    let key = broker.add_signing_agent("bot", Algorithm::Ed25519).await;
    let big = vec![b' '; BODY_LIMIT + 1];

    // Validly signed, too large: 413.
    let resp = broker
        .api_signed(&key, "bot", "POST", "/v1/requests", &big)
        .await;
    assert_eq!(resp.status, StatusCode::PAYLOAD_TOO_LARGE, "{}", resp.body);

    // Badly signed by the enrolled key and too large: 413 too, the body is
    // read first.
    let mut parts = head(broker.signed_request(&key, "bot", "POST", "/v1/requests", Vec::new()));
    set_signature(
        &mut parts,
        &sign_with(&key, NAMESPACE, HashAlg::Sha512, "x"),
    );
    let resp = broker.api_send(again(&parts, &big)).await;
    assert_eq!(resp.status, StatusCode::PAYLOAD_TOO_LARGE, "{}", resp.body);

    // By a key that is not enrolled: refused for that, the body unread.
    set_signature(
        &mut parts,
        &sign_with(
            &random_key(Algorithm::Ed25519),
            NAMESPACE,
            HashAlg::Sha512,
            "x",
        ),
    );
    let resp = broker.api_send(again(&parts, &big)).await;
    assert_eq!(resp.status, StatusCode::UNAUTHORIZED, "{}", resp.body);

    // Exactly the limit is read and checked (and is not a valid request).
    let resp = broker
        .api_signed(&key, "bot", "POST", "/v1/requests", &big[1..])
        .await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST, "{}", resp.body);
    assert_eq!(nonce_rows(&broker).await, 1);
}

/// Send a validly signed `method target` whose body never arrives; the
/// response and how long it took.
async fn send_stalled(
    broker: &TestBroker,
    key: &PrivateKey,
    target: &str,
) -> (StatusCode, String, Duration) {
    let parts = head(broker.signed_request(key, "bot", "POST", target, Vec::new()));
    // A body whose sender stays open and never sends anything.
    let (sender, stalled) = Channel::<Bytes, Infallible>::new(1);
    let mut req = Request::post(target).body(Body::new(stalled)).unwrap();
    *req.headers_mut() = parts.headers.clone();
    let started = Instant::now();
    // Far past any limit under test, so only a request that never times out
    // gets here; how far past a limit it answers depends on the machine.
    let resp = tokio::time::timeout(HANG, broker.api_send(req))
        .await
        .expect("the stalled request never timed out");
    let waited = started.elapsed();
    drop(sender);
    (resp.status, resp.body, waited)
}

#[tokio::test]
async fn stalled_body_times_out_before_verification() {
    // At 16 MiB/s, a 16 KiB limit takes 1 ms (so the 50 ms floor applies)
    // and the 2 MiB limit of a proxied call 125 ms.
    let timeout = BodyReadTimeout {
        floor: Duration::from_millis(50),
        bytes_per_sec: NonZeroU64::new(16 * 1024 * 1024).unwrap(),
    };
    let broker = TestBroker::with_body_read_timeout(timeout).await;
    let key = broker.add_signing_agent("bot", Algorithm::Ed25519).await;

    for (target, expected) in [
        ("/v1/requests", Duration::from_millis(50)),
        (
            "/v1/grants/0b8f4c1e9d2a47f3a5c6e7d8f9a0b1c2/http",
            Duration::from_millis(125),
        ),
    ] {
        let (status, body, waited) = send_stalled(&broker, &key, target).await;
        assert_eq!(status, StatusCode::REQUEST_TIMEOUT, "{target}: {body}");
        assert_eq!(body, r#"{"error":"request body timed out"}"#);
        assert!(waited >= expected, "{target}: {waited:?}");
    }
    assert_eq!(nonce_rows(&broker).await, 0);
}
