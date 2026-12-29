//! A fetch that never begins: nobody was asked, or nothing was sent, or git did not answer.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::body::Bytes;
use futures_util::stream;

use super::super::github::launcher;
use super::*;

const MIB: usize = 1024 * 1024;

/// The status, the code and the text of an answer that is no stream.
async fn said(response: Response) -> (StatusCode, String, String) {
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let answer: Value = serde_json::from_slice(&body).unwrap();
    let text = |field: &str| answer[field].as_str().unwrap().to_owned();
    (status, text("code"), text("error"))
}

/// That nothing was sent to GitHub, and `operation` can still be used.
async fn kept(
    what: &str,
    broker: &TestBroker,
    upstream: &HttpsUpstream,
    launch: &TestLaunch,
    operation: &Id,
) {
    assert!(upstream.received().is_empty(), "{what}");
    let status = told(broker, launch, operation).await;
    assert_eq!(status["status"], "approved", "{what}");
}

/// To read the contents by GitHub's API is another permission.
#[tokio::test]
async fn a_fetch_needs_a_fetch_entry() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, "desk-app", &["contents:read"]).await;
    let before = broker.capture.rung().len();
    let asked = json!(fetching(&launch, ADVERTISE));
    let answer = launch.post(&broker, "/v1/launch/create", &asked).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let expected = json!({"status": "refused", "reason": "not_enrolled"});
    assert_eq!(answer.json(), expected);
    assert_eq!(broker.capture.rung().len(), before);
    assert!(!broker.holds_calls());
    assert!(upstream.received().is_empty());
}

/// The project may still ask for other things.
#[tokio::test]
async fn a_fetch_whose_entry_was_withdrawn_is_not_sent() {
    let (broker, upstream) = at_github(10).await;
    let (launcher, launch) = fetcher(&broker, "desk-app").await;
    let operation = approved(&broker, &launch, ADVERTISE).await;
    launcher.enrol(&may(&["issues:write"])).await;
    for is_again in [false, true] {
        if is_again {
            // It is another entry, which the owner was not asked by.
            launcher.enrol(&may_fetch()).await;
        }
        let answer = said(fetch(&broker, &launch, &operation, ADVERTISE).await).await;
        assert_eq!(answer.0, StatusCode::FORBIDDEN);
        assert_eq!(answer.1, "not_enrolled");
        kept("withdrawn", &broker, &upstream, &launch, &operation).await;
    }
}

#[tokio::test]
async fn a_fetch_that_never_began_is_not_sent() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = fetcher(&broker, "desk-app").await;
    let operation = approved(&broker, &launch, ADVERTISE).await;
    upstream.script_github_token(Scripted::status(422));
    let answer = said(fetch(&broker, &launch, &operation, ADVERTISE).await).await;
    assert_eq!(
        (answer.0, answer.1.as_str()),
        (StatusCode::BAD_GATEWAY, "not_sent")
    );
    assert!(calls(&upstream).is_empty());
    let status = told(&broker, &launch, &operation).await;
    assert_eq!(status["status"], json!({"never_sent": {"status": 422}}));
}

/// Git has the request then. A fetch changes nothing, so the app is not warned off asking again.
#[tokio::test]
async fn what_git_does_not_answer_as_git_has_no_head() {
    let refusal = || Scripted::with_body(403, "no").header("content-type", REFS_MEDIA);
    let page = || Scripted::with_body(200, "hello").header("content-type", "text/html");
    for answer in [refusal(), page(), Scripted::unanswered()] {
        let (broker, upstream) = at_github(10).await;
        let (_, launch) = fetcher(&broker, "desk-app").await;
        let operation = approved(&broker, &launch, ADVERTISE).await;
        mints(&broker, &upstream, &[("contents", "read")]);
        upstream.script_route(REFS, answer);
        let (status, code, why) = said(fetch(&broker, &launch, &operation, ADVERTISE).await).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(code, "uncertain");
        assert!(why.contains("A fetch changes nothing"), "{why}");
        assert!(!why.contains("Never"), "{why}");
        let consumed = ("consumed".to_owned(), None);
        assert_eq!(ledger(&broker, &operation).await, consumed);
        assert_eq!(calls(&upstream).len(), 1);
    }
}

/// The owner was told that it only reads, so what does not is refused before the approval is spent,
/// also if the app gave its true hash.
#[tokio::test]
async fn bytes_that_are_no_fetch_or_another_one_send_nothing() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = fetcher(&broker, "desk-app").await;
    let push = crate::native::git::push("refs/heads/topic/ok");
    let push: &[u8] = push.leak();
    let call = issue("a new one").to_string().into_bytes();
    let call: &[u8] = call.leak();
    for (what, asked, sent) in [
        ("another fetch", ADVERTISE, LIST),
        ("a push", push, push),
        ("a call of GitHub", call, call),
        ("nothing", b"".as_slice(), b"".as_slice()),
        ("no packets", b"rpc\n".as_slice(), b"rpc\n".as_slice()),
        (
            "another command",
            b"rpc\n0018command=object-info00010000".as_slice(),
            b"rpc\n0018command=object-info00010000".as_slice(),
        ),
    ] {
        let operation = approved(&broker, &launch, asked).await;
        let answer = said(fetch(&broker, &launch, &operation, sent).await).await;
        assert_eq!(answer.0, StatusCode::BAD_REQUEST, "{what}");
        assert_eq!(answer.1, "invalid", "{what}");
        kept(what, &broker, &upstream, &launch, &operation).await;
    }
    // Nor are the bytes of a fetch those of a call of GitHub.
    let mut asked = launch.asking(&broker, &issue("a new one")).await;
    asked.digest = Digest::of(ADVERTISE);
    let operation = approved_as(&broker, &launch, &asked).await;
    let answer = said(fetch(&broker, &launch, &operation, ADVERTISE).await).await;
    assert_eq!(answer.0, StatusCode::BAD_REQUEST);
    kept("a call", &broker, &upstream, &launch, &operation).await;
}

/// A body that never ends, and whether anything was read of it.
fn endless() -> (Body, Arc<AtomicBool>) {
    let was_read = Arc::new(AtomicBool::new(false));
    let reading = was_read.clone();
    let body = Body::from_stream(stream::repeat_with(move || {
        reading.store(true, Ordering::SeqCst);
        Ok::<_, std::io::Error>(Bytes::from(vec![0_u8; MIB]))
    }));
    (body, was_read)
}

#[tokio::test]
async fn sixteen_mib_and_one_byte_is_refused_before_it_is_read() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = fetcher(&broker, "desk-app").await;
    let operation = approved(&broker, &launch, ADVERTISE).await;
    for (length, status, code, reads) in [
        (Some(16 * MIB + 1), 413, "too_large", false),
        (Some(usize::MAX), 413, "too_large", false),
        (Some(16 * MIB), 400, "invalid", true),
        // It does not say so, and is not read further than that.
        (None, 400, "invalid", true),
    ] {
        let (body, was_read) = endless();
        let mut request = handing_over(&launch, operation.as_str(), body);
        if let Some(length) = length {
            let length = length.into();
            request.headers_mut().insert(header::CONTENT_LENGTH, length);
        }
        let answer = said(broker.api_stream(request).await).await;
        assert_eq!(answer.0.as_u16(), status, "{length:?}");
        assert_eq!(answer.1, code, "{length:?}");
        assert_eq!(was_read.load(Ordering::SeqCst), reads, "{length:?}");
        kept("too long", &broker, &upstream, &launch, &operation).await;
    }
    answers(&broker, &upstream, Scripted::with_body(200, "0000"));
    let response = fetch(&broker, &launch, &operation, ADVERTISE).await;
    assert_eq!(response.status(), StatusCode::OK);
}

/// An app that never sends the end of a long request leaves room to the others.
#[tokio::test]
async fn the_room_for_long_requests_is_shared() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = fetcher(&broker, "desk-app").await;
    let (_, other) = fetcher(&broker, "other-app").await;
    let slow = approved(&broker, &launch, ADVERTISE).await;
    let quick = approved(&broker, &launch, ADVERTISE).await;
    let others = approved(&broker, &other, ADVERTISE).await;
    let body = Body::from_stream(stream::pending::<std::io::Result<Bytes>>());
    let never_ends = broker.api_stream(handing_over(&launch, slow.as_str(), body));
    let meanwhile = async {
        let answer = within_hang("the room to be taken", async {
            loop {
                let answer = fetch(&broker, &launch, &quick, LIST).await;
                if answer.status() == StatusCode::TOO_MANY_REQUESTS {
                    return said(answer).await;
                }
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert_eq!(answer.1, "busy");
        kept("busy", &broker, &upstream, &launch, &quick).await;
        answers(&broker, &upstream, Scripted::with_body(200, "0000"));
        let response = fetch(&broker, &other, &others, ADVERTISE).await;
        assert_eq!(response.status(), StatusCode::OK);
    };
    tokio::select! {
        answer = never_ends => panic!("answered: {}", answer.status()),
        () = meanwhile => {}
    }
}
