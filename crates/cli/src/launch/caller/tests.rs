use std::sync::Arc;

use futures_util::FutureExt as _;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
};

use super::{Call, Caller, Gone, NAMED, Sent};

/// The end of a connection of this process, and the other end, which keeps it open.
async fn caller(exited: watch::Receiver<bool>) -> (Arc<Caller>, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let open = TcpStream::connect(address).await.unwrap();
    let (socket, _) = listener.accept().await.unwrap();
    let caller = Caller::new(&socket, std::process::id(), exited).unwrap();
    (Arc::new(caller), open)
}

/// Unread data can hide the end of the connection, so the end of the tool must be enough.
#[tokio::test]
async fn a_tool_that_ended_has_left_whatever_its_connection_shows() {
    let (exit, exited) = watch::channel(false);
    let (caller, _open) = caller(exited).await;
    let sent = Sent::default();
    sent.begin(&caller);
    assert!(!caller.left().await.unwrap());
    assert!(caller.gone().now_or_never().is_none());
    assert!(!sent.look().await);
    let stopped = "stopped waiting";
    assert!(!sent.to_check().unwrap().contains(stopped));

    exit.send_replace(true);
    assert!(caller.left().await.unwrap());
    assert!(caller.gone().now_or_never().is_some());
    // The look that refuses the next call also has the end of the launch say that it was left.
    assert!(sent.look().await);
    assert!(sent.to_check().unwrap().contains(stopped));
}

/// Send the call `name` of a new caller.
async fn sent_by(sent: &Sent, name: &str, can_change: bool) -> Arc<Caller> {
    let (caller, _) = caller(watch::channel(false).1).await;
    let call = Call {
        name: name.to_owned(),
        can_change,
        ahead: None,
    };
    caller.call.set(call).unwrap();
    sent.begin(&caller);
    caller
}

/// Record the call `name` of a new caller, answered with `status`.
async fn answered(sent: &Sent, name: &str, can_change: bool, status: u16) -> Arc<Caller> {
    let caller = sent_by(sent, name, can_change).await;
    caller.answered.set(status).unwrap();
    sent.finish(&caller);
    caller
}

#[tokio::test]
async fn a_call_without_an_answer_is_named_beside_those_that_had_one() {
    let sent = Sent::default();
    answered(&sent, "PUT /done", true, 200).await;
    // A stream that ended well has no status.
    let exec = sent_by(&sent, "GET /exec", true).await;
    sent.finish(&exec);
    sent_by(&sent, "PUT /lost", true).await;
    sent_by(&sent, "GET /read", false).await;
    // The launcher could not pass this answer on.
    let unusable = sent_by(&sent, "PUT /unusable", true).await;
    unusable.answered.set(200).unwrap();
    let said = sent.to_check().unwrap();
    for part in [
        "did not get its answer: the outcome is unknown for PUT /lost, the outcome is unknown \
         for GET /read (only reads), the provider answered 200 to PUT /unusable. Also",
        "may have changed something: PUT /done (answered 200), GET /exec. Check",
    ] {
        assert!(said.contains(part), "{said}");
    }

    // Once the tool left it, it is named with those that were left, and only there.
    sent.leave(&unusable);
    let said = sent.to_check().unwrap();
    assert_eq!(said.matches("PUT /unusable").count(), 1, "{said}");
}

/// A call that the broker says it never sent changed nothing, and has no outcome to check, also
/// when the tool left while warden logged in.
#[tokio::test]
async fn a_call_that_was_never_sent_is_not_named() {
    for has_left in [false, true] {
        let sent = Sent::default();
        let caller = sent_by(&sent, "PUT /never", true).await;
        if has_left {
            sent.leave(&caller);
        }
        sent.never_sent(&caller);
        assert_eq!(sent.to_check(), None, "left: {has_left}");
        assert!(!sent.is_open());
        assert!(!sent.has_left_any());
    }
}

#[tokio::test]
async fn only_answered_calls_that_may_have_changed_something_are_named() {
    let sent = Sent::default();
    answered(&sent, "GET /read", false, 200).await;
    answered(&sent, "PUT /refused", true, 403).await;
    assert_eq!(sent.to_check(), None);
    answered(&sent, "PUT /done", true, 200).await;
    answered(&sent, "PUT /perhaps", true, 500).await;
    let said = sent.to_check().unwrap();
    let named = "PUT /done (answered 200), PUT /perhaps (answered 500). Check";
    assert!(said.contains(named), "{said}");

    // One that the tool left before it had its answer is named once.
    let left = answered(&sent, "PUT /left", true, 200).await;
    sent.leave(&left);
    let said = sent.to_check().unwrap();
    assert_eq!(said.matches("PUT /left").count(), 1, "{said}");
    assert_eq!(said.matches("Check").count(), 1, "{said}");
    assert!(said.contains(named), "{said}");
}

#[tokio::test]
async fn the_named_calls_are_bounded() {
    let sent = Sent::default();
    for _ in 0..NAMED + 2 {
        answered(&sent, "PUT /v1/jobs", true, 200).await;
    }
    let said = sent.to_check().unwrap();
    assert_eq!(said.matches("PUT /v1/jobs").count(), NAMED, "{said}");
    assert!(said.contains(" and 2 more"), "{said}");
}

#[test]
fn a_caller_timeout_says_that_the_request_is_over_and_what_to_do() {
    for told in [true, false] {
        let said = Gone::Unsent { told }.to_string();
        assert!(said.contains("no longer be approved"), "{said}");
        assert!(said.contains("longer time limit, or with none"), "{said}");
        assert_eq!(said.contains("did not confirm"), !told, "{said}");
    }
}
