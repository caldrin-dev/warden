//! The stream of asks, as an approval screen reads it.

use std::collections::VecDeque;

use axum::body::BodyDataStream;
use axum::http::{Request, StatusCode};
use futures_util::StreamExt as _;
use serde_json::{Value, json};
use warden_broker_proto::Id;

use super::{TestBroker, TestLauncher, TestResponse, TrustedAppKey};
use crate::limit::Lowered;
use crate::test_wait::within_hang;

/// Where the stream is.
const ASKS: &str = "/v1/approver/asks";

/// One event of a stream.
#[derive(Clone, PartialEq, Eq)]
pub struct AskEvent {
    /// `waiting`, `changed` or `ended`.
    pub name: String,
    /// Its data.
    pub data: Value,
}

impl AskEvent {
    /// Whether it is a `name` of `request`.
    #[must_use]
    pub fn is(&self, name: &str, request: &Id) -> bool {
        self.name == name && self.data["request"] == request.as_str()
    }
}

/// Have every stream read the asks again a millisecond after its last read instead of a second, when
/// a message says that something changed, until the result is dropped.
pub fn read_asks_again_soon() -> Lowered {
    crate::api::asks::READ_AGAIN_AFTER_MS.lower(1)
}

/// A stream that is read only while a test asks for its next event. It keeps no hold of the broker.
pub struct TestAsks {
    body: BodyDataStream,
    /// What arrived and is no whole event yet.
    text: String,
    arrived: VecDeque<AskEvent>,
}

impl TrustedAppKey {
    /// The signed call that opens a stream.
    #[must_use]
    pub fn asks_request(&self, broker: &TestBroker) -> Request<axum::body::Body> {
        broker.signed_request(&self.key, self.app.as_str(), "GET", ASKS, Vec::new())
    }

    /// Open a stream.
    ///
    /// # Panics
    /// If it is refused.
    pub async fn asks(&self, broker: &TestBroker) -> TestAsks {
        let answer = broker.api_stream(self.asks_request(broker)).await;
        assert_eq!(answer.status(), StatusCode::OK, "no stream");
        assert_eq!(answer.headers()["content-type"], "text/event-stream");
        TestAsks {
            body: answer.into_body().into_data_stream(),
            text: String::new(),
            arrived: VecDeque::new(),
        }
    }

    /// Say that it has the `event` of `request`.
    ///
    /// # Panics
    /// If the call cannot be made.
    pub async fn ack(&self, broker: &TestBroker, request: &Id, event: &str) -> TestResponse {
        let path = format!("{ASKS}/{request}/ack");
        self.call(broker, "POST", &path, Some(&json!({"event": event})))
            .await
    }
}

impl TestLauncher<'_> {
    /// [`TrustedAppKey::asks`] of its app, which is also an approval screen.
    ///
    /// # Panics
    /// If it is refused.
    pub async fn asks(&self) -> TestAsks {
        self.app.asks(self.broker).await
    }
}

impl TestAsks {
    /// The next event, or `None` if the stream ended.
    ///
    /// # Panics
    /// If none arrives, or what does is no event.
    pub async fn next(&mut self) -> Option<AskEvent> {
        within_hang("the next event of a stream", async {
            loop {
                if let Some(event) = self.arrived.pop_front() {
                    return Some(event);
                }
                let chunk = self.body.next().await?.expect("a stream cannot fail");
                self.text
                    .push_str(std::str::from_utf8(&chunk).expect("whole characters"));
                while let Some((whole, rest)) = self.text.split_once("\n\n") {
                    let event = parsed(whole);
                    let rest = rest.to_owned();
                    self.arrived.extend(event);
                    self.text = rest;
                }
            }
        })
        .await
    }

    /// The events up to the first for which `is_last` holds, with that.
    ///
    /// # Panics
    /// If the stream ends before.
    pub async fn until(&mut self, is_last: impl Fn(&AskEvent) -> bool) -> Vec<AskEvent> {
        let mut read = Vec::new();
        loop {
            let event = self.next().await.expect("the stream ended");
            let done = is_last(&event);
            read.push(event);
            if done {
                return read;
            }
        }
    }
}

/// The event that `text` is, or `None` for a comment.
fn parsed(text: &str) -> Option<AskEvent> {
    if text.starts_with(':') {
        return None;
    }
    let (name, data) = text.split_once('\n').expect("two lines");
    let name = name.strip_prefix("event: ").expect("a name");
    let data = data.strip_prefix("data: ").expect("data");
    Some(AskEvent {
        name: name.to_owned(),
        data: serde_json::from_str(data).expect("one line of JSON"),
    })
}
