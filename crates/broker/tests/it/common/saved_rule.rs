//! The owner's signature under a rule.

use axum::http::StatusCode;
use serde_json::{Value, json};
use warden_broker::testkit::{TestBroker, TestResponse};

/// Have the owner sign the rule that the review at `path` shows, saved with `input`. Returns the
/// review.
pub(crate) async fn save(broker: &TestBroker, path: &str, input: &Value) -> TestResponse {
    let review = broker.get(path).await;
    assert_eq!(review.status, StatusCode::OK, "{}", review.body);
    let digest = review.body.split_once("data-digest=\"").unwrap().1;
    let digest = digest.split_once('"').unwrap().0;
    let mut passkey = broker.enroll_soft_passkey().await;
    let begin = json!({"input":input,"digest":digest});
    let started = broker.post_json("/automatic/begin", &begin).await;
    let (ceremony, credential) = TestBroker::sign(&mut passkey, &started);
    let finish = json!({"input":input,"ceremony":ceremony,"credential":credential});
    let saved = broker.post_json("/automatic/finish", &finish).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
    review
}
