//! The owner's signature under a rule.

use axum::http::StatusCode;
use serde_json::{Value, json};
use warden_broker::testkit::{SoftAuthenticator, TestBroker, TestResponse};
use webauthn_rs::prelude::PublicKeyCredential;

/// Have the owner sign the rule that the review at `path` shows, saved with `input`. Returns the
/// review.
pub(crate) async fn save(broker: &TestBroker, path: &str, input: &Value) -> TestResponse {
    broker.enroll_default().await;
    let (review, started) = begin(broker, path, input).await;
    let signed = broker.sign_with_default(&started).await;
    finish(broker, input, signed).await;
    review
}

/// [`save`], signed with `passkey`.
pub(crate) async fn save_with(
    broker: &TestBroker,
    passkey: &mut SoftAuthenticator,
    path: &str,
    input: &Value,
) -> TestResponse {
    let (review, started) = begin(broker, path, input).await;
    finish(broker, input, TestBroker::sign(passkey, &started)).await;
    review
}

/// The review at `path`, and what the owner's passkey has to sign for it.
async fn begin(broker: &TestBroker, path: &str, input: &Value) -> (TestResponse, TestResponse) {
    let review = broker.get(path).await;
    assert_eq!(review.status, StatusCode::OK, "{}", review.body);
    let digest = review.body.split_once("data-digest=\"").unwrap().1;
    let digest = digest.split_once('"').unwrap().0;
    let begin = json!({"input":input,"digest":digest});
    let started = broker.post_json("/automatic/begin", &begin).await;
    (review, started)
}

async fn finish(
    broker: &TestBroker,
    input: &Value,
    (ceremony, credential): (Value, PublicKeyCredential),
) {
    let finish = json!({"input":input,"ceremony":ceremony,"credential":credential});
    let saved = broker.post_json("/automatic/finish", &finish).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
}
