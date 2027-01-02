//! The owner's signature under a rule.

use axum::http::StatusCode;
use serde_json::{Value, json};
use warden_broker::testkit::{SoftAuthenticator, TestBroker, TestResponse};
use webauthn_rs::prelude::PublicKeyCredential;

/// Have the owner sign the rule that the review at `path` shows, saved with `input`, by the
/// broker's own passkey. Returns the review.
pub(crate) async fn save(broker: &TestBroker, path: &str, input: &Value) -> TestResponse {
    broker.enroll_default().await;
    let sign = async |started: &TestResponse| broker.sign_with_default(started).await;
    save_signed(broker, path, input, sign).await
}

/// [`save`], signed with `passkey`.
pub(crate) async fn save_with(
    broker: &TestBroker,
    passkey: &mut SoftAuthenticator,
    path: &str,
    input: &Value,
) -> TestResponse {
    let sign = async |started: &TestResponse| TestBroker::sign(passkey, started);
    save_signed(broker, path, input, sign).await
}

async fn save_signed(
    broker: &TestBroker,
    path: &str,
    input: &Value,
    sign: impl AsyncFnOnce(&TestResponse) -> (Value, PublicKeyCredential),
) -> TestResponse {
    let review = broker.get(path).await;
    assert_eq!(review.status, StatusCode::OK, "{}", review.body);
    let digest = review.body.split_once("data-digest=\"").unwrap().1;
    let digest = digest.split_once('"').unwrap().0;
    let begin = json!({"input":input,"digest":digest});
    let started = broker.post_json("/automatic/begin", &begin).await;
    let (ceremony, credential) = sign(&started).await;
    let finish = json!({"input":input,"ceremony":ceremony,"credential":credential});
    let saved = broker.post_json("/automatic/finish", &finish).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
    review
}
