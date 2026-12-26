//! What a passkey decides about operations is recorded only if that passkey is still enrolled
//! then.

use super::recorded::signed;
use super::{Fixture, Value, json};
use crate::common::removal::{assert_made_without_another, assert_refused_once_removed};

/// A signed approval of one operation: the path and the body that finish it.
async fn signed_approval(is_device: bool) -> (Fixture, String, Value) {
    let f = Fixture::of(is_device).await;
    let (_, url, digest) = f.propose().await;
    let signed = signed(&f, &format!("{url}/begin"), &json!({"target": digest})).await;
    let finish = json!({"ceremony": signed["ceremony"], "credential": signed["credential"]});
    (f, format!("{url}/finish"), finish)
}

/// A signed approval of an operation with a rule for later ones.
async fn signed_rule() -> (Fixture, String, Value) {
    let f = Fixture::new().await;
    let (_, url, digest) = f.propose().await;
    let choice = json!({"target": digest, "advance": false, "uses": 1, "duration": 900});
    let finish = signed(&f, &format!("{url}/automatic/begin"), &choice).await;
    (f, format!("{url}/automatic/finish"), finish)
}

#[tokio::test]
async fn an_operation_needs_its_passkey_when_it_is_recorded() {
    let (f, path, finish) = Box::pin(signed_approval(false)).await;
    assert_refused_once_removed(&f.broker, f.broker.post_json(&path, &finish)).await;
}

#[tokio::test]
async fn an_operation_of_a_device_needs_its_passkey_when_it_is_recorded() {
    let (f, path, finish) = Box::pin(signed_approval(true)).await;
    assert_refused_once_removed(&f.broker, f.broker.post_json(&path, &finish)).await;
}

#[tokio::test]
async fn an_operation_does_not_need_another_passkey() {
    let (f, path, finish) = Box::pin(signed_approval(false)).await;
    assert_made_without_another(&f.broker, f.broker.post_json(&path, &finish)).await;
}

#[tokio::test]
async fn a_rule_for_operations_needs_its_passkey_when_it_is_recorded() {
    let (f, path, finish) = signed_rule().await;
    assert_refused_once_removed(&f.broker, f.broker.post_json(&path, &finish)).await;
}

#[tokio::test]
async fn a_rule_for_operations_does_not_need_another_passkey() {
    let (f, path, finish) = signed_rule().await;
    assert_made_without_another(&f.broker, f.broker.post_json(&path, &finish)).await;
}
