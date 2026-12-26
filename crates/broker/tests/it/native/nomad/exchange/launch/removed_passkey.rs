//! What a passkey decides about operations is recorded only if that passkey is still enrolled
//! then.

use super::recorded::signed;
use super::{Fixture, Value};
use crate::common::removal::{assert_made_without_another, assert_refused_once_removed};

/// A signed approval of one operation: the path and the body that finish it.
async fn signed_approval(is_device: bool) -> (Fixture, String, Value) {
    let f = Fixture::of(is_device).await;
    let (_, url, digest) = f.propose().await;
    let finish = signed(&f, &url, &digest).await;
    (f, format!("{url}/finish"), finish)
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
