//! What a passkey decides about operations is recorded only if that passkey is still enrolled
//! then.

use warden_broker::audit::AuditEvent;

use super::recorded::signed;
use super::{Fixture, Value, within_hang};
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

/// The broker has two sessions. While the lock is held, the entry for the ring would wait for it
/// with the one that the decision needs.
#[tokio::test]
async fn an_entry_that_is_still_to_be_written_does_not_hold_up_the_decision() {
    let f = Fixture::of(false).await;
    let audit = &f.broker.state().audit;
    let late = audit.stall_appends(|event| matches!(event, AuditEvent::Notified { .. }));
    let (_, url, digest) = f.propose().await;
    let finish = signed(&f, &url, &digest).await;
    within_hang("the entry for the ring", late.until_holding(1)).await;
    drop(late);
    let path = format!("{url}/finish");
    assert_refused_once_removed(&f.broker, f.broker.post_json(&path, &finish)).await;
    assert!(
        f.broker
            .audit_types()
            .await
            .contains(&"notified".to_owned())
    );
}
