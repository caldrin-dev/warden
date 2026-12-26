//! What a launcher and the owner are told of a change to an operation whose commit the
//! database did not confirm: that it may have been made, and where that can be seen.

use super::{Fixture, TestResponse, json, recorded::signed, request, within_hang};
use crate::unconfirmed::{assert_unknown, confirm_no_commit, error};

#[tokio::test]
async fn a_launcher_is_told_that_its_change_may_have_been_made() {
    // Each on a broker of its own: a commit that hangs keeps the write lock.
    let f = Fixture::new().await;
    let body = json!({"generation":f.generation,"request":request()});
    confirm_no_commit(&f.broker).await;
    let said = error(&f.post("create", &body).await);
    assert_unknown(&said);
    assert!(said.contains("was not handed out"), "{said}");

    let f = Fixture::new().await;
    let (reference, url, _) = f.propose().await;
    f.approve(&url).await;
    let send = json!({"operation_b64":reference["operation_b64"],"request":request()});
    confirm_no_commit(&f.broker).await;
    let said = error(&f.post("use", &send).await);
    assert_unknown(&said);
    assert!(said.contains("whether its approval is spent"), "{said}");
    assert!(f.upstream.received().is_empty(), "sent all the same");

    let f = Fixture::new().await;
    let (reference, _, _) = f.propose().await;
    confirm_no_commit(&f.broker).await;
    let said = error(&f.post("cancel", &reference).await);
    assert_unknown(&said);
    assert!(said.contains("whether it was cancelled"), "{said}");
}

#[tokio::test]
async fn an_approval_that_was_not_confirmed_holds_its_call_no_longer_than_another() {
    let f = Fixture::new().await;
    let (reference, url, digest) = f.propose().await;
    let finish = signed(&f, &url, &digest).await;
    confirm_no_commit(&f.broker).await;
    let answer = f.broker.post_json(&format!("{url}/finish"), &finish).await;
    assert_unknown(&error(&answer));
    within_hang("the approval to be made", async {
        while f.status(&reference).await != "approved" {
            tokio::task::yield_now().await;
        }
    })
    .await;
    let requests = &f.broker.state().requests;
    f.broker.clock.advance(299);
    requests.sweep_launches().await.unwrap();
    requests.sweep_expired().await.unwrap();
    assert!(f.broker.holds_calls());
    f.broker.clock.advance(1);
    requests.sweep_expired().await.unwrap();
    assert!(!f.broker.holds_calls());
}

/// What the owner decides about an operation.
#[derive(Debug, Clone, Copy)]
enum Change {
    Approve,
    Deny,
    Revoke,
}

/// Make `change` with its commit not confirmed. Returns the owner's answer.
async fn told(change: Change) -> TestResponse {
    let f = Fixture::new().await;
    let (_, url, digest) = f.propose().await;
    let (path, body) = match change {
        Change::Approve => (format!("{url}/finish"), signed(&f, &url, &digest).await),
        Change::Deny => (format!("{url}/deny"), json!({})),
        Change::Revoke => {
            let request = f.pending().await.remove(0);
            f.approve(&url).await;
            (format!("/requests/{request}/revoke"), json!({}))
        }
    };
    confirm_no_commit(&f.broker).await;
    f.broker.post_json(&path, &body).await
}

#[tokio::test]
async fn the_owner_is_told_that_a_change_to_an_operation_may_have_been_made() {
    // One after the other: the time that passes for one would pass for all.
    for change in [Change::Approve, Change::Deny, Change::Revoke] {
        let answer = Box::pin(told(change)).await;
        assert!(
            answer
                .body
                .contains("Pending, Access and History show whether it was"),
            "{change:?}: {}",
            answer.body
        );
        assert_unknown(&error(&answer));
    }
}
