//! What a launcher and the owner are told of a change to an operation whose commit the
//! database did not confirm: that it may have been made, and where that can be seen.

use super::{Fixture, TestResponse, Value, json, recorded::signed, request, within_hang};
use crate::unconfirmed::{assert_unknown, confirm_no_commit, error};

/// Confirm no commit from now on, once it is on record that the owner was told of the `asked`
/// calls: that entry is made in the background, and would hang in the place of a later change.
async fn confirm_none_after(f: &Fixture, asked: usize) {
    f.broker.wait_for_audit_kind("notified", asked).await;
    confirm_no_commit(&f.broker).await;
}

#[tokio::test]
async fn a_launcher_is_told_that_its_change_may_have_been_made() {
    let f = Fixture::new().await;
    let body = json!({"generation":f.generation,"request":request()});
    let (approved, url, _) = f.propose().await;
    f.approve(&url).await;
    let send = json!({"operation_b64":approved["operation_b64"],"request":request()});
    let (waiting, _, _) = f.propose().await;
    confirm_none_after(&f, 2).await;

    let said = error(&unconfirmed(&f, f.post("create", &body)).await);
    assert_unknown(&said);
    assert!(said.contains("was not handed out"), "{said}");

    let said = error(&unconfirmed(&f, f.post("use", &send)).await);
    assert_unknown(&said);
    assert!(said.contains("whether its approval is spent"), "{said}");
    assert!(f.upstream.received().is_empty(), "sent all the same");

    let said = error(&unconfirmed(&f, f.post("cancel", &waiting)).await);
    assert_unknown(&said);
    assert!(said.contains("whether it was cancelled"), "{said}");
}

/// The answer to `change`, once the commit that it gave up on is made after all. That commit
/// keeps the write lock until then, which the next change would wait for.
async fn unconfirmed(f: &Fixture, change: impl Future<Output = TestResponse>) -> TestResponse {
    let made = async || -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM audit_entries")
            .fetch_one(&f.broker.state().pool)
            .await
            .unwrap()
    };
    let earlier = made().await;
    let answer = change.await;
    within_hang("the change to be made", async {
        while made().await == earlier {
            tokio::task::yield_now().await;
        }
    })
    .await;
    answer
}

#[tokio::test]
async fn an_approval_that_was_not_confirmed_holds_its_call_no_longer_than_another() {
    let f = Fixture::new().await;
    let (reference, url, digest) = f.propose().await;
    let finish = signed(&f, &url, &digest).await;
    confirm_none_after(&f, 1).await;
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

/// The path and the body with which the owner makes `change` in `f`.
async fn prepared(f: &Fixture, change: Change) -> (String, Value) {
    let (_, url, digest) = f.propose().await;
    match change {
        Change::Approve => (format!("{url}/finish"), signed(f, &url, &digest).await),
        Change::Deny => (format!("{url}/deny"), json!({})),
        Change::Revoke => {
            let request = f.pending().await.remove(0);
            f.approve(&url).await;
            (format!("/requests/{request}/revoke"), json!({}))
        }
    }
}

#[tokio::test]
async fn the_owner_is_told_that_a_change_to_an_operation_may_have_been_made() {
    let f = Fixture::new().await;
    let mut changes = Vec::new();
    // The revocation first, as it takes the one request that is pending.
    for change in [Change::Revoke, Change::Approve, Change::Deny] {
        changes.push((change, prepared(&f, change).await));
    }
    confirm_none_after(&f, changes.len()).await;
    // One after the other: the time that passes for one would pass for all.
    for (change, (path, body)) in changes {
        let answer = unconfirmed(&f, f.broker.post_json(&path, &body)).await;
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
