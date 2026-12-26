//! What a launcher and the owner are told of a change to an operation whose commit the
//! database did not confirm: that it may have been made, and where that can be seen.

use super::{Fixture, Id, TestResponse, Value, json, recorded::signed, request};
use crate::unconfirmed::{assert_unknown, confirm_no_commit, error};

/// Approve the operation at `url` once.
async fn approve(f: &Fixture, url: &str, digest: &str) {
    let answer = finish(f, url, digest).await;
    let done = f.broker.post_json(&format!("{url}/finish"), &answer).await;
    assert!(done.status.is_success(), "{}", done.body);
}

/// The signed answer that approves the operation at `url` once.
async fn finish(f: &Fixture, url: &str, digest: &str) -> Value {
    let finish = signed(f, &format!("{url}/begin"), &json!({"target":digest})).await;
    json!({"ceremony":finish["ceremony"],"credential":finish["credential"]})
}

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
    let (reference, url, digest) = f.propose().await;
    approve(&f, &url, &digest).await;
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

/// A change that the owner makes on the pages of operations and rules.
#[derive(Debug, Clone, Copy)]
enum Change {
    Approve,
    SaveRule,
    Deny,
    Revoke,
    RemoveRule,
}

/// Make `change` with its commit not confirmed. Returns the owner's answer.
async fn told(change: Change) -> TestResponse {
    let f = Fixture::new().await;
    let (_, url, digest) = f.propose().await;
    let (path, body) = match change {
        Change::Approve => (format!("{url}/finish"), finish(&f, &url, &digest).await),
        Change::SaveRule => {
            let choice = json!({"target":digest,"advance":false,"uses":1,"duration":900});
            let finish = signed(&f, &format!("{url}/automatic/begin"), &choice).await;
            (format!("{url}/automatic/finish"), finish)
        }
        Change::Deny => (format!("{url}/deny"), json!({})),
        Change::Revoke => {
            approve(&f, &url, &digest).await;
            (format!("{url}/revoke"), json!({}))
        }
        Change::RemoveRule => {
            super::automatic::save(&f, &url, &digest, false).await;
            let id: String = sqlx::query_scalar("SELECT id FROM proxy_rules")
                .fetch_one(&f.broker.state().pool)
                .await
                .unwrap();
            let id = Id::try_from(id).unwrap();
            (format!("/proxy-rules/{id}/delete"), json!({}))
        }
    };
    confirm_no_commit(&f.broker).await;
    f.broker.post_json(&path, &body).await
}

#[tokio::test]
async fn the_owner_is_told_that_a_change_to_an_operation_may_have_been_made() {
    let changes = [
        Change::Approve,
        Change::SaveRule,
        Change::Deny,
        Change::Revoke,
        Change::RemoveRule,
    ];
    let all = changes.map(|change| (change, tokio::spawn(told(change))));
    for (change, answer) in all {
        let answer = answer.await.unwrap();
        assert!(
            answer.body.contains("Reload this page"),
            "{change:?}: {}",
            answer.body
        );
        assert_unknown(&error(&answer));
    }
}
