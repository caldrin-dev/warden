//! What the finish of a decision on a set checks again, after the passkey prompt.

use axum::http::StatusCode;
use serde_json::{Value, json};
use warden_broker::testkit::upstream::{Gate, HttpsUpstream, Received, Scripted};
use warden_broker::testkit::wait::within_hang;

use super::{Decided, Set, approve, ask, needs};

/// The end of the path that GitHub is asked for the tag of the release.
const TAG_REF: &str = "/git/ref/tags/v1.2.3";

/// The body that finishes the approval of all of `set`, signed.
async fn signed_all(set: &mut Set) -> Value {
    let choices = vec![approve("15m"); set.ids.len()];
    let entries = set.entries(&choices).await;
    let begin = set.begin(&entries).await;
    set.signed(&begin)
}

/// The SSH certificate authority cannot be read when the grants are built.
#[tokio::test]
async fn a_grant_that_cannot_be_built_names_its_permission() {
    let mut set = Set::waiting().await;
    let finish = signed_all(&mut set).await;
    set.broker.backend.set_ca_outage(Some("connect down"));

    let refused = set.post("finish", &finish).await;
    assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refused.header("warden-request"), set.ids[0]);
    set.assert_nothing_approved(&["pending"; 3]).await;
}

/// A set that waits: SSH, then a release. The fake is the release's GitHub.
async fn with_release() -> (Set, HttpsUpstream) {
    let (broker, key, github) = crate::release::ready().await;
    let github = github.unwrap();
    let auth = broker.enroll_soft_passkey().await;
    let release = crate::release::asked("nightly run");
    let release = json!({"access": release.access, "secs": 900});
    let (ids, token) = ask(&broker, &key, vec![needs(1)[0].clone(), release]).await;
    let set = Set {
        broker,
        auth,
        agent: "build-agent".to_owned(),
        key,
        token,
        ids,
        before: Decided::default(),
    };
    (set, github)
}

/// GitHub cannot be asked again about the release, which is the second of the set.
#[tokio::test]
async fn a_release_that_cannot_be_checked_again_names_its_permission() {
    let (mut set, github) = with_release().await;
    let finish = signed_all(&mut set).await;
    let down = Scripted::with_body(500, "{}");
    github.github_release().answer_everything_with(down);

    let refused = set.post("finish", &finish).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(refused.header("warden-request"), set.ids[1]);
    set.assert_nothing_approved(&["pending"; 2]).await;
}

/// The set was checked against the agent that the page named. A request moves to another one
/// while GitHub is asked about the release, so only the check under the lock can see it.
#[tokio::test]
async fn a_request_that_moves_while_the_release_is_checked_again_is_not_approved() {
    let (mut set, github) = with_release().await;
    let finish = signed_all(&mut set).await;
    set.broker.add_agent("other").await;
    let gate = Gate::new();
    let fake = github.github_release();
    // There is no tag, as before.
    fake.answer_path_with(TAG_REF, Scripted::status(404).held_by(&gate));
    let asked = || {
        let calls = fake.record();
        let of_tag = |call: &Received| call.path_and_query.ends_with(TAG_REF);
        calls.into_iter().filter(of_tag).count()
    };
    let before = asked();
    let moving = async {
        within_hang("the release being checked again", async {
            while asked() == before {
                tokio::task::yield_now().await;
            }
        })
        .await;
        let moved = "UPDATE requests SET agent = 'other' WHERE id = $1";
        set.damage(moved, 0).await;
        gate.open();
    };

    let (refused, ()) = tokio::join!(set.post("finish", &finish), moving);
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(set.count("SELECT count(*) FROM grants").await, 0);
    let approved = "SELECT count(*) FROM requests WHERE status <> 'pending'";
    assert_eq!(set.count(approved).await, 0);
}

/// An SSH target and two paths of one API secret: two policies, read by each step.
#[tokio::test]
async fn each_step_of_a_decision_reads_a_shared_policy_once() {
    let mut set = Set::waiting().await;
    let all = [approve("15m"), approve("15m"), approve("15m")];
    let entries = set.entries(&all).await;
    let before = set.broker.backend.policy_reads();
    let begin = set.begin(&entries).await;
    assert_eq!(set.broker.backend.policy_reads() - before, 2, "begin");

    let finish = set.signed(&begin);
    let before = set.broker.backend.policy_reads();
    let done = set.post("finish", &finish).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert_eq!(set.broker.backend.policy_reads() - before, 2, "finish");
}

/// The page named `bot`, and the owner signed for that. All of the set says `other` by the
/// time it is finished.
#[tokio::test]
async fn a_set_that_moved_to_another_agent_is_not_what_was_signed() {
    let mut set = Set::waiting().await;
    let finish = signed_all(&mut set).await;
    set.broker.add_agent("other").await;
    for at in 0..3 {
        let moved = "UPDATE requests SET agent = 'other' WHERE id = $1";
        set.damage(moved, at).await;
    }

    let refused = set.post("finish", &finish).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    set.assert_stored(["pending"; 3], "moved").await;
    assert_eq!(set.count("SELECT count(*) FROM grants").await, 0);
}
