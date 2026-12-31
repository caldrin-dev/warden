//! Which call can use a pass, and that only one does.

use warden_broker_proto::launch::call::Shown;

use super::super::github::{REPOSITORY, at_github, issue, launcher};
use super::super::launches::PROJECT;
use super::super::push::{listing, pack, pusher, pushing};
use super::super::signing::{a_commit, signer};
use super::super::ssh::{command_asker, running};
use super::super::{in_line, overtaken};
use super::*;
use warden_broker_proto::Window;

/// Each of `others` waits and leaves the pass for `asked` as it is, which then covers `asked`.
async fn covers_only(
    broker: &TestBroker,
    launch: &TestLaunch,
    asked: &CreateCall,
    others: Vec<(&str, CreateCall)>,
) {
    let call = left(broker, launch, asked).await;
    approve(broker, &call.link).await;
    let open = [(call.request.to_string(), None, false)];
    assert_eq!(passes_of(broker).await, open);
    for (what, other) in others {
        assert_eq!(by_pass(broker, launch, &other).await, None, "{what}");
        assert_eq!(passes_of(broker).await, open, "{what}");
    }
    let retry = by_pass(broker, launch, &again(launch, asked)).await;
    assert!(retry.is_some());
}

/// `asked` as another call, for `repository`.
fn elsewhere(asked: &CreateCall, repository: &str) -> CreateCall {
    let mut asked = json!(but(asked, &json!({})));
    asked["repository"] = json!(repository);
    serde_json::from_value(asked).unwrap()
}

fn a_body(text: &str) -> Value {
    json!({"body": Shown::of(text.as_bytes())})
}

#[tokio::test]
async fn a_pass_is_for_the_same_kind_and_session() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    serves(&broker, &upstream);
    let calls = [
        ("GET", "/v1/status"),
        ("GET", "/v1/other"),
        ("POST", "/v1/status"),
    ];
    let mut entries = may_call(&calls);
    let mut other = may_call(&calls[..1]);
    other[0]["repository"] = json!("example/other");
    let all = entries.as_array_mut().unwrap();
    all.push(other[0].clone());
    let app = TestLauncher::new(&broker, APP, &entries).await;
    let session = Id::random();
    let launch = app.register(&session).await;
    let (asked, _) = reading(&launch);
    let call = left(&broker, &launch, &asked).await;
    approve(&broker, &call.link).await;

    let other_session = app.register(&Id::random()).await;
    let retry = again(&other_session, &asked);
    assert_eq!(by_pass(&broker, &other_session, &retry).await, None);
    for (what, other) in [
        ("another repository", elsewhere(&asked, "example/other")),
        ("another path", but(&asked, &json!({"path": "/v1/other"}))),
        ("another method", but(&asked, &json!({"method": "POST"}))),
        ("a query", but(&asked, &json!({"query": "all=true"}))),
        ("a body", but(&asked, &a_body("{}"))),
    ] {
        assert_eq!(by_pass(&broker, &launch, &other).await, None, "{what}");
    }
    let open = [(call.request.to_string(), None, false)];
    assert_eq!(passes_of(&broker).await, open);
    // Another launch of the session, while the one that asked is live.
    let sibling = app.register(&session).await;
    let retry = again(&sibling, &asked);
    assert!(by_pass(&broker, &sibling, &retry).await.is_some());
}

#[tokio::test]
async fn a_pass_for_a_call_of_github_is_for_the_same_body() {
    let (broker, _upstream) = at_github(10).await;
    let (_app, launch) = launcher(&broker, APP, &["issues:write"]).await;
    let asked = launch.asking(&broker, &issue("First")).await;
    let other = launch.asking(&broker, &issue("Second")).await;
    covers_only(&broker, &launch, &asked, vec![("another title", other)]).await;
}

#[tokio::test]
async fn a_pass_for_a_push_is_for_the_same_branch_and_commits() {
    let (broker, _upstream) = at_github(10).await;
    let (_app, launch) = pusher(&broker, APP).await;
    let asked = pushing(&launch, &pack());
    let commit = "c".repeat(40);
    let others = vec![
        (
            "another branch",
            but(&asked, &json!({"branch": "topic/another"})),
        ),
        ("another new commit", but(&asked, &json!({"new": commit}))),
        ("another old commit", but(&asked, &json!({"old": commit}))),
        ("the list before a push", listing(&launch)),
    ];
    covers_only(&broker, &launch, &asked, others).await;
}

#[tokio::test]
async fn a_pass_for_a_command_is_for_the_same_command_and_input() {
    let (broker, _upstream) = at_github(10).await;
    let (_app, launch) = command_asker(&broker).await;
    let (asked, _) = running(&launch, "deploy", "uptime", "");
    let others = vec![
        (
            "another command",
            running(&launch, "deploy", "uptime -p", "").0,
        ),
        ("an input", running(&launch, "deploy", "uptime", "all").0),
    ];
    covers_only(&broker, &launch, &asked, others).await;
}

#[tokio::test]
async fn a_pass_for_a_signature_is_for_the_same_commit() {
    let (broker, _upstream) = at_github(10).await;
    let (_app, launch) = signer(&broker).await;
    let (asked, bytes) = a_commit(&launch);
    let other = String::from_utf8(bytes).unwrap() + "Another line\n";
    let other = but(&asked, &json!({"object": Shown::of(other.as_bytes())}));
    covers_only(&broker, &launch, &asked, vec![("another commit", other)]).await;
}

/// The owner answers for what a page showed. Where it showed only a size and a hash, the answer is
/// for that call alone.
#[tokio::test]
async fn a_call_that_was_not_shown_whole_gives_no_pass() {
    let (broker, _upstream) = at_github(10).await;
    let (_app, launch) = signer(&broker).await;
    let (asked, bytes) = a_commit(&launch);
    let asked = but(&asked, &json!({"object": Shown::unshown(&bytes)}));
    let call = left(&broker, &launch, &asked).await;
    approve(&broker, &call.link).await;
    assert_eq!(passes_of(&broker).await, []);
    assert_eq!(approved_operations(&broker).await, 0);
    assert_eq!(
        by_pass(&broker, &launch, &again(&launch, &asked)).await,
        None
    );
}

#[tokio::test]
async fn a_give_up_and_an_approval_in_either_order_leave_one_use() {
    let upstream = HttpsUpstream::start().await;
    for leaves_first in [true, false] {
        let broker = TestBroker::new().await;
        let (_app, launch) = reader(&broker, &upstream).await;
        let (asked, _) = reading(&launch);
        // So that the passkey is enrolled before.
        let earlier = waits(&broker, &launch, &again(&launch, &asked)).await;
        approve(&broker, &earlier.link).await;
        let path = format!("/requests/{}/revoke", earlier.request);
        let revoked = broker.post_json(&path, &json!({})).await;
        assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.body);

        let call = waits(&broker, &launch, &asked).await;
        // The entry for each ring is written after the answer, and would wait in line as well.
        broker.wait_for_audit_kind("notified", 2).await;
        let leaving = async {
            abandon(&broker, &launch, &call.operation).await;
        };
        let approving = broker.approve(&call.link, Window::M15);
        let approval = if leaves_first {
            in_line(&broker, leaving, approving).await.1
        } else {
            in_line(&broker, approving, leaving).await.0
        };
        // The page of the first did not say that the command had left, so nothing is approved.
        let (answer, passes) = if leaves_first {
            (StatusCode::CONFLICT, 0)
        } else {
            (StatusCode::OK, 1)
        };
        assert_eq!(approval.status, answer, "{}", approval.body);
        // Never a call that can be sent and a pass: the answer is carried by the pass, whichever
        // came first.
        assert_eq!(approved_operations(&broker).await, 0, "{leaves_first}");
        assert_eq!(passes_of(&broker).await.len(), passes, "{leaves_first}");
        let retry = again(&launch, &asked);
        let retried = by_pass(&broker, &launch, &retry).await;
        assert_eq!(retried.is_some(), !leaves_first);
    }
}

#[tokio::test]
async fn two_retries_at_once_use_a_pass_once() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let call = left(&broker, &launch, &asked).await;
    approve(&broker, &call.link).await;
    let retries = [again(&launch, &asked), again(&launch, &asked)];
    let retry = async |asked: &CreateCall| {
        let answer = launch
            .post(&broker, "/v1/launch/create", &json!(asked))
            .await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        answer.json()["status"].as_str().unwrap().to_owned()
    };
    let both = async { tokio::join!(retry(&retries[0]), retry(&retries[1])) };
    let (first, second) = overtaken(&broker, both, async |_| {}).await;
    let mut became = [first.as_str(), second.as_str()];
    became.sort_unstable();
    assert_eq!(became, ["approved", "waiting"]);
    assert_eq!(approved_operations(&broker).await, 1);
}

#[tokio::test]
async fn a_caller_that_never_asks_gets_the_pass_and_a_check_leaves_it() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let call = left(&broker, &launch, &asked).await;
    approve(&broker, &call.link).await;
    let check = json!({"project": PROJECT, "session": launch.session, "repository": REPOSITORY,
                       "calls": [asked.call.action()]});
    let answer = app.post("/v1/launch/check", &check).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    // It says what a rule covers, and a pass is none.
    let uncovered = json!([{"covered": false, "reason": "no_rule"}]);
    assert_eq!(answer.json(), uncovered);
    assert!(!passes_of(&broker).await[0].2);

    let never = |asked: &CreateCall| {
        let mut asked = json!(again(&launch, asked));
        asked["without_rule"] = json!("refuse");
        asked
    };
    let create = async |asked: &Value| launch.post(&broker, "/v1/launch/create", asked).await;
    let rung = rung_in_the_end(&broker).await;
    let first = create(&never(&asked)).await.json();
    assert_eq!(first["status"], "approved", "{first}");
    assert_eq!(first.get("rule"), None);
    let second = create(&never(&asked)).await.json();
    assert_eq!(second, json!({"status": "refused", "reason": "no_rule"}));
    assert_eq!(rung_in_the_end(&broker).await, rung);
}
