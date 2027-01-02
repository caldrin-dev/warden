//! What a pass for one kind of call does not cover.

use super::super::git::fetching;
use super::super::github::{REPOSITORY, at_github, issue, launcher};
use super::super::launches::PROJECT;
use super::super::push::{listing, may_push, pack, pushing};
use super::*;

/// Another repository that the project may fetch.
const OTHER: &str = "example/other";

/// `asked` as a call for `repository`.
fn of_repository(asked: &CreateCall, repository: &str) -> CreateCall {
    let mut asked = json!(but(asked, &json!({})));
    asked["repository"] = json!(repository);
    serde_json::from_value(asked).unwrap()
}

#[tokio::test]
async fn a_pass_for_a_fetch_covers_one_fetch_of_that_repository() {
    let (broker, _upstream) = at_github(10).await;
    let mut entries = may_push(&["topic/"]);
    entries.as_array_mut().unwrap().push(json!({
        "project": PROJECT, "repository": OTHER, "repository_id": 1002,
        "permission": {"kind": "fetch"},
    }));
    let app = TestLauncher::stored(&broker, APP, &entries).await;
    let launch = app.register(&Id::random()).await;
    let asked = fetching(&launch, b"wants");
    let call = left(&broker, &launch, &asked).await;
    approve(&broker, &call.link).await;
    let open = [(call.request.to_string(), None, false)];
    assert_eq!(passes_of(&broker).await, open);
    for (what, other) in [
        ("another repository", of_repository(&asked, OTHER)),
        ("the list before a push", listing(&launch)),
        ("a push", pushing(&launch, &pack())),
    ] {
        assert_eq!(by_pass(&broker, &launch, &other).await, None, "{what}");
        assert_eq!(passes_of(&broker).await, open, "{what}");
    }
    // What it asks git for is not shown, so any fetch of the repository is the same.
    let other_wants = fetching(&launch, b"other wants");
    assert!(by_pass(&broker, &launch, &other_wants).await.is_some());
    let second = again(&launch, &asked);
    assert_eq!(by_pass(&broker, &launch, &second).await, None);
}

/// The list of branches before a push, which is an answer to another question than a fetch.
#[tokio::test]
async fn a_pass_for_a_list_of_branches_covers_one_such_list() {
    let (broker, _upstream) = at_github(10).await;
    let app = TestLauncher::stored(&broker, APP, &may_push(&["topic/"])).await;
    let launch = app.register(&Id::random()).await;
    let call = left(&broker, &launch, &listing(&launch)).await;
    approve(&broker, &call.link).await;
    let open = [(call.request.to_string(), None, false)];
    for (what, other) in [
        ("a fetch", fetching(&launch, b"wants")),
        ("a push", pushing(&launch, &pack())),
    ] {
        assert_eq!(by_pass(&broker, &launch, &other).await, None, "{what}");
        assert_eq!(passes_of(&broker).await, open, "{what}");
    }
    let used = by_pass(&broker, &launch, &listing(&launch)).await;
    let (_, request) = used.unwrap();
    let spent = [(call.request.to_string(), Some(request.to_string()), false)];
    assert_eq!(passes_of(&broker).await, spent);
    assert_eq!(by_pass(&broker, &launch, &listing(&launch)).await, None);
}

#[tokio::test]
async fn a_pass_is_for_the_headers_that_were_shown() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let noted = |note: &str| but(&asked, &json!({"headers": [["x-note", note]]}));
    let call = left(&broker, &launch, &noted("first")).await;
    approve(&broker, &call.link).await;
    let open = [(call.request.to_string(), None, false)];
    // A fork of the session is a session of its own.
    let forked = app.register(&Id::random()).await;
    let retry = again(&forked, &noted("first"));
    assert_eq!(by_pass(&broker, &forked, &retry).await, None);
    for (what, other) in [
        ("another value", noted("second")),
        ("no header", again(&launch, &asked)),
    ] {
        assert_eq!(by_pass(&broker, &launch, &other).await, None, "{what}");
        assert_eq!(passes_of(&broker).await, open, "{what}");
    }
    let retry = again(&launch, &noted("first"));
    assert!(by_pass(&broker, &launch, &retry).await.is_some());
}

/// The permissions that a call of GitHub needs are those of its method, its path and its body. An
/// app cannot name others to have the pass, or anything else, take the call.
#[tokio::test]
async fn a_pass_is_not_used_by_a_call_that_names_another_right() {
    let (broker, _upstream) = at_github(10).await;
    let (_app, launch) = launcher(&broker, APP, &["issues:write", "contents:write"]).await;
    let asked = launch.asking(&broker, &issue("First")).await;
    let call = left(&broker, &launch, &asked).await;
    approve(&broker, &call.link).await;
    let open = [(call.request.to_string(), None, false)];
    let claimed = but(&asked, &json!({"right": "contents:write"}));
    assert_eq!(claimed.repository.to_string(), REPOSITORY);
    let answer = launch
        .post(&broker, "/v1/launch/create", &json!(claimed))
        .await;
    assert!(answer.status.is_client_error(), "{}", answer.body);
    assert_eq!(passes_of(&broker).await, open);
    let retry = again(&launch, &asked);
    assert!(by_pass(&broker, &launch, &retry).await.is_some());
}
