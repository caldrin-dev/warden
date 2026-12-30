//! Which calls are the same to a pass: those that differ in nothing that the owner is shown of them.

use warden_broker_proto::Id;
use warden_broker_proto::launch::call::{Call, CallAccess, Shown};
use warden_broker_proto::operation::Digest;

use super::pass_kind;

fn access(call: &Call) -> CallAccess {
    CallAccess {
        app: Id::random(),
        project: Id::random(),
        project_label: "service".parse().unwrap(),
        repository: "example/service".parse().unwrap(),
        repository_id: Some(1),
        session: Id::random(),
        generation: Id::random(),
        action: call.action(),
        digest: Digest::of(Id::random().as_str().as_bytes()),
    }
}

fn kind(access: &CallAccess, call: &Call) -> String {
    pass_kind(access, call).expect("shown whole").to_string()
}

fn of(text: &str) -> Shown {
    Shown::of(text.as_bytes())
}

fn github(method: &str, path: &str, query: &str, right: &str, body: &str) -> Call {
    Call::Github {
        method: method.to_owned(),
        path: path.to_owned(),
        query: query.to_owned(),
        right: right.to_owned(),
        body: of(body),
    }
}

fn api(service: &str, method: &str, path: &str, query: &str, header: &str, body: &str) -> Call {
    Call::Api {
        service: service.parse().unwrap(),
        method: method.to_owned(),
        path: path.to_owned(),
        query: query.to_owned(),
        headers: vec![("x-mode".to_owned(), header.to_owned())],
        body: of(body),
    }
}

fn ssh(target: &str, user: &str, command: &str, stdin: &str) -> Call {
    Call::Ssh {
        target: target.parse().unwrap(),
        user: user.parse().unwrap(),
        command: command.to_owned(),
        stdin: of(stdin),
    }
}

fn push(branch: &str, old: &str, new: &str, pack: &str) -> Call {
    Call::Push {
        branch: branch.to_owned(),
        old: old.repeat(40),
        new: new.repeat(40),
        pack: of(pack),
    }
}

fn commit(object: &str) -> Call {
    Call::Commit { object: of(object) }
}

/// Each of `others` differs from `call` in one part that the owner is shown.
fn differ(call: &Call, others: &[(&str, Call)]) {
    let access = access(call);
    let base = kind(&access, call);
    assert_eq!(kind(&access, &call.clone()), base);
    let mut seen = vec![base];
    for (what, other) in others {
        let other = kind(&access, other);
        assert!(!seen.contains(&other), "{what}");
        seen.push(other);
    }
}

#[test]
fn a_call_of_github_is_the_same_only_in_all_that_is_shown() {
    let base = github("POST", "/repos/a", "q=1", "issues:write", "one");
    let others = [
        (
            "method",
            github("PATCH", "/repos/a", "q=1", "issues:write", "one"),
        ),
        (
            "path",
            github("POST", "/repos/b", "q=1", "issues:write", "one"),
        ),
        (
            "query",
            github("POST", "/repos/a", "q=2", "issues:write", "one"),
        ),
        (
            "right",
            github("POST", "/repos/a", "q=1", "contents:write", "one"),
        ),
        (
            "body",
            github("POST", "/repos/a", "q=1", "issues:write", "two"),
        ),
    ];
    differ(&base, &others);
}

#[test]
fn a_call_of_a_service_is_the_same_only_in_all_that_is_shown() {
    let base = api("home-api", "POST", "/v1/a", "q=1", "dry", "one");
    let others = [
        (
            "service",
            api("other-api", "POST", "/v1/a", "q=1", "dry", "one"),
        ),
        (
            "method",
            api("home-api", "PUT", "/v1/a", "q=1", "dry", "one"),
        ),
        (
            "path",
            api("home-api", "POST", "/v1/b", "q=1", "dry", "one"),
        ),
        (
            "query",
            api("home-api", "POST", "/v1/a", "q=2", "dry", "one"),
        ),
        (
            "a header",
            api("home-api", "POST", "/v1/a", "q=1", "wet", "one"),
        ),
        (
            "body",
            api("home-api", "POST", "/v1/a", "q=1", "dry", "two"),
        ),
    ];
    differ(&base, &others);
}

#[test]
fn a_command_is_the_same_only_on_the_same_target_by_the_same_login() {
    let base = ssh("switch-01", "deploy", "uptime", "");
    let others = [
        ("target", ssh("switch-02", "deploy", "uptime", "")),
        ("user", ssh("switch-01", "admin", "uptime", "")),
        ("command", ssh("switch-01", "deploy", "uptime -p", "")),
        ("input", ssh("switch-01", "deploy", "uptime", "all")),
    ];
    differ(&base, &others);
}

#[test]
fn a_push_is_the_same_by_its_branch_and_commits() {
    let base = push("topic/a", "a", "b", "one pack");
    let others = [
        ("branch", push("topic/b", "a", "b", "one pack")),
        ("old commit", push("topic/a", "c", "b", "one pack")),
        ("new commit", push("topic/a", "a", "c", "one pack")),
        ("the list before a push", Call::PushRefs {}),
        ("a fetch", Call::Fetch {}),
    ];
    differ(&base, &others);
    // Git packs the same commits in many ways. The owner is shown the size and the hash of the pack,
    // but not what it holds: the commits say that.
    let access = access(&base);
    let repacked = push("topic/a", "a", "b", "another pack");
    assert_eq!(kind(&access, &repacked), kind(&access, &base));
}

#[test]
fn a_signature_is_the_same_only_for_the_same_commit() {
    differ(&commit("one"), &[("commit", commit("two"))]);
}

/// Also the same call, for another app, project or repository.
#[test]
fn whose_call_it_is_and_of_what_repository_counts() {
    let call = Call::Fetch {};
    let base = access(&call);
    let mut app = base.clone();
    app.app = Id::random();
    let mut project = base.clone();
    project.project = Id::random();
    let mut repository = base.clone();
    repository.repository = "example/other".parse().unwrap();
    let mut repository_id = base.clone();
    repository_id.repository_id = Some(2);
    let first = kind(&base, &call);
    for other in [app, project, repository, repository_id] {
        assert_ne!(kind(&other, &call), first, "{other:?}");
    }
    let mut again = base.clone();
    again.generation = Id::random();
    again.session = Id::random();
    // The session and the launch are kept beside the digest.
    assert_eq!(kind(&again, &call), first);
}

/// A body that is said to be empty is no hidden one, and the owner reads that there is none. A call
/// that has the hash of another body with it is refused before anybody is asked, and is not the call
/// with that body here either.
#[test]
fn a_body_of_another_size_is_another_body() {
    let mut claimed = of("one");
    (claimed.bytes, claimed.text) = (0, None);
    for call in [
        github("POST", "/repos/a", "", "issues:write", "one"),
        api("home-api", "POST", "/v1/a", "", "dry", "one"),
        ssh("switch-01", "deploy", "uptime", "one"),
        commit("one"),
    ] {
        let mut empty = call.clone();
        match &mut empty {
            Call::Github { body, .. }
            | Call::Api { body, .. }
            | Call::Ssh { stdin: body, .. }
            | Call::Commit { object: body } => *body = claimed.clone(),
            Call::Fetch {} | Call::PushRefs {} | Call::Push { .. } => unreachable!(),
        }
        differ(&call, &[("size", empty)]);
    }
}

#[test]
fn a_call_that_is_not_shown_whole_is_like_no_other() {
    let hidden = Shown::unshown(b"one");
    let mut calls = [
        github("POST", "/repos/a", "", "issues:write", "one"),
        api("home-api", "POST", "/v1/a", "", "dry", "one"),
        ssh("switch-01", "deploy", "uptime", "one"),
        commit("one"),
    ];
    for (at, call) in calls.iter_mut().enumerate() {
        match call {
            Call::Github { body, .. }
            | Call::Api { body, .. }
            | Call::Ssh { stdin: body, .. }
            | Call::Commit { object: body } => *body = hidden.clone(),
            Call::Fetch {} | Call::PushRefs {} | Call::Push { .. } => unreachable!(),
        }
        assert_eq!(pass_kind(&access(call), call), None, "{at}");
    }
}
