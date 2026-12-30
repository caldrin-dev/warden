use serde_json::{Value, json};
use warden_broker_proto::Id;
use warden_broker_proto::launch::call::CallAction;
use warden_broker_proto::operation::Digest;
use warden_broker_proto::release::RepoName;

use super::super::{AskedCall, CallScope};

fn id(n: u8) -> Id {
    format!("{n:032x}").parse().unwrap()
}

/// Every reach over two projects, two repositories and two sessions.
fn reaches() -> Vec<Value> {
    let mut reaches = vec![json!({"scope": "all_sessions"})];
    for project in [id(1), id(2)] {
        reaches.push(json!({"scope": "project", "project": project}));
        for repository in ["example/service", "example/other"] {
            reaches
                .push(json!({"scope": "repository", "project": project, "repository": repository}));
            for session in [id(3), id(4)] {
                reaches.push(json!({"scope": "session", "project": project,
                                    "repository": repository, "session": session}));
            }
        }
    }
    reaches
}

fn permissions() -> Vec<Value> {
    let github = [
        "metadata:read",
        "issues:read",
        "issues:write",
        "pull_requests:read",
        "issues:write,pull_requests:read",
        "contents:write,issues:read",
    ];
    let github = github.map(|rights| json!({"kind": "github", "rights": rights}));
    let push = [
        &["topic/"][..],
        &["topic/a/"],
        &["fix/"],
        &["fix/", "topic/"],
    ];
    let push = push.map(|prefixes| json!({"kind": "push", "prefixes": prefixes}));
    let mut permissions = vec![json!({"kind": "fetch"}), json!({"kind": "commit"})];
    permissions.extend(github);
    permissions.extend(push);
    for (service, method, path) in [
        ("status-api", "GET", "/v1/a"),
        ("status-api", "POST", "/v1/a"),
        ("status-api", "GET", "/v1/b"),
        ("other-api", "GET", "/v1/a"),
    ] {
        permissions
            .push(json!({"kind": "api", "service": service, "method": method, "path": path}));
    }
    for (target, user) in [
        ("build-host", "deploy"),
        ("build-host", "admin"),
        ("other-host", "deploy"),
    ] {
        permissions.push(json!({"kind": "ssh", "target": target, "user": user}));
    }
    permissions
}

fn scope(reach: &Value, permission: &Value) -> CallScope {
    let scope = json!({"app": id(9), "reach": reach, "permission": permission,
                       "destination": Digest::of(b"where it goes")});
    serde_json::from_value(scope).unwrap()
}

/// A call of each kind for each set of rights, branch, path and user above.
fn actions() -> Vec<CallAction> {
    let mut actions = vec![
        json!({"kind": "fetch"}),
        json!({"kind": "push_refs"}),
        json!({"kind": "commit"}),
    ];
    for branch in ["topic/x", "topic/a/x", "fix/x"] {
        actions.push(json!({"kind": "push", "branch": branch}));
    }
    for mut permission in permissions() {
        if permission["kind"] == "github" {
            actions.push(json!({"kind": "github", "method": "GET", "path": "/x",
                                "right": permission["rights"]}));
        } else if permission["kind"] == "api" || permission["kind"] == "ssh" {
            actions.push(permission.take());
        }
    }
    let read = |action| serde_json::from_value(action).unwrap();
    actions.into_iter().map(read).collect()
}

/// Over all pairs of these rules: they overlap if there is a call that both cover, and only then.
#[test]
fn two_rules_overlap_when_a_call_is_covered_by_both() {
    let (app, projects, sessions) = (id(9), [id(1), id(2)], [id(3), id(4)]);
    let repositories: [RepoName; 2] =
        ["example/service", "example/other"].map(|name| name.parse().unwrap());
    let (actions, permissions) = (actions(), permissions());
    let mut calls = Vec::new();
    for (project, session) in projects
        .iter()
        .flat_map(|project| sessions.iter().map(move |session| (project, session)))
    {
        for repository in &repositories {
            calls.extend(actions.iter().map(|action| AskedCall {
                app: &app,
                project,
                session: Some(session),
                repository,
                repository_id: None,
                action,
            }));
        }
    }
    // How far a rule reaches and what it is for do not depend on each other, so the rules here differ
    // in one of them.
    let commits = json!({"kind": "commit"});
    let here = json!({"scope": "session", "project": id(1), "repository": "example/service",
                      "session": id(3)});
    let by_reach = reaches()
        .iter()
        .map(|reach| scope(reach, &commits))
        .collect();
    let by_kind = permissions.iter().map(|kind| scope(&here, kind)).collect();
    let sets: [Vec<CallScope>; 2] = [by_reach, by_kind];
    for scopes in sets {
        for one in &scopes {
            assert!(calls.iter().any(|call| one.covers(*call)), "{one:?}");
            for other in &scopes {
                let is_shared = calls
                    .iter()
                    .any(|call| one.covers(*call) && other.covers(*call));
                assert_eq!(one.overlaps(other), is_shared, "{one:?} {other:?}");
            }
        }
    }
}

/// Where a name or an ID leaves it open whether two repositories are the same one, they are, and so
/// are two accounts. Another destination makes no difference.
#[test]
fn what_may_be_the_same_place_overlaps() {
    let fetch = json!({"kind": "fetch"});
    let at = |name: &str, number: Option<u64>| {
        let mut reach = json!({"scope": "repository", "project": id(1), "repository": name});
        if let Some(number) = number {
            reach["repository_id"] = json!(number);
        }
        scope(&reach, &fetch)
    };
    let stopped = at("example/service", Some(1001));
    for (saved, overlaps) in [
        (at("example/service", Some(1002)), true),
        (at("Example/Service", None), true),
        (at("example/renamed", Some(1001)), true),
        (at("example/other", Some(1002)), false),
        (at("example/other", None), false),
    ] {
        assert_eq!(stopped.overlaps(&saved), overlaps, "{saved:?}");
        assert_eq!(saved.overlaps(&stopped), overlaps, "{saved:?}");
    }
    let of = |account: &str| {
        let reach = json!({"scope": "all_sessions", "account": account});
        scope(&reach, &fetch)
    };
    assert!(of("example").overlaps(&of("other")));
    let mut moved = stopped.clone();
    moved.destination = Digest::of(b"elsewhere");
    assert!(stopped.overlaps(&moved));
    let mut theirs = stopped.clone();
    theirs.app = id(8);
    assert!(!stopped.overlaps(&theirs));
}
