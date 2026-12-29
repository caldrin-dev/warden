//! What a rule for the calls of a launcher says that it covers.

use serde_json::{Value, json};
use warden_broker_proto::operation::Digest;

use super::super::{RuleNote, rule_does, rule_lets, rule_limits, rule_note};
use crate::requests::automatic::{CallPermission, CallScope};

/// A rule for `permission` that reaches as far as `reach`.
fn scope(permission: &Value, reach: &Value) -> CallScope {
    let scope = json!({
        "app": format!("{:032x}", 30), "reach": reach, "permission": permission,
        "destination": Digest::of(b"where it goes"),
    });
    serde_json::from_value(scope).unwrap()
}

/// The words of such a rule.
fn said(permission: &Value, reach: &Value) -> String {
    rule_lets(&"desk-app".parse().unwrap(), &scope(permission, reach))
}

/// Each reach, the narrowest first. A rule for GitHub that is for more than one repository is for
/// those of one account.
fn reaches(is_github: bool) -> [Value; 4] {
    let (project, session) = (format!("{:032x}", 31), format!("{:032x}", 32));
    let repository = "example/service";
    let mut reaches = [
        json!({"scope": "session", "project": project, "repository": repository,
               "session": session}),
        json!({"scope": "repository", "project": project, "repository": repository}),
        json!({"scope": "project", "project": project}),
        json!({"scope": "all_sessions"}),
    ];
    if is_github {
        for wide in &mut reaches[2..] {
            wide["account"] = json!("example");
        }
    }
    reaches
}

fn read_pulls() -> Value {
    json!({"kind": "github", "rights": "pull_requests:read"})
}

fn fetch() -> Value {
    json!({"kind": "fetch"})
}

fn push_to(prefixes: &[&str]) -> Value {
    json!({"kind": "push", "prefixes": prefixes})
}

fn deploy() -> Value {
    json!({"kind": "api", "service": "status-api", "method": "POST", "path": "/deploy"})
}

fn on_host() -> Value {
    json!({"kind": "ssh", "target": "build-host", "user": "deploy"})
}

fn commit() -> Value {
    json!({"kind": "commit"})
}

/// The first sentence of a warning, which is bold on the page, and the rest.
fn first(said: &'static str) -> (&'static str, &'static str) {
    let end = said.find(". ").unwrap() + 1;
    (&said[..end], said[end..].trim_start())
}

fn warning(said: &'static str) -> RuleNote {
    let (what, more) = first(said);
    RuleNote::Warning(what, more)
}

fn danger(said: &'static str) -> RuleNote {
    let (what, more) = first(said);
    RuleNote::Danger(what, more.to_owned())
}

#[test]
fn every_rule_says_what_it_covers() {
    let on_github = [
        "example/service in this session",
        "example/service in any session of this project",
        "any repository of the GitHub account example in this project, also those added later",
        "any repository of the GitHub account example, in any project where this is allowed, also \
         later ones",
    ];
    let in_sessions = [
        "in this session",
        "in any session of this project that works on example/service",
        "in any session of this project, also for repositories added later",
        "in any session, in any project where this is allowed, also later ones",
    ];
    let github = |rights: &str| json!({"kind": "github", "rights": rights});
    for (permission, what) in [
        (read_pulls(), "read pull requests of"),
        (
            github("issues:write,pull_requests:read,checks:read"),
            "change issues and read checks and pull requests of",
        ),
        (
            github("organization_projects:admin"),
            "administer organization projects of",
        ),
        (github("metadata:read"), "read metadata of"),
        (fetch(), "fetch"),
        (push_to(&["topic/"]), "push to topic/ branches of"),
        (
            push_to(&["topic/", "fix/", "docs/"]),
            "push to topic/, fix/ and docs/ branches of",
        ),
    ] {
        for (reach, place) in reaches(true).iter().zip(on_github) {
            let expected = format!("desk-app can {what} {place}");
            assert_eq!(said(&permission, reach), expected);
        }
    }
    for (permission, what) in [
        (deploy(), "send POST /deploy to status-api"),
        (on_host(), "run any command on build-host as deploy"),
        (commit(), "have any commit signed"),
    ] {
        for (reach, place) in reaches(false).iter().zip(in_sessions) {
            let expected = format!("desk-app can {what} {place}");
            assert_eq!(said(&permission, reach), expected);
        }
    }
}

/// What the review asks and warns of, by the permission alone.
#[test]
fn every_rule_says_what_the_owner_will_not_see() {
    let changes = json!({"kind": "github", "rights": "issues:write"});
    for (permission, does, note) in [
        (
            read_pulls(),
            "read pull requests",
            RuleNote::Calm("You will not see the calls."),
        ),
        (
            changes,
            "change issues",
            warning(
                "Any change that this GitHub permission allows, not only this one. You will not \
             see the calls.",
            ),
        ),
        (
            fetch(),
            "fetch with git",
            RuleNote::Calm(
                "It can read all code and history there. You will not see what it reads.",
            ),
        ),
        (
            push_to(&["topic/"]),
            "push",
            warning(
                "It can also remove commits from these branches. You will not see what it pushes.",
            ),
        ),
        (
            deploy(),
            "send POST /deploy",
            warning("Any query, headers and body, not only these. You will not see them."),
        ),
        (
            on_host(),
            "run any command on build-host",
            danger(
                "Any command, not only this one. It can do all that deploy can do there. You will \
             not see the commands.",
            ),
        ),
        (
            commit(),
            "sign commits",
            warning(
                "Any commit, whatever it changes. You will not see them. The signature is valid \
             in any repository.",
            ),
        ),
    ] {
        let permission: CallPermission = serde_json::from_value(permission).unwrap();
        let (said, host) = rule_does(&permission);
        assert_eq!(
            [Some(said.as_str()), host]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" "),
            does
        );
        assert_eq!(rule_note(&permission), note);
    }
}

/// The question stays short, so that the warning under it is in view. The sentence has all of the
/// path.
#[test]
fn a_long_path_is_whole_in_the_sentence_only() {
    let path = format!("/v1/{}", "a/".repeat(200));
    let mut long = deploy();
    long["path"] = json!(path);
    let permission: CallPermission = serde_json::from_value(long.clone()).unwrap();
    let (does, _) = rule_does(&permission);
    assert!(does.ends_with("... (shortened)"), "{does}");
    let whole = said(&long, &reaches(false)[0]);
    assert!(whole.contains(&path), "{whole}");
}

#[test]
fn the_details_of_a_rule_say_what_it_does_not_cover() {
    let other = "It covers no other app, and nothing that the project is not enrolled for.";
    let resumed = "It goes on when this session is resumed. A fork of the session is not covered.";
    let within = "It covers example/service in this project only.";
    let work = "It covers this session’s work on example/service only.";
    for (permission, limit) in [
        (
            read_pulls(),
            "It covers only calls that need no other GitHub permission than pull_requests:read, \
             at exactly this level.",
        ),
        (
            fetch(),
            "It covers only reading with git, and the list of branches that a push begins with. \
             A push is not covered.",
        ),
        (
            push_to(&["topic/", "fix/"]),
            "It covers branches that start with topic/ or fix/. No other branch is covered, also \
             not one that is allowed later. A push can start the workflows of the repository.",
        ),
    ] {
        let [session, repository, project, all] =
            reaches(true).map(|reach| rule_limits(&scope(&permission, &reach)));
        assert_eq!(session, [limit, resumed, other]);
        assert_eq!(repository, [limit, within, other]);
        assert_eq!(project, [limit, other]);
        assert_eq!(all, [limit, other]);
    }
    for (permission, limit) in [
        (
            deploy(),
            "It covers only POST and exactly /deploy. Another method or path is not covered.",
        ),
        (
            on_host(),
            "It covers only the user deploy on build-host. Another user or host is not covered.",
        ),
        (
            commit(),
            "It covers only signatures on commits. It does not let a push through.",
        ),
    ] {
        let [session, repository, project, all] =
            reaches(false).map(|reach| rule_limits(&scope(&permission, &reach)));
        assert_eq!(session, [limit, work, resumed, other]);
        assert_eq!(repository, [limit, within, other]);
        assert_eq!(project, [limit, other]);
        assert_eq!(all, [limit, other]);
    }
}
