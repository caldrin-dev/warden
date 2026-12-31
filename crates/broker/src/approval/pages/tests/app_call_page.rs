//! The pages that list a call of a trusted app: a short one, and one whose values are as long as
//! they get.

use maud::Html;
use warden_broker_proto::launch::call::{CallAccess, CallAction};
use warden_broker_proto::{Access, CreateRequest, Goal, Window};

use super::super::{history, not_held, pending};
use super::{
    HistoryEntry, LinkHosts, NOW, PendingEntry, agent, fingerprint, goal, history_entries, id,
    long_goal, operation_fixtures,
};
use crate::operation::EndedBy;
use crate::requests::NOT_HELD;
use crate::requests::call_outcome::{CallOutcome, Sent};
use crate::requests::history::Details;
use crate::requests::{ActiveOperation, ActiveOperations, ApprovedCall, Ended, OperationState};

pub(super) mod commit;
pub(super) mod service;
pub(super) mod ssh;

const APP: &str = "desk-app";
const WHY: &str = "File the bug that the nightly build found";

fn call(repository: &str, path: &str, right: &str, label: &str) -> CallAccess {
    CallAccess {
        app: id(30),
        project: id(31),
        project_label: label.parse().unwrap(),
        repository: repository.parse().unwrap(),
        repository_id: Some(1001),
        session: id(32),
        generation: id(33),
        action: CallAction::Github {
            method: "POST".to_owned(),
            path: path.to_owned(),
            right: right.to_owned(),
        },
        digest: "a".repeat(64).parse().unwrap(),
    }
}

fn short() -> CallAccess {
    let path = "/repos/example/service/issues";
    call("example/service", path, "issues:write", "service")
}

fn graphql() -> CallAccess {
    call("example/service", "/graphql", "issues:write", "service")
}

fn fetch() -> CallAccess {
    CallAccess {
        action: CallAction::Fetch {},
        ..short()
    }
}

fn push_refs() -> CallAccess {
    CallAccess {
        action: CallAction::PushRefs {},
        ..short()
    }
}

fn push() -> CallAccess {
    CallAccess {
        action: CallAction::Push {
            branch: "topic/a".to_owned(),
        },
        ..short()
    }
}

/// The longest names of a repository, and a path of 512 bytes.
fn long() -> CallAccess {
    let owner = "example-".repeat(5);
    let name = "long-service-name-".repeat(6);
    let repository = format!("{}/{}", &owner[..39], &name[..100]);
    let mut path = format!("/repos/{repository}/contents/");
    path.push_str(&"generated-directory/".repeat(30));
    path.truncate(512);
    let right = "actions:write,contents:write,issues:write,metadata:read,pull_requests:write";
    call(&repository, &path, right, &"long-project-".repeat(4))
}

fn request(access: CallAccess, goal: Goal) -> CreateRequest {
    CreateRequest {
        goal,
        access: Access::Call(Box::new(access)),
        window: Window::M15,
        session: None,
        link: None,
    }
}

fn waiting(access: CallAccess, goal: Goal) -> PendingEntry {
    PendingEntry {
        id: id(1),
        agent: agent(APP),
        fingerprint: fingerprint(1),
        destination: None,
        request: request(access, goal),
        expires_at: NOW + 240,
        is_left: false,
    }
}

fn approved(access: CallAccess, goal: Goal) -> ActiveOperation {
    ActiveOperation {
        request: id(2),
        agent: agent(APP),
        fingerprint: fingerprint(2),
        goal,
        access: ApprovedCall::App(Box::new(access)),
        state: OperationState::Ready,
        live_until: NOW + 240,
        auto_approved: false,
        automatic_rule: None,
    }
}

fn past(access: CallAccess, goal: Goal, status: &str, ended: Option<EndedBy>) -> HistoryEntry {
    HistoryEntry {
        id: id(3),
        agent: agent(APP),
        fingerprint: fingerprint(3),
        request: request(access, goal),
        status: status.to_owned(),
        created_at: NOW - 600,
        granted_secs: None,
        details: Details {
            ended: ended.map(|by| Ended {
                by,
                answer_secs: 1800,
                of_app: true,
            }),
            ..Details::default()
        },
    }
}

/// An approved call whose approval was used, after which nothing more can happen to it.
fn used(sent: Sent) -> HistoryEntry {
    used_by(short(), sent)
}

/// As [`used`], for the call `access`.
fn used_by(access: CallAccess, sent: Sent) -> HistoryEntry {
    let mut entry = past(access, goal(WHY), "approved", None);
    entry.details.call = Some(CallOutcome {
        sent,
        ..operation_fixtures::ANSWERED
    });
    entry
}

/// A call that was completed, one that was never sent and one that nobody knows of, with the words
/// that History has for each.
fn outcomes() -> [(HistoryEntry, &'static str); 3] {
    [
        (used(Sent::Answered(200)), "Completed"),
        (
            used(Sent::Refused(Some(422))),
            "Not sent: GitHub refused warden's own login (422). Nothing was changed.",
        ),
        (
            used(Sent::Unanswered),
            "Call outcome unknown: it may have been carried out",
        ),
    ]
}

/// An approved call that was not sent before the device that approved it was removed. Nothing in the
/// record of the call says when that was.
fn without_approver() -> HistoryEntry {
    let mut entry = past(short(), goal(WHY), "revoked", None);
    entry.details.call = Some(CallOutcome {
        sent: Sent::No,
        ..operation_fixtures::ANSWERED
    });
    entry.details.grant_expires = Some(NOW + 240);
    entry.details.revoked_by = Some(EndedBy::ApproverRemoved.as_str().to_owned());
    entry
}

fn access(access: CallAccess, goal: Goal) -> Html {
    let calls = ActiveOperations {
        readable: vec![approved(access, goal)],
        unreadable: Vec::new(),
        passes: Vec::new(),
    };
    operation_fixtures::access(&calls, 3, NOW)
}

pub(super) fn pages() -> Vec<(&'static str, Html)> {
    let hosts = LinkHosts::default();
    let entries = [
        past(short(), goal(WHY), "pending", None),
        past(short(), goal(WHY), "approved", None),
        past(short(), goal(WHY), "denied", None),
        past(short(), goal(WHY), "cancelled", Some(EndedBy::LaunchClosed)),
        past(short(), goal(WHY), "expired", Some(EndedBy::NoAnswer)),
    ];
    let of = |status: usize| history(&entries[status..], &hosts);
    vec![
        (
            "pending-app-call",
            pending(&[waiting(short(), goal(WHY))], &hosts, NOW),
        ),
        (
            "pending-app-call-long",
            pending(&[waiting(long(), long_goal())], &hosts, NOW),
        ),
        (
            "pending-app-call-graphql",
            pending(&[waiting(graphql(), goal(WHY))], &hosts, NOW),
        ),
        ("grants-app-call-graphql", access(graphql(), goal(WHY))),
        (
            "history-app-call-graphql",
            history(&[past(graphql(), goal(WHY), "approved", None)], &hosts),
        ),
        ("grants-app-call", access(short(), goal(WHY))),
        ("grants-app-call-fetch", access(fetch(), goal(WHY))),
        (
            "history-app-call-fetch",
            history(&[past(fetch(), goal(WHY), "approved", None)], &hosts),
        ),
        ("grants-app-call-push-refs", access(push_refs(), goal(WHY))),
        (
            "history-app-call-push-refs",
            history(&[past(push_refs(), goal(WHY), "approved", None)], &hosts),
        ),
        ("grants-app-call-push", access(push(), goal(WHY))),
        (
            "history-app-call-push",
            history(&[used_by(push(), Sent::Answered(200))], &hosts),
        ),
        ("grants-app-call-long", access(long(), long_goal())),
        ("history-app-call-waiting", of(0)),
        ("history-app-call-approved", of(1)),
        ("history-app-call-denied", of(2)),
        ("history-app-call-cancelled", of(3)),
        ("history-app-call-expired", of(4)),
        (
            "history-app-call-outcomes",
            history(&outcomes().map(|(entry, _)| entry), &hosts),
        ),
        (
            "history-app-call-ended",
            history(
                &[
                    without_approver(),
                    past(short(), goal(WHY), "cancelled", Some(EndedBy::NonceUsed)),
                ],
                &hosts,
            ),
        ),
        (
            "history-app-call-long",
            history(&[past(long(), long_goal(), "approved", None)], &hosts),
        ),
        ("approve-app-call-not-held", not_held(NOT_HELD)),
    ]
}

/// The header of the table says "Agent" and "Goal", as most rows are of agents.
#[test]
fn history_says_that_a_call_is_of_an_app_and_of_which_session() {
    let mut entries = history_entries();
    let of_agents = history(&entries, &LinkHosts::default()).into_string();
    entries.push(past(short(), goal(WHY), "denied", None));
    let html = history(&entries, &LinkHosts::default()).into_string();
    let row = html.rsplit("<tr>").next().unwrap();
    for said in [
        r#"<td class="who" data-label="Trusted app"><bdi>desk-app</bdi><span class="detail">Trusted app<br>"#,
        r#"<td><div class="field reason"><span>Session (from the launcher)</span><bdi class="said">"#,
    ] {
        assert!(row.contains(said), "{said}: {row}");
        assert_eq!(html.matches(said).count(), 1, "{said}: {html}");
        assert!(!of_agents.contains(said), "{said}: {of_agents}");
    }
    for label in ["Agent", "Goal"] {
        let label = format!(r#"data-label="{label}""#);
        assert!(!row.contains(&label), "{label}: {row}");
    }
}

/// A call of an app says what became of it in the words for the call of an agent.
#[test]
fn history_says_what_became_of_a_used_call_of_an_app() {
    for (entry, words) in outcomes() {
        let html = history(&[entry], &LinkHosts::default()).into_string();
        for said in [
            r#"<span class="chip">Approved</span>"#.to_owned(),
            format!("<span>{words}</span>"),
            "Session (from the launcher)".to_owned(),
        ] {
            assert_eq!(html.matches(&said).count(), 1, "{said}: {html}");
        }
    }
}

/// It does not say that the approval goes on until its time is over.
#[test]
fn history_names_what_ended_an_approval_without_a_time() {
    let html = history(&[without_approver()], &LinkHosts::default()).into_string();
    for said in [
        r#"<span class="chip">Approved</span>"#,
        "<span>Never sent</span>",
        "<span>Revoked · approver removed</span>",
    ] {
        assert_eq!(html.matches(said).count(), 1, "{said}: {html}");
    }
    assert!(!html.contains("Expires "), "{html}");
}

/// Only the body of a GraphQL call shows which permissions it needs, and none of these pages has
/// it. They do not know whether the owner was shown it.
#[test]
fn a_graphql_call_that_is_not_held_has_permissions_that_nothing_confirms() {
    let mut found = 0;
    for (name, page) in pages() {
        let Some((_, call)) = name.split_once("-app-call") else {
            continue;
        };
        let html = page.into_string();
        // The refusal shows no call.
        if call == "-not-held" {
            continue;
        }
        let claims = call == "-graphql";
        found += usize::from(claims);
        let said = [
            "May modify: not known without the body",
            "<div>Permissions (not confirmed here, as Warden does not keep the body) <code>",
        ];
        assert!(!html.contains("Permissions (from the launcher)"), "{html}");
        for said in said {
            assert_eq!(html.contains(said), claims, "{name}: {said}: {html}");
        }
        let read = "<div>Permissions <code>";
        assert_eq!(html.contains(read), !claims, "{name}: {html}");
        assert_eq!(
            html.contains("Can modify: issues"),
            !claims && !["-long", "-fetch", "-push-refs", "-push"].contains(&call),
            "{name}: {html}"
        );
    }
    assert_eq!(found, 3);
}

/// Its request keeps no more than that, and it cannot have changed anything.
#[test]
fn a_fetch_only_reads_on_access_and_in_history() {
    let on_access = access(fetch(), goal(WHY)).into_string();
    let entry = past(fetch(), goal(WHY), "approved", None);
    let in_history = history(&[entry], &LinkHosts::default()).into_string();
    for (what, html) in [("access", &on_access), ("history", &in_history)] {
        for said in [
            "<code><bdi>git fetch</bdi></code>",
            "Read-only",
            "contents:read",
            "What it asked git for is not kept.",
        ] {
            assert!(html.contains(said), "{what}: {said}: {html}");
        }
        for wrong in ["Can modify", "its body", "may still take effect"] {
            assert!(!html.contains(wrong), "{what}: {wrong}: {html}");
        }
    }
    let ends = "Revoke ends the fetch, also while git answers. The launcher keeps what it already \
                got of the answer.";
    assert!(on_access.contains(ends), "{on_access}");
    let other = access(short(), goal(WHY)).into_string();
    assert!(!other.contains(ends) && other.contains("may still take effect"));
}

/// Also once it is over, and nobody is told that a push that was sent did nothing.
#[test]
fn a_push_names_its_branch_on_access_and_in_history() {
    let of = |call: fn() -> CallAccess| {
        let entry = past(call(), goal(WHY), "approved", None);
        [
            access(call(), goal(WHY)).into_string(),
            history(&[entry], &LinkHosts::default()).into_string(),
        ]
    };
    for html in of(push) {
        for said in [
            "<code><bdi>git push topic/a</bdi></code>",
            "Can modify: branch topic/a",
            "contents:write",
            "Its commits and the size of its pack are not kept.",
        ] {
            assert!(html.contains(said), "{said}: {html}");
        }
        assert!(!html.contains("Read-only"), "{html}");
    }
    for html in of(push_refs) {
        for said in ["list of branches for a git push", "Read-only"] {
            assert!(html.contains(said), "{said}: {html}");
        }
        assert!(!html.contains("Can modify"), "{html}");
    }
    let [on_access, _] = of(push);
    let revokes = "Revoke stops the push if it is not sent yet. One that was sent may still update \
                   the branch.";
    assert!(on_access.contains(revokes), "{on_access}");
}

/// Git says inside its answer whether it took a push, and warden does not read that. So History does
/// not say that the push was made.
#[test]
fn history_does_not_say_that_git_took_a_push() {
    let of = |call: CallAccess, sent| {
        history(&[used_by(call, sent)], &LinkHosts::default()).into_string()
    };
    let answered = "<span>Git answered. Warden does not read whether it took the push: look at the \
                    branch.</span>";
    let pushed = of(push(), Sent::Answered(200));
    assert!(pushed.contains(answered), "{pushed}");
    assert!(!pushed.contains("Completed"), "{pushed}");
    // One that nobody answered is told as before, and so is every other call.
    let unknown = of(push(), Sent::Unanswered);
    assert!(unknown.contains("Call outcome unknown"), "{unknown}");
    for call in [short(), fetch(), push_refs()] {
        let html = of(call, Sent::Answered(200));
        assert!(html.contains("<span>Completed</span>"), "{html}");
        assert!(!html.contains("Git answered"), "{html}");
    }
}

/// What the launcher calls its session does not stand as a sentence of warden's.
#[test]
fn every_page_says_that_the_session_is_from_the_launcher() {
    for page in [
        pending(&[waiting(short(), goal(WHY))], &LinkHosts::default(), NOW),
        access(short(), goal(WHY)),
        history(
            &[past(short(), goal(WHY), "approved", None)],
            &LinkHosts::default(),
        ),
    ] {
        let html = page.into_string();
        let family = r#"<div class="field reason"><span>Session (from the launcher)</span>"#;
        assert_eq!(html.matches(family).count(), 1, "{html}");
    }
}

/// The card names the app, and the owner knows it by nothing else.
#[test]
fn the_id_of_the_app_is_on_no_page() {
    let app = short().app;
    let mut naming = 0;
    for (name, page) in pages() {
        let html = page.into_string();
        naming += usize::from(html.contains(APP));
        assert!(!html.contains(app.as_str()), "{name}: {html}");
    }
    assert_eq!(naming, pages().len() - 1, "all but the refusal name it");
}
