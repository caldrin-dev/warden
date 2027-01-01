//! The pages of permissions for calls of `warden launch` that an agent asks for ahead: alone,
//! in a set, and what an approval leaves on Access and in History.

use maud::Html;
use warden_broker_proto::operation::Provider;
use warden_broker_proto::permissions::OperationPermission;
use warden_broker_proto::{Access, CreateRequest, Window};

use super::super::automatic_fixtures::linked;
use super::super::operation_fixtures::{READ, view};
use super::super::{active_grants, idle};
use super::{
    Asked, LinkHosts, NOW, PendingEntry, PendingList, PendingSet, PendingView, RuleTarget, agent,
    api, fingerprint, goal, id, page_fixture, page_for, pending, pending_page, with_rule,
};
use crate::approval::pages::approve::TOKEN;
use crate::approval::pages::{access_page, approve, automatic, history};
use crate::operation::nomad::Action;
use crate::operation::permission::{self, Permission};
use crate::requests::automatic::{PermissionTerms, RulePlan};
use crate::requests::history::Details;
use crate::requests::{ActiveGrants, ActiveOperations, Destination, HistoryEntry};

const WHY: &str = "Roll out the web fix tonight, with retries";

fn eight_hours() -> Window {
    "8h".parse().unwrap()
}

/// The page's view of a request for `action` on `resource`.
fn asked(action: Action, resource: Option<&str>) -> PendingView {
    let call = view(&READ, goal(WHY), false, None);
    let mut scope = call.operation.as_ref().unwrap().rule_scope().unwrap();
    let provider = Provider::Nomad {
        namespace: "default".to_owned(),
        region: "global".to_owned(),
    };
    let action = permission::Action::Nomad(action);
    scope.place = action.place(&provider);
    scope.permission = Permission {
        action: action.clone(),
        resource: resource.map(str::to_owned),
    };
    let request = CreateRequest {
        goal: goal(WHY),
        access: Access::Permission(Box::new(OperationPermission {
            target: scope.target.clone(),
            project: scope.project.clone(),
            repository: scope.repository.clone(),
            provider,
            action: action.stored(),
            resource: resource.map(str::to_owned),
            logs: false,
        })),
        window: eight_hours(),
        session: None,
        link: None,
    };
    let terms = PermissionTerms::new(scope, None).unwrap();
    let destination = Destination::Permission(Box::new(terms));
    pending(agent("build-agent"), request, destination)
}

fn deploy() -> PendingView {
    asked(Action::DeployJob, Some("web"))
}

pub(in crate::approval::pages::tests) fn read() -> PendingView {
    asked(Action::ReadJob, Some("web"))
}

fn target(view: &PendingView) -> RuleTarget {
    let Destination::Permission(terms) = &view.destination else {
        panic!("not a permission")
    };
    RuleTarget::Operation(Box::new(terms.scope.clone()))
}

/// `deploy`, where approving replaces the rule that the owner has for the same calls.
pub(in crate::approval::pages::tests) fn replacing() -> PendingView {
    let mut view = deploy();
    let (mut rule, _) = page_fixture();
    rule.scope.target = target(&view);
    rule.scope.expires_at = Some(NOW + 86_400);
    let Destination::Permission(terms) = &view.destination else {
        panic!("not a permission")
    };
    let terms = PermissionTerms::new(terms.scope.clone(), Some(rule)).unwrap();
    view.destination = Destination::Permission(Box::new(terms));
    view
}

/// The rule for the calls of `view` that Always approve saves.
fn always(view: &PendingView) -> RulePlan {
    let (_, mut plan) = page_fixture();
    plan.scopes[0].target = target(view);
    plan.scopes[0].expires_at = None;
    plan
}

/// `view` in a set, with Always approve.
fn offered(view: PendingView) -> Asked {
    Asked {
        request: Some(view.request.clone()),
        offer: Ok((always(&view), "1".repeat(64))),
        view: Ok(view),
    }
}

/// Where Always approve on the page of one permission leads.
fn review() -> Html {
    let view = deploy();
    let approval = Some((eight_hours(), &view, TOKEN));
    automatic::review(&always(&view), "reviewed", "{}", approval)
}

fn set() -> Html {
    let asked = vec![offered(deploy()), offered(read()), with_rule(api(&["GET"]))];
    page_for(&agent("build-agent"), &goal(WHY), asked)
}

/// One permission alone and two in a set.
fn waiting() -> Html {
    let entry = |n, view: PendingView| PendingEntry {
        id: id(n),
        agent: view.agent,
        fingerprint: fingerprint(n),
        request: view.request,
        destination: Some(view.destination),
        expires_at: NOW + 1740,
        is_left: false,
    };
    let list = PendingList {
        readable: vec![entry(1, deploy())],
        sets: vec![PendingSet {
            id: id(99),
            entries: vec![entry(20, deploy()), entry(21, read())],
        }],
        ..PendingList::default()
    };
    pending_page(&list, &LinkHosts::default(), NOW)
}

/// Access with the rules that approving for a time and always saved.
fn saved() -> Html {
    let rule = |view: &PendingView, expires_at| {
        let (mut rule, _) = page_fixture();
        rule.scope.target = target(view);
        rule.scope.expires_at = expires_at;
        rule.asked_ahead = true;
        rule
    };
    let rules = [rule(&deploy(), Some(NOW + 28_800)), rule(&read(), None)];
    let grants = ActiveGrants {
        readable: active_grants().split_off(active_grants().len() - 1),
        unreadable: Vec::new(),
    };
    let calls = ActiveOperations {
        readable: Vec::new(),
        unreadable: Vec::new(),
        passes: Vec::new(),
    };
    let rules = automatic::saved(&rules, NOW);
    let live = idle(&grants.readable);
    access_page(
        &calls,
        &grants,
        &live,
        &LinkHosts::default(),
        NOW,
        0,
        &rules,
    )
}

fn past() -> Html {
    let entry = |n, view: PendingView, status: &str| HistoryEntry {
        id: id(n),
        agent: view.agent,
        fingerprint: fingerprint(n),
        request: view.request,
        status: status.to_owned(),
        created_at: NOW - 600,
        granted_secs: None,
        details: Details {
            saved_rule: (status == "approved").then(|| linked(id(21))),
            ..Details::default()
        },
    };
    let entries = [entry(1, deploy(), "approved"), entry(2, read(), "denied")];
    history(&entries, &LinkHosts::default())
}

pub(in crate::approval::pages::tests) fn pages() -> Vec<(&'static str, Html)> {
    let hosts = LinkHosts::default();
    vec![
        ("approve-ahead", approve(&deploy(), &hosts, NOW)),
        ("approve-ahead-read", approve(&read(), &hosts, NOW)),
        ("approve-ahead-replaces", approve(&replacing(), &hosts, NOW)),
        ("approve-ahead-set", set()),
        ("automatic-ahead-review", review()),
        ("pending-ahead", waiting()),
        ("access-ahead", saved()),
        ("history-ahead", past()),
    ]
}

/// What the calls do, where, and that nobody is asked while it lasts.
#[test]
fn a_permission_says_what_it_allows_and_that_nobody_is_asked() {
    let alone = approve(&deploy(), &LinkHosts::default(), NOW).into_string();
    for page in [alone.clone(), set().into_string()] {
        for said in [
            "Without asking you for",
            "Can run any code, keep access, replace the broker or stop this job.",
            "<bdi>default</bdi>",
            "<bdi>web</bdi>",
        ] {
            assert!(page.contains(said), "{said}: {page}");
        }
    }
    assert!(!alone.contains("Approve once"), "{alone}");
    assert!(alone.contains("You cannot approve just one"), "{alone}");
}

/// Approving ends what the earlier rule approved, so the page says so before.
#[test]
fn a_permission_that_replaces_a_rule_says_that_its_unfinished_calls_end() {
    let page = approve(&replacing(), &LinkHosts::default(), NOW).into_string();
    for said in [
        "Approving this replaces your rule for the same calls",
        "Calls that it approved and that have not finished end.",
    ] {
        assert!(page.contains(said), "{said}: {page}");
    }
}

/// No call exists yet, so none is approved now.
#[test]
fn a_set_does_not_say_that_a_permission_is_for_a_call_now() {
    let page = set().into_string();
    let now = "Now, and later without asking you.";
    let ahead = "These calls never ask you, until you pause or remove the rule.";
    assert_eq!(page.matches(ahead).count(), 2, "{page}");
    assert_eq!(page.matches(now).count(), 1, "{page}");
}

/// The review from the page of one permission says what the rule allows, with the red warning,
/// and approves no call now.
#[test]
fn the_review_of_a_permission_says_what_the_rule_allows() {
    let page = review().into_string();
    for said in [
        "Can run any code, keep access, replace the broker or stop this job.",
        "Matching calls are approved without asking you, whatever else they say.",
        "Approve and save rule",
        WHY,
    ] {
        assert!(page.contains(said), "{said}: {page}");
    }
    for call in ["Approves now", "Approve this request for"] {
        assert!(!page.contains(call), "{call}: {page}");
    }
}

/// Two permissions that differ only in where, or in the log, have different lines in the
/// notification, on Pending and in History.
#[test]
fn a_line_names_the_region_and_the_log_unless_they_are_the_usual() {
    let line = |region: &str, logs| {
        let Access::Permission(mut wanted) = deploy().request.access else {
            panic!("not a permission")
        };
        wanted.provider = Provider::Nomad {
            namespace: "default".to_owned(),
            region: region.to_owned(),
        };
        wanted.logs = logs;
        permission::summary_ahead(&wanted, None)
    };
    let usual = line("global", false);
    assert!(usual.ends_with(" web in namespace default"), "{usual}");
    let west = format!("{usual}, region west");
    assert_eq!(line("west", false), west);
    let log = ", and read one log of each deployment";
    assert_eq!(line("west", true), format!("{west}{log}"));
}

/// The lines of a set on Pending tell its permissions apart, each with its own warning.
#[test]
fn each_permission_of_a_set_names_its_calls_on_pending() {
    let page = waiting().into_string();
    let lines: Vec<&str> = page
        .split("<li data-member=")
        .skip(1)
        .map(|rest| rest.split_once("</li>").unwrap().0)
        .collect();
    let [deploy, read] = lines[..] else {
        panic!("{page}")
    };
    assert!(deploy.contains("web") && deploy.contains("Can run any code"));
    assert!(read.contains("web") && read.contains("Read-only"), "{read}");
}
