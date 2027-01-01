//! The pages of permissions for calls to AWS that an agent asks for ahead: one whose calls have a
//! narrow credential, and one whose calls have the whole role.

use maud::Html;
use serde_json::json;
use warden_broker_proto::permissions::OperationPermission;
use warden_broker_proto::{Access, CreateRequest};

use super::super::automatic_fixtures::linked;
use super::super::{id, pending};
use super::{
    Call, LinkHosts, NOW, WHY, agent, approve, create_stack, fingerprint, goal, history, read,
};
use crate::approval::pages::pending_page;
use crate::requests::automatic::PermissionTerms;
use crate::requests::history::Details;
use crate::requests::{
    Destination, HistoryEntry, PendingEntry, PendingList, PendingSet, PendingView,
};

/// The page's view of a request for every call of the operation of `call`, which an agent names by
/// its `service` and its `operation`.
fn asked(call: &Call, service: &str, operation: &str) -> PendingView {
    let one = super::asked(call);
    let scope = one.operation.as_ref().unwrap().rule_scope().unwrap();
    let Access::Operation(access) = one.request.access else {
        panic!("not a call")
    };
    let request = CreateRequest {
        goal: goal(WHY),
        access: Access::Permission(Box::new(OperationPermission {
            target: scope.target.clone(),
            project: scope.project.clone(),
            repository: scope.repository.clone(),
            provider: access.provider,
            action: json!({"aws": {"service": service, "operation": operation}}),
            resource: None,
            logs: false,
        })),
        window: "8h".parse().unwrap(),
        session: None,
        link: None,
    };
    let terms = PermissionTerms::new(scope, None).unwrap();
    let destination = Destination::Permission(Box::new(terms));
    pending(agent("build-agent"), request, destination)
}

fn narrowed() -> PendingView {
    asked(&read(), "ec2", "DescribeInstances")
}

fn whole_role() -> PendingView {
    asked(&create_stack(), "cloudformation", "CreateStack")
}

fn page(view: &PendingView) -> Html {
    approve(view, &LinkHosts::default(), NOW)
}

/// Each alone, and both in a set.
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
        readable: vec![entry(1, narrowed()), entry(2, whole_role())],
        sets: vec![PendingSet {
            id: id(99),
            entries: vec![entry(20, narrowed()), entry(21, whole_role())],
        }],
        ..PendingList::default()
    };
    pending_page(&list, &LinkHosts::default(), NOW)
}

/// Approved, each with the rule that it saved, and denied, where nothing says what limits the calls.
fn past() -> Html {
    let entry = |n, view: PendingView, is_approved: bool| {
        let Destination::Permission(terms) = view.destination else {
            panic!("not a permission")
        };
        HistoryEntry {
            id: id(n),
            agent: view.agent,
            fingerprint: fingerprint(n),
            request: view.request,
            status: if is_approved { "approved" } else { "denied" }.to_owned(),
            created_at: NOW - 600,
            granted_secs: None,
            details: Details {
                saved_rule: is_approved.then(|| linked(id(21))),
                saved_calls: is_approved.then(|| Box::new(terms.scope)),
                ..Details::default()
            },
        }
    };
    let entries = [
        entry(1, narrowed(), true),
        entry(2, whole_role(), true),
        entry(3, whole_role(), false),
    ];
    history(&entries, &LinkHosts::default())
}

pub(in crate::approval::pages::tests) fn pages() -> Vec<(&'static str, Html)> {
    vec![
        ("approve-ahead-aws-read", page(&narrowed())),
        ("approve-ahead-aws-whole-role", page(&whole_role())),
        ("pending-ahead-aws", waiting()),
        ("history-ahead-aws", past()),
    ]
}

/// The owner decides on calls that nothing but the role limits, so that comes first and in red, and
/// each line says it.
#[test]
fn a_permission_with_the_whole_role_says_so_everywhere() {
    let limit = "AWS limits this call only by the role warden-build";
    let whole = page(&whole_role()).into_string();
    let (_, note) = whole.split_once("danger-note").expect("a red note");
    let (_, first) = note.split_once("<strong>").unwrap();
    let (first, _) = first.split_once("</strong>").unwrap();
    assert!(super::text(first).contains(limit), "{whole}");
    let narrow = page(&narrowed()).into_string();
    assert!(!narrow.contains(limit), "{narrow}");
    let line = "any call of cloudformation:CreateStack, with the whole role warden-build";
    for page in [waiting(), past()] {
        let page = page.into_string();
        assert_eq!(page.matches(line).count(), 1, "{page}");
    }
}
