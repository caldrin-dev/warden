//! Every page says the same of the same call: the approval page, Pending, Access, History, the
//! pages of a rule and the notification.

use std::sync::Arc;

use serde_json::{Value, json};
use warden_broker_proto::operation::{OperationAccess, Transport};
use warden_broker_proto::{Access, CreateRequest};

use super::super::{approve, history, pending as pending_page};
use super::operation_fixtures::{
    ANSWERED, DEPLOY, READ, access, active, pages_of_rule, past, stored, view, waiting,
};
use super::{LinkHosts, NOW, goal};
use crate::operation::nomad::{KNOWN, NODE, call};
use crate::operation::permission::{Permission, summary};
use crate::requests::{ActiveOperations, OperationState};

const UNKNOWN: &str = "Unknown to warden: can run code, keep access or replace the broker.";

/// The pages that list calls, each with one that stores `kept`.
fn lists(kept: &OperationAccess) -> [(&'static str, String); 3] {
    let hosts = LinkHosts::default();
    let calls = ActiveOperations {
        readable: vec![active(11, kept.clone(), "why", OperationState::Ready)],
        unreadable: Vec::new(),
    };
    let entry = past(kept.clone(), "why", "approved", Some(ANSWERED));
    [
        (
            "pending",
            pending_page(&[waiting(2, kept.clone(), "why")], &hosts, NOW).into_string(),
        ),
        ("access", access(&calls, 4, NOW).into_string()),
        ("history", history(&[entry], &hosts).into_string()),
    ]
}

/// The permission for the call `line` with `body`, what is stored of it, the pages of the call
/// and those of a rule for it.
type Shown = (
    Permission,
    OperationAccess,
    Vec<(&'static str, String)>,
    [String; 3],
);

fn shown(line: &str, body: &str) -> Shown {
    let line = line.replace("{id}", NODE);
    let policy = call(&line, body).expect("a call");
    let (method, target) = line.split_once(' ').expect("a method");
    let mut kept = stored(&READ);
    kept.provider = policy.provider;
    kept.action = policy.permission.action.stored();
    kept.path = target.split('?').next().expect("a path").to_owned();
    if method == "WS" {
        kept.transport = Transport::WebSocket;
    } else {
        method.clone_into(&mut kept.method);
    }
    let mut asked = view(&READ, goal("why"), false, None);
    asked.request.access = Access::Operation(Box::new(kept.clone()));
    let review = asked.operation.as_mut().and_then(Arc::get_mut);
    let review = review.expect("the only holder of the call");
    review.permission = policy.permission.clone();
    review.line.clone_from(&line);
    let scope = review.rule_scope();
    let rule = pages_of_rule(&asked, scope);
    let page = approve(&asked, &LinkHosts::default(), NOW).into_string();
    let pages = [("approve", page)].into_iter().chain(lists(&kept));
    (
        policy.permission,
        kept,
        pages.collect(),
        rule.map(maud::Html::into_string),
    )
}

#[test]
fn every_page_says_the_same_of_a_call() {
    let known = KNOWN.iter().map(|(line, body, ..)| (*line, *body));
    for (line, body) in known.chain([("POST /v1/acl/token", ""), ("GET /v1/acl/tokens", "")]) {
        let (permission, kept, pages, rule) = shown(line, body);
        let action = &permission.action;
        let words = action.words();
        let (first, rest) = words.call.split_at(1);
        let does = format!("<span>{}{rest}</span>", first.to_uppercase());
        for (name, page) in &pages {
            assert_eq!(page.matches(&does).count(), 1, "{line} {name}: {page}");
        }
        assert!(summary(&kept).contains(&format!(" to {}: ", words.call)));
        for page in &rule {
            assert!(page.contains(words.rule.0), "{line}: {page}");
            assert!(page.contains(words.rule.1), "{line}: {page}");
        }
        let rule = rule.iter().map(|page| ("rule", page));
        for (name, page) in pages.iter().map(|(name, page)| (*name, page)).chain(rule) {
            assert_eq!(
                page.contains("Read-only"),
                action.danger().is_none(),
                "{line} {name}: {page}"
            );
            // History has the same words, and no red as nothing can be decided there.
            let red = action.danger().is_some() && name != "history";
            assert_eq!(
                page.contains(r#"class="danger-note""#),
                red,
                "{line} {name}"
            );
            if let Some(danger) = action.danger() {
                assert!(page.contains(danger), "{line} {name}: {page}");
            }
        }
    }
}

/// These say more than the path of the call does.
#[test]
fn what_only_the_query_tells_is_said_in_words() {
    for (line, does, danger) in [
        (
            "DELETE /v1/job/web",
            "Stop a job",
            "Stops this job, whatever its version is by then.",
        ),
        (
            "DELETE /v1/job/web?purge=true",
            "Stop a job and delete it for good",
            "Stops this job, whatever its version is by then, and deletes it for good.",
        ),
        (
            "DELETE /v1/job/web?global=true",
            "Stop a job in every region",
            "Stops this job in every region, whatever its version is by then.",
        ),
        (
            "DELETE /v1/job/web?global=true&purge=true",
            "Stop a job in every region and delete it for good",
            "Stops this job in every region, whatever its version is by then, and deletes it for \
             good.",
        ),
        (
            "GET /v1/jobs?filter=x",
            "Search the jobs by their stored values",
            "Repeated searches can find out any stored value, also secrets that warden withholds.",
        ),
        (
            "WS /v1/client/allocation/{id}/exec?task=web&command=%5B%22id%22%5D&tty=false",
            "Run a command in a task",
            "Can run code in a task, read its secrets and keep access.",
        ),
        (
            "DELETE /v1/job/web?purge=perhaps",
            "Send a call that warden does not know",
            UNKNOWN,
        ),
    ] {
        for (name, page) in shown(line, "").2 {
            for said in [&format!("<span>{does}</span>"), danger] {
                assert!(page.contains(said), "{line} {name}: {page}");
            }
        }
    }
    let plan = shown("PUT /v1/job/web/plan", r#"{"Job":{"ID":"web"}}"#).2;
    for (name, page) in plan {
        let said = "repeated plans can confirm a guess of a stored value, also a secret.";
        assert!(page.contains(said), "{name}: {page}");
    }
}

/// The names that a call has are shown as its limit only where they are one.
#[test]
fn a_page_shows_no_place_that_does_not_limit_the_call() {
    let everywhere = "Namespace <bdi>prod</bdi> · every region";
    let tells = "Warden cannot tell whether that limits it.";
    for (line, place, note) in [
        ("DELETE /v1/job/web?global=true&", everywhere, None),
        (
            "DELETE /v1/job/web?",
            "Namespace <bdi>prod</bdi> · region <bdi>west</bdi>",
            None,
        ),
        ("GET /v1/node/{id}?", "Region <bdi>west</bdi>", None),
        (
            "GET /v1/client/fs/cat/a1?",
            "Namespace <bdi>prod</bdi> · region <bdi>west</bdi>",
            Some(tells),
        ),
    ] {
        let line = format!("{line}namespace=prod&region=west");
        for (name, page) in shown(&line, "").2 {
            assert!(page.contains(place), "{line} {name}: {page}");
            assert_eq!(page.contains(tells), note.is_some(), "{line} {name}");
            let names_it = page.contains("<bdi>prod</bdi>");
            assert_eq!(names_it, place.contains("prod"), "{line} {name}: {page}");
        }
    }
    let rule = shown("PUT /v1/client/allocation/a1/restart", "").3;
    for page in rule {
        let said = "can restart any allocation of any namespace and any region</h2>";
        assert!(page.contains(said), "{page}");
    }
}

/// An action that another version stored, or that is damaged, is not taken for a read.
#[test]
fn a_stored_action_that_cannot_be_read_is_unknown() {
    let whole = CreateRequest {
        goal: goal("why"),
        access: Access::Operation(Box::new(stored(&READ))),
        window: warden_broker_proto::Window::M15,
        session: None,
        link: None,
    };
    let whole = serde_json::to_value(whole).expect("a request");
    for damaged in [
        None,
        Some(Value::Null),
        Some(json!("nomad")),
        Some(json!({"nomad": "list_everything"})),
        Some(json!({"nomad": {"unclassified": {"method": "GET"}}})),
    ] {
        let mut request = whole.clone();
        let access = request["access"].as_object_mut().expect("the access");
        assert!(access.remove("action").is_some());
        access.extend(damaged.clone().map(|action| ("action".to_owned(), action)));
        let request: CreateRequest = serde_json::from_value(request).expect("it can be read");
        let Access::Operation(kept) = request.access else {
            panic!("it asks for a call")
        };
        for (name, page) in lists(&kept) {
            assert!(page.contains(UNKNOWN), "{damaged:?} {name}: {page}");
            assert!(!page.contains("Read-only"), "{damaged:?} {name}: {page}");
        }
        assert!(summary(&kept).contains("to send a call that warden does not know: GET /v1/jobs"));
    }
}

#[test]
fn a_deployment_with_a_log_says_so_wherever_it_is_listed() {
    for logs in [false, true] {
        let mut kept = stored(&DEPLOY);
        kept.logs = logs;
        for (name, page) in lists(&kept) {
            let said = page.contains("The log can contain secrets.");
            assert_eq!(said, logs, "{name}: {page}");
        }
    }
}
