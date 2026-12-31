//! Every page says the same of the same call: the approval page, Pending, Access, History, the
//! pages of a rule and the notification.

use std::sync::Arc;

use serde::Deserialize as _;
use serde_json::{Value, json};
use warden_broker_proto::operation::{OperationAccess, Provider, Transport};
use warden_broker_proto::{Access, CreateRequest};

use super::super::{approve, history, pending as pending_page};
use super::operation_fixtures::{
    ANSWERED, DEPLOY, READ, access, active, longest_name, pages_of_rule, past, registration,
    stored, view, waiting,
};
use super::{LinkHosts, NOW, agent, goal};
use crate::notify::doorbell;
use crate::operation::nomad::{KNOWN, NODE, call};
use crate::operation::permission::{Action, Permission, summary};
use crate::requests::{ActiveOperations, OperationState};

const UNKNOWN: &str = "Unknown to warden: can run code, keep access or replace the broker.";

/// The pages that list calls, each with one that stores `kept`.
pub(super) fn lists(kept: &OperationAccess) -> [(&'static str, String); 3] {
    let hosts = LinkHosts::default();
    let calls = ActiveOperations {
        readable: vec![active(11, kept.clone(), "why", OperationState::Ready)],
        unreadable: Vec::new(),
        passes: Vec::new(),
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
pub(super) type Shown = (
    Permission,
    OperationAccess,
    Vec<(&'static str, String)>,
    [String; 3],
);

fn shown(line: &str, body: &str) -> Shown {
    let line = line.replace("{id}", NODE);
    let policy = call(&line, body).expect("a call");
    shown_as(&line, policy.provider, policy.permission, policy.job)
}

/// The same of the call `line` at `provider`, which needs `permission`.
pub(super) fn shown_as(
    line: &str,
    provider: Provider,
    permission: Permission,
    job: Option<String>,
) -> Shown {
    let (method, target) = line.split_once(' ').expect("a method");
    let mut kept = stored(&READ);
    kept.provider = provider;
    kept.action = permission.action.stored();
    kept.job.clone_from(&job);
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
    review.permission = permission.clone();
    line.clone_into(&mut review.line);
    review.job = job;
    let mut scope = review.rule_scope().unwrap();
    scope.place = permission.action.place(&kept.provider);
    let rule = pages_of_rule(&asked, scope);
    let page = approve(&asked, &LinkHosts::default(), NOW).into_string();
    let pages = [("approve", page)].into_iter().chain(lists(&kept));
    (
        permission,
        kept,
        pages.collect(),
        rule.map(maud::Html::into_string),
    )
}

#[test]
fn every_page_says_the_same_of_a_call() {
    let known = KNOWN.iter().map(|(line, body, ..)| (*line, *body));
    for (line, body) in known.chain([("POST /v1/acl/token", ""), ("GET /v1/acl/tokens", "")]) {
        assert_all_say_the_same(line, &shown(line, body));
    }
}

/// Each page of the call `line` says what its action does and the worst that it can do.
pub(super) fn assert_all_say_the_same(line: &str, shown: &Shown) {
    let (permission, kept, pages, rule) = shown;
    let action = &permission.action;
    let words = action.words();
    let (said, job) = action.does(kept.job.as_deref());
    assert_eq!(job.as_deref(), kept.job.as_deref(), "{line}");
    let warnings = action.warnings(&action.place(&kept.provider));
    let (first, rest) = said.split_at(1);
    let named = job
        .as_ref()
        .map_or_else(String::new, |job| format!(" <bdi>{job}</bdi>"));
    let does = format!("<span>{}{rest}{named}</span>", first.to_uppercase());
    for (name, page) in pages {
        assert_eq!(page.matches(&does).count(), 1, "{line} {name}: {page}");
    }
    let named = job.map_or_else(String::new, |job| format!(" {job}"));
    assert!(summary(kept).contains(&format!(" to {said}{named}: ")));
    for page in rule {
        assert!(page.contains(words.rule.0), "{line}: {page}");
        assert!(page.contains(words.rule.1), "{line}: {page}");
    }
    let rule = rule.iter().map(|page| ("rule", page));
    for (name, page) in pages.iter().map(|(name, page)| (*name, page)).chain(rule) {
        assert_eq!(
            page.contains("Read-only"),
            warnings.is_empty(),
            "{line} {name}: {page}"
        );
        // History has the same words, and no red as nothing can be decided there.
        let red = !warnings.is_empty() && name != "history";
        assert_eq!(
            page.contains(r#"class="danger-note""#),
            red,
            "{line} {name}"
        );
        for said in warnings
            .iter()
            .map(|w| w.text.as_ref())
            .chain(action.note())
        {
            assert!(page.contains(said), "{line} {name}: {page}");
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

/// `nomad job run` sends the same method and path for every job.
#[test]
fn a_registration_names_its_job_wherever_it_is_listed() {
    let job = |id: &str| format!(r#"{{"Job":{{"ID":"{id}"}}}}"#);
    for (line, does) in [
        ("PUT /v1/jobs", "Deploy a version of job"),
        ("PUT /v1/job/web/plan", "Plan a version of job"),
        // No job is registered in every namespace, so warden does not know this one.
        (
            "PUT /v1/jobs?namespace=*",
            "Send a call that warden does not know, for job",
        ),
    ] {
        let (_, mut kept, pages, _) = shown(line, &job("web"));
        for (name, page) in pages {
            let said = format!("<span>{does} <bdi>web</bdi></span>");
            assert!(page.contains(&said), "{line} {name}: {page}");
        }
        // A request that was stored without the name.
        kept.job = None;
        let action = Action::of(&kept);
        let danger = action.warnings(&action.place(&kept.provider)).remove(0);
        for (name, page) in lists(&kept) {
            assert!(!page.contains(does), "{line} {name}: {page}");
            assert!(page.contains(&*danger.text), "{line} {name}: {page}");
        }
    }
}

/// The names in it are as long as they get, and a phone shows its start only.
#[test]
fn the_notification_says_what_a_call_does_before_the_name_of_its_job() {
    let job = longest_name("job");
    let request = view(&registration(&job), goal("why"), false, None).request;
    let Access::Operation(kept) = &request.access else {
        panic!("it asks for a call")
    };
    let url = "https://warden.example.ts.net/approve/x".parse();
    let rung = doorbell(
        &agent("build-agent"),
        &summary(kept),
        &request,
        url.unwrap(),
    );
    let start = "warden: build-agent wants Nomad call on cluster to deploy a version of job ";
    assert_eq!(rung.title, format!("{start}{job}: PUT /v1/jobs"));
    assert_eq!(rung.message, "why");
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

/// An action says what a call of its own provider does, and nothing of a call to another one.
#[test]
fn a_stored_action_of_another_provider_has_the_strongest_warning() {
    let id = || "123".to_owned();
    let cloudflare = Action::Cloudflare {
        method: "GET".to_owned(),
        path: "/zones".to_owned(),
        account: id(),
        group: "Zone Read".to_owned(),
    };
    let nomad = json!({"nomad": "list_jobs"});
    let tailscale = json!({"tailscale": "list_devices"});
    let of_nomad = stored(&READ).provider;
    let of_tailscale = Provider::Tailscale {
        tailnet: "tailnet-01".to_owned(),
    };
    let of_cloudflare = Provider::Cloudflare { account: id() };
    let unknown = "Unknown to warden: sent with all that warden can give in this tailnet";
    let any = "The client receives the response, including any secrets.";
    for (provider, others, warning) in [
        (of_nomad, [&cloudflare.stored(), &tailscale], UNKNOWN),
        (of_tailscale, [&cloudflare.stored(), &nomad], unknown),
        (of_cloudflare, [&nomad, &tailscale], any),
    ] {
        for other in others {
            // It is one that warden reads, so that only the provider is wrong.
            assert!(Action::deserialize(other).is_ok(), "{other}");
            let mut kept = stored(&READ);
            kept.provider = provider.clone();
            kept.action = other.clone();
            for (name, page) in lists(&kept) {
                assert!(page.contains(warning), "{other} {name}: {page}");
                assert!(!page.contains("Read-only"), "{other} {name}: {page}");
            }
        }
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
