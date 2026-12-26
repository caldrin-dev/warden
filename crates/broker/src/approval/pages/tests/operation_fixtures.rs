//! The pages of a call through `warden launch`: one that reads, a deployment and one that
//! returns a log.

use std::sync::Arc;

use maud::Html;
use warden_broker_proto::launch::Log;
use warden_broker_proto::operation::{Operation, OperationAccess, Provider, Request, Transport};
use warden_broker_proto::{Access, CreateRequest, Window};

use super::super::{approve, history, pending as pending_page};
use super::{
    Destination, HistoryEntry, LinkHosts, NOW, PendingEntry, agent, fingerprint, goal, id,
};
use crate::api::launch::{Extent, Review, Texts};
use crate::requests::PendingView;

const READ: Texts = Texts {
    line: "GET /v1/jobs?namespace=build",
    details: "accept: application/json\nBody: ",
    effects: "Read job metadata with management access.",
    disclosure: "HTTP status, query metadata and workload names.",
};

const DEPLOY: Texts = Texts {
    line: "PUT /v1/job/worker/plan",
    details: "accept: */*\nBody: {\\\"Job\\\":{\\\"ID\\\":\\\"worker\\\"}}\n\nRegistration PUT /v1/jobs\naccept: */*\nBody: {\\\"Job\\\":{\\\"ID\\\":\\\"worker\\\"}}",
    effects: "Plan job worker, then register this exact job once at modify index 8. Management access can execute code, persist access or replace the broker. Allow up to 24 reads from returned IDs for at most five minutes. This includes two cleanup lookups limited to the registered job ID, namespace and revision. Deletion requires separate approval.",
    disclosure: "Plan changes and counts, evaluation and deployment status, allocation and task names, IDs, timestamps and indexes.",
};

/// What is stored of the deployment's effects: broker text without the job.
const DEPLOY_STORED: &str = "Plan this job, then register it once. Management access can execute code, persist access or replace the broker. Allow reads of what the registration started.";

fn read_call() -> Operation {
    let seed = include_str!("../../../../../../fuzz/seeds/proxy_operation/nomad").trim();
    Operation::parse(seed.as_bytes(), 1_700_000_001).unwrap()
}

fn deployment() -> Operation {
    let mut scope = read_call().scope().clone();
    scope.deployment = Some("f".repeat(64).parse().unwrap());
    scope.provider = Provider::Nomad {
        namespace: "default".into(),
        region: "global".into(),
    };
    let request = Request {
        transport: Transport::Http,
        method: &http::Method::PUT,
        path_and_query: &"/v1/job/worker/plan".parse().unwrap(),
        headers: &[],
        body: b"{}",
    };
    Operation::bind(&scope, request, 1_700_000_001).unwrap()
}

/// The request that asks for `op`.
fn request(op: &Operation, deployment: bool) -> CreateRequest {
    let scope = op.scope();
    let (method, path, effects, why) = if deployment {
        let why = "Deploy the staging service";
        ("PUT", "/v1/job/worker/plan", DEPLOY_STORED, why)
    } else {
        ("GET", "/v1/jobs", READ.effects, "Check the build queue")
    };
    CreateRequest {
        goal: goal(why),
        access: Access::Operation(Box::new(OperationAccess {
            provider: scope.provider.clone(),
            target: scope.target.clone(),
            repository: scope.repository.clone(),
            project: scope.project.clone(),
            transport: Transport::Http,
            method: method.to_owned(),
            path: path.to_owned(),
            effects: effects.to_owned(),
            digest: op.digest(),
            generation: scope.generation.clone(),
            deployment,
        })),
        window: Window::M15,
        session: None,
        link: None,
    }
}

fn operation_view(op: Operation, extent: Extent) -> PendingView {
    let is_deployment = matches!(extent, Extent::Deployment(_));
    let request = request(&op, is_deployment);
    let texts = if is_deployment { &DEPLOY } else { &READ };
    let who = (agent("build-agent"), request.goal.clone(), true);
    PendingView {
        id: id(1),
        agent: agent("build-agent"),
        fingerprint: fingerprint(1),
        request,
        destination: Destination::Operation(op.digest()),
        expires_at: NOW + 240,
        release: None,
        github: None,
        api: None,
        operation: Some(Arc::new(Review::fixture(op, who, texts, extent))),
    }
}

/// The approval page of the call that reads.
pub(super) fn read_view() -> PendingView {
    operation_view(read_call(), Extent::Call)
}

pub(super) fn operation_pages() -> Vec<(&'static str, Html)> {
    let hosts = LinkHosts::default();
    let log = Log {
        task: "app".into(),
        stream: "stderr".into(),
    };
    let calls = [request(&read_call(), false), request(&deployment(), true)];
    let waiting: Vec<_> = calls
        .iter()
        .map(|request| PendingEntry {
            id: id(2),
            agent: agent("build-agent"),
            fingerprint: fingerprint(2),
            request: request.clone(),
            destination: Some(Destination::Operation(read_call().digest())),
            expires_at: NOW + 240,
        })
        .collect();
    let past: Vec<_> = calls
        .into_iter()
        .zip(["approved", "denied"])
        .map(|(request, status)| HistoryEntry {
            id: id(9),
            agent: agent("build-agent"),
            fingerprint: fingerprint(9),
            request,
            status: status.to_owned(),
            created_at: NOW - 600,
            granted_secs: None,
            details: crate::requests::history::Details::default(),
        })
        .collect();
    vec![
        ("approve-operation", approve(&read_view(), &hosts, NOW)),
        (
            "approve-deployment",
            approve(
                &operation_view(deployment(), Extent::Deployment(None)),
                &hosts,
                NOW,
            ),
        ),
        (
            "approve-deployment-log",
            approve(
                &operation_view(deployment(), Extent::Deployment(Some(log))),
                &hosts,
                NOW,
            ),
        ),
        ("pending-operations", pending_page(&waiting, &hosts, NOW)),
        ("history-operations", history(&past, &hosts)),
    ]
}

#[test]
fn a_call_shows_all_its_bytes_and_no_window_or_rule() {
    let view = read_view();
    let page = approve(&view, &LinkHosts::default(), NOW).into_string();
    let digest = view.operation.as_ref().unwrap().op.digest();
    for shown in [
        "One call",
        READ.line,
        READ.effects,
        READ.disclosure,
        "accept: application/json",
        digest.as_str(),
        "https://cluster.example:4646",
        "Any process on this device can request access.",
        &format!("data-target=\"{digest}\""),
    ] {
        assert!(page.contains(shown), "{shown}: {page}");
    }
    for hidden in ["set-up-rule", "15 minutes", "data-window"] {
        assert!(!page.contains(hidden), "{hidden}: {page}");
    }
}

#[test]
fn the_lists_show_a_call_without_a_window() {
    for (name, page) in operation_pages() {
        let page = page.into_string();
        assert!(!page.contains("Asks for"), "{name}");
        assert!(!page.contains("Asked 15m"), "{name}");
    }
}
