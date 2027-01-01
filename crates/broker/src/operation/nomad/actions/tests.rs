use http::{HeaderName, HeaderValue, Method, uri::PathAndQuery};
use warden_broker_proto::operation::{Provider, Transport};

use super::super::{Classification, Error, classify};
use super::*;

pub(crate) const NODE: &str = "01234567-89ab-cdef-0123-456789abcdef";

pub(crate) fn call(line: &str, body: &str) -> Result<Classification, Error> {
    let (method, path) = line.split_once(' ').expect("a method and a path");
    let (transport, method) = match method {
        "WS" => (Transport::WebSocket, Method::GET),
        other => (Transport::Http, other.parse().expect("a method")),
    };
    let path: PathAndQuery = path.parse().expect("a path");
    let (name, value) = (
        HeaderName::from_static("accept"),
        HeaderValue::from_static("*/*"),
    );
    classify(Request {
        transport,
        method: &method,
        host: None,
        path_and_query: &path,
        headers: &[(&name, &value)],
        body: body.as_bytes(),
    })
}

fn known(line: &str, body: &str) -> Option<(Action, Option<String>)> {
    let Ok(policy) = call(line, body) else {
        panic!("{line} {body} is refused")
    };
    let Permission {
        action: permission::Action::Nomad(action),
        resource,
    } = policy.permission
    else {
        panic!("{line} is no call to Nomad")
    };
    match action {
        Action::Unclassified { method, path } => {
            let (said, rest) = line.split_once(' ').expect("a method and a path");
            assert_eq!(method, said);
            assert_eq!(path, rest.split('?').next().expect("a path"), "{line}");
            assert_eq!(resource, None);
            None
        }
        action => Some((action, resource)),
    }
}

/// Calls, the action of each and what it names: every action but the unclassified one.
/// `{id}` stands for [`NODE`].
pub(crate) const KNOWN: &[(&str, &str, Action, Option<&str>)] = &[
    ("GET /v1/jobs?filter=x", "", Action::SearchJobs, None),
    ("GET /v1/nodes?filter=x", "", Action::SearchNodes, None),
    (
        "GET /v1/allocations?filter=x",
        "",
        Action::SearchAllocations,
        None,
    ),
    (
        "GET /v1/evaluations?filter=x",
        "",
        Action::SearchEvaluations,
        None,
    ),
    (
        "GET /v1/deployments?filter=x",
        "",
        Action::SearchDeployments,
        None,
    ),
    ("GET /v1/vars?filter=x", "", Action::SearchVariables, None),
    (
        "DELETE /v1/job/web?global=true",
        "",
        Action::StopJobEverywhere,
        Some("web"),
    ),
    (
        "DELETE /v1/job/web?global=1&purge=t",
        "",
        Action::PurgeJobEverywhere,
        Some("web"),
    ),
    ("GET /v1/jobs", "", Action::ListJobs, None),
    (
        "GET /v1/jobs?namespace=*&index=4",
        "",
        Action::ListJobs,
        None,
    ),
    ("GET /v1/job/web?index=7", "", Action::ReadJob, Some("web")),
    ("GET /v1/job/web/summary", "", Action::ReadJob, Some("web")),
    (
        "PUT /v1/job/web/plan",
        r#"{"Job":{"ID":"web"},"Diff":true}"#,
        Action::PlanJob,
        Some("web"),
    ),
    (
        "PUT /v1/jobs",
        r#"{"Job":{"ID":"web"}}"#,
        Action::DeployJob,
        Some("web"),
    ),
    (
        "POST /v1/job/web",
        r#"{"job":{"id":"web"}}"#,
        Action::DeployJob,
        Some("web"),
    ),
    ("DELETE /v1/job/web", "", Action::StopJob, Some("web")),
    (
        "DELETE /v1/job/web?purge=false&global=false",
        "",
        Action::StopJob,
        Some("web"),
    ),
    (
        "DELETE /v1/job/web?purge=true",
        "",
        Action::PurgeJob,
        Some("web"),
    ),
    (
        "DELETE /v1/job/web?purge=1",
        "",
        Action::PurgeJob,
        Some("web"),
    ),
    (
        "PUT /v1/job/web/scale",
        r#"{"Count":2}"#,
        Action::ScaleJob,
        Some("web"),
    ),
    (
        "PUT /v1/job/web/dispatch",
        r#"{"JobID":"web","Payload":""}"#,
        Action::DispatchJob,
        Some("web"),
    ),
    (
        "PUT /v1/job/web/dispatch/payload",
        "any bytes",
        Action::DispatchJob,
        Some("web"),
    ),
    (
        "PUT /v1/job/web/periodic/force",
        "",
        Action::ForcePeriodic,
        Some("web"),
    ),
    (
        "PUT /v1/job/web/revert",
        r#"{"JobID":"web","JobVersion":3}"#,
        Action::RevertJob,
        Some("web"),
    ),
    (
        "PUT /v1/job/web/evaluate",
        r#"{"JobID":"web"}"#,
        Action::EvaluateJob,
        Some("web"),
    ),
    ("GET /v1/nodes", "", Action::ReadNodes, None),
    ("GET /v1/node/{id}", "", Action::ReadNodes, None),
    (
        "GET /v1/node/{id}?warden_status=1",
        "",
        Action::ReadNodeStatus,
        Some(NODE),
    ),
    (
        "PUT /v1/node/{id}/drain",
        r#"{"DrainSpec":{}}"#,
        Action::DrainNode,
        Some(NODE),
    ),
    (
        "PUT /v1/node/{id}/drain",
        r#"{"DrainSpec":{"Deadline":0}}"#,
        Action::DrainNode,
        Some(NODE),
    ),
    (
        "PUT /v1/node/{id}/drain",
        r#"{"DrainSpec":null,"MarkEligible":false}"#,
        Action::DrainNode,
        Some(NODE),
    ),
    (
        "PUT /v1/node/{id}/eligibility",
        r#"{"Eligibility":"ineligible"}"#,
        Action::SetNodeEligibility,
        Some(NODE),
    ),
    ("GET /v1/allocations", "", Action::ListAllocations, None),
    ("GET /v1/allocation/a1", "", Action::ReadAllocation, None),
    (
        "PUT /v1/client/allocation/a1/restart",
        r#"{"TaskName":"web"}"#,
        Action::RestartAllocation,
        None,
    ),
    (
        "PUT /v1/client/allocation/a1/signal",
        r#"{"Signal":"SIGHUP"}"#,
        Action::SignalAllocation,
        None,
    ),
    (
        "PUT /v1/allocation/a1/stop",
        "",
        Action::StopAllocation,
        None,
    ),
    (
        "WS /v1/client/allocation/{id}/exec?task=web&command=%5B%22id%22%5D&tty=false",
        "",
        Action::Exec,
        None,
    ),
    (
        "GET /v1/client/fs/logs/{id}?task=web&type=stdout",
        "",
        Action::ReadLogs,
        None,
    ),
    ("GET /v1/evaluations", "", Action::ListEvaluations, None),
    ("GET /v1/evaluation/e1", "", Action::ReadEvaluation, None),
    ("GET /v1/deployments", "", Action::ListDeployments, None),
    ("GET /v1/deployment/d1", "", Action::ReadDeployment, None),
    (
        "PUT /v1/deployment/promote/d1",
        r#"{"DeploymentID":"d1","All":true}"#,
        Action::ChangeDeployment,
        None,
    ),
    (
        "PUT /v1/deployment/allocation-health/d1",
        r#"{"DeploymentID":"d1","HealthyAllocationIDs":["a1"]}"#,
        Action::ChangeDeployment,
        None,
    ),
    ("GET /v1/vars?prefix=app", "", Action::ListVariables, None),
    (
        "GET /v1/var/app/web",
        "",
        Action::ReadVariable,
        Some("app/web"),
    ),
    (
        "PUT /v1/var/app/web?cas=3",
        r#"{"Path":"app/web","Items":{"k":"v"}}"#,
        Action::WriteVariable,
        Some("app/web"),
    ),
    (
        "DELETE /v1/var/app/web",
        "",
        Action::DeleteVariable,
        Some("app/web"),
    ),
];

#[test]
fn a_call_needs_the_permission_for_its_action_and_what_it_names() {
    for (line, body, action, resource) in KNOWN {
        let line = line.replace("{id}", NODE);
        let expected = Some((action.clone(), resource.map(str::to_owned)));
        assert_eq!(known(&line, body), expected, "{line} {body}");
    }
}

// warden-z6jh: a generic node read, a different node or an ambiguous query
// never grants access to this node's filtered status.
#[test]
fn named_node_status_requires_the_exact_read_and_a_distinct_grant() {
    let path = format!("/v1/node/{NODE}");
    let read = format!("GET {path}?warden_status=1");
    let named = call(&read, "").unwrap();
    for (line, body) in [
        (format!("GET {path}"), ""),
        ("GET /v1/nodes?warden_status=1".to_owned(), ""),
        (format!("GET {path}/allocations?warden_status=1"), ""),
        (format!("{read}&warden_status=1"), ""),
        (format!("{read}&namespace=default"), ""),
        (format!("GET {path}?warden%5fstatus=1"), ""),
        (format!("GET {path}?warden_status=0"), ""),
        ("GET /v1/node/01234567?warden_status=1".to_owned(), ""),
        (read.replace(NODE, &NODE.to_ascii_uppercase()), ""),
        (format!("POST {path}?warden_status=1"), ""),
        (read.clone(), "{}"),
    ] {
        let other = call(&line, body).unwrap();
        assert_ne!(other.permission.action, named.permission.action, "{line}");
        assert_ne!(other.authority, named.authority, "{line}");
        assert_ne!(other.output, named.output, "{line}");
    }
    let second = call(&read.replace("01234567", "11234567"), "").unwrap();
    assert_ne!(second.authority, named.authority);
    assert_ne!(second.permission.resource, named.permission.resource);
}

/// The names of all actions, as the error for an unknown one lists them.
#[test]
fn the_calls_of_these_tests_cover_every_action() {
    let error = serde_json::from_str::<Action>("\"none\"").expect_err("no such action");
    let error = error.to_string();
    let names: Vec<&str> = error.split('`').skip(3).step_by(2).collect();
    assert!(names.contains(&"purge_job_everywhere"), "{error}");
    let tested: Vec<_> = KNOWN
        .iter()
        .map(|(_, _, action, _)| serde_json::to_value(action).expect("a name"))
        .collect();
    for name in names.into_iter().filter(|name| *name != "unclassified") {
        assert!(tested.iter().any(|action| action == name), "{name}");
    }
}

/// Nomad compares what it stores with the filter, so what comes back tells more than the
/// answer shows. However the filter is written, the call is not the plain list.
#[test]
fn a_list_with_a_filter_is_a_search() {
    for (list, plain, search) in [
        ("jobs", Action::ListJobs, Action::SearchJobs),
        ("nodes", Action::ReadNodes, Action::SearchNodes),
        (
            "allocations",
            Action::ListAllocations,
            Action::SearchAllocations,
        ),
        (
            "evaluations",
            Action::ListEvaluations,
            Action::SearchEvaluations,
        ),
        (
            "deployments",
            Action::ListDeployments,
            Action::SearchDeployments,
        ),
        ("vars", Action::ListVariables, Action::SearchVariables),
    ] {
        for query in [
            "filter=Meta.key+matches+%22%5Ea%22",
            "namespace=*&filter=x",
            "%66ilt%65r=x",
            "filter=&filter=x",
            "filter=x&filter=",
            "filter",
            "Filter=x",
        ] {
            let line = format!("GET /v1/{list}?{query}");
            assert_eq!(known(&line, ""), Some((search.clone(), None)), "{line}");
        }
        for query in ["", "?prefix=filter", "?next_token=filter%3Dx"] {
            let line = format!("GET /v1/{list}{query}");
            assert_eq!(known(&line, ""), Some((plain.clone(), None)), "{line}");
        }
    }
}

/// Each of these could be taken for a known action, and does something else or could.
#[test]
fn a_call_that_can_be_read_in_two_ways_is_unclassified() {
    let eligibility = format!("PUT /v1/node/{NODE}/eligibility");
    let short_node = "PUT /v1/node/01234567/drain";
    for (line, body) in [
        // Encoded, repeated and empty parts of a path, which Nomad reads as another path.
        ("GET /v1/job/web%2Fsummary", ""),
        ("DELETE /v1/job/w%65b", ""),
        ("GET /v1/job//web", ""),
        ("GET /v1/job/web/", ""),
        ("GET /v1/jobs/", ""),
        ("GET /v1/job/web/../db", ""),
        ("GET /v1/var/app//web", ""),
        ("GET /v1/var/", ""),
        // Other endpoints and methods.
        ("GET /v1/acl/tokens", ""),
        ("PUT /v1/system/gc", ""),
        ("PUT /v1/jobs/parse", r#"{"JobHCL":""}"#),
        ("PUT /v1/job/web/stable", r#"{"JobID":"web"}"#),
        ("PATCH /v1/job/web/scale", ""),
        ("GET /v1/client/allocation/a1/restart", ""),
        ("GET /v1/client/fs/cat/a1?path=secrets/key", ""),
        // A registration that names no job.
        ("PUT /v1/jobs", r#"{"Job":{"Name":"web"}}"#),
        // Purges and stops that could be another one.
        ("DELETE /v1/job/web?purge=yes", ""),
        ("DELETE /v1/job/web?purge=false&purge=true", ""),
        ("DELETE /v1/job/web?global=yes", ""),
        ("DELETE /v1/job/web?global=false&global=true", ""),
        // A wildcard namespace for one job.
        ("GET /v1/job/web?namespace=*", ""),
        ("DELETE /v1/job/web?namespace=*", ""),
        ("DELETE /v1/job/web?namespace=*&global=true", ""),
        // Lock operations are chosen by the query.
        ("PUT /v1/var/app/web?lock-acquire", r#"{"Path":"app/web"}"#),
        ("PUT /v1/var/app/web?lock-renew", r#"{"Path":"app/web"}"#),
        // A body that names something else than the path, or could.
        (eligibility.as_str(), r#"{"NodeID":"another"}"#),
        (eligibility.as_str(), r#"{"nodeid":"another"}"#),
        (eligibility.as_str(), r#"{"Region":"west"}"#),
        (eligibility.as_str(), r#"{"NodeID":"","nodeID":"another"}"#),
        (short_node, ""),
        ("PUT /v1/var/app/web", r#"{"Path":"app/db"}"#),
        ("PUT /v1/job/web/evaluate", r#"{"JobID":"db"}"#),
        ("PUT /v1/job/web/scale", r#"{"Namespace":"prod"}"#),
        ("PUT /v1/client/allocation/a1/restart", "[]"),
        ("GET /v1/job/web", r#"{"JobID":"db"}"#),
    ] {
        assert_eq!(known(line, body), None, "{line} {body}");
    }
}

#[test]
fn a_call_whose_body_contradicts_its_scope_is_refused() {
    for (line, body) in [
        ("PUT /v1/job/web", r#"{"Job":{"ID":"db"}}"#),
        ("PUT /v1/job/web/plan", r#"{"Job":{"ID":"db"}}"#),
        (
            "PUT /v1/jobs?namespace=default",
            r#"{"Job":{"ID":"web","Namespace":"prod"}}"#,
        ),
        (
            "PUT /v1/jobs?region=east",
            r#"{"Region":"west","Job":{"ID":"web"}}"#,
        ),
        (
            "PUT /v1/var/app/web?namespace=default",
            r#"{"Namespace":"prod"}"#,
        ),
        ("GET /v1/jobs?namespace=default&namespace=prod", ""),
    ] {
        assert!(call(line, body).is_err(), "{line} {body}");
    }
}

/// Nomad writes a variable to the namespace in the body, so that is the one of the scope.
#[test]
fn a_variable_is_written_in_the_namespace_of_its_body() {
    let body = r#"{"Namespace":"prod","Path":"app/web"}"#;
    let policy = call("PUT /v1/var/app/web", body).expect("it is allowed");
    let prod = Provider::Nomad {
        namespace: "prod".to_owned(),
        region: "global".to_owned(),
    };
    assert_eq!(policy.provider, prod);
}
