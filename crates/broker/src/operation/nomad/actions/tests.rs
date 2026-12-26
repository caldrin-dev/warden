use http::{HeaderName, HeaderValue, Method, uri::PathAndQuery};
use warden_broker_proto::operation::{Provider, Transport};

use super::super::{Classification, Error, classify};
use super::*;

const NODE: &str = "01234567-89ab-cdef-0123-456789abcdef";

fn call(line: &str, body: &str) -> Result<Classification, Error> {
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
    } = policy.permission;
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

#[test]
fn a_call_needs_the_permission_for_its_action_and_what_it_names() {
    let exec = format!(
        "WS /v1/client/allocation/{NODE}/exec?task=web&command=%5B%22id%22%5D&tty=false&namespace=default"
    );
    let logs = format!("GET /v1/client/fs/logs/{NODE}?task=web&type=stdout");
    let node = |end: &str| format!("/v1/node/{NODE}{end}");
    for (line, body, action, resource) in [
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
        (&format!("GET {}", node("")), "", Action::ReadNodes, None),
        (
            &format!("PUT {}", node("/drain")),
            r#"{"DrainSpec":{}}"#,
            Action::DrainNode,
            Some(NODE),
        ),
        (
            &format!("PUT {}", node("/eligibility")),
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
        (&exec, "", Action::Exec, None),
        (&logs, "", Action::ReadLogs, None),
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
    ] {
        let expected = Some((action, resource.map(str::to_owned)));
        assert_eq!(known(line, body), expected, "{line} {body}");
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
        // Purges and stops that could be the other one, or are for every region.
        ("DELETE /v1/job/web?purge=yes", ""),
        ("DELETE /v1/job/web?purge=false&purge=true", ""),
        ("DELETE /v1/job/web?global=true", ""),
        // A wildcard namespace for one job.
        ("GET /v1/job/web?namespace=*", ""),
        ("DELETE /v1/job/web?namespace=*", ""),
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
    let Provider::Nomad { namespace, .. } = policy.provider;
    assert_eq!(namespace, "prod");
}
