use super::{
    Ledger, Method, PathAndQuery, Request, Scripted, TOKEN, approved, classify, execute, jobs,
    json, setup, token,
};
use serde_json::Value;
use warden_broker::operation::nomad::Reply;

const UNPLACED: &str = "why a group could not be placed";

fn body(method: &Method) -> &'static [u8] {
    if method == Method::PUT {
        br#"{"Job":{"ID":"demo"}}"#
    } else {
        b""
    }
}

async fn send(method: &Method, route: &str, data: Value) -> Option<Reply> {
    let path: PathAndQuery = format!("/v1/{route}?namespace=build&region=west")
        .parse()
        .unwrap();
    let request = Request {
        method,
        body: body(method),
        ..jobs(&path)
    };
    let (_server, upstream, broker, scope, _) = setup(request).await;
    let ledger = Ledger::new(broker.state());
    let op = approved(&broker, &scope, request).await;
    upstream.script_route(
        "/v1/acl/login",
        Scripted::with_body(200, token().to_string()),
    );
    upstream.script_route(
        path.as_str(),
        Scripted::with_body(200, data.to_string())
            .header("x-nomad-lastcontact", "1")
            .header("x-nomad-knownleader", "true")
            .header("set-cookie", TOKEN),
    );
    ledger
        .consume(&op, &scope, request)
        .await
        .unwrap()
        .run(
            || async { Some(scope.clone()) },
            async |guard| execute(guard, request).await,
        )
        .await
        .ok()
}

/// The owner approves knowing which reasons the agent does not get.
#[test]
fn the_owner_reads_which_text_is_withheld() {
    for (method, route, withheld) in [
        (Method::GET, "deployment/1", "why a deployment failed"),
        (Method::GET, "allocation/1", "why a task failed"),
        (Method::GET, "evaluation/1", UNPLACED),
        (Method::GET, "job/demo/evaluations", UNPLACED),
        (Method::PUT, "job/demo/plan", UNPLACED),
        (Method::DELETE, "job/demo", "Warnings"),
    ] {
        let path: PathAndQuery = format!("/v1/{route}").parse().unwrap();
        let request = Request {
            method: &method,
            body: body(&method),
            ..jobs(&path)
        };
        let told = classify(request).unwrap().disclosure;
        assert!(told.contains(withheld), "{route}: {told}");
        assert!(told.ends_with("error messages withheld."), "{told}");
    }
}

#[tokio::test]
async fn job_lifecycle_discloses_operational_fields_without_specs_or_warnings() {
    for (method, route, data, expected) in [
        (
            Method::PUT,
            "job/demo/plan",
            json!({
                "JobModifyIndex":5,
                "Warnings":TOKEN,
                "Diff":{"ID":"demo","Type":"Added","Fields":[{"Old":TOKEN}],"TaskGroups":[{"Name":"web","Tasks":[{"New":TOKEN}]}]},
                "FailedTGAllocs":{"web":{"NodesEvaluated":4,"ConstraintFiltered":{TOKEN:1}}},
                "Annotations":{"DesiredTGUpdates":{"web":{"Place":1}},"PreemptedAllocs":[TOKEN]}
            }),
            json!({
                "JobModifyIndex":5,
                "Diff":{"ID":"demo","Type":"Added","TaskGroups":[{"Name":"web"}]},
                "FailedTGAllocs":{"web":{"NodesEvaluated":4}},
                "Annotations":{"DesiredTGUpdates":{"web":{"Place":1}}}
            }),
        ),
        (
            Method::PUT,
            "jobs",
            json!({"EvalID":"e","JobModifyIndex":6,"Warnings":TOKEN}),
            json!({"EvalID":"e","JobModifyIndex":6}),
        ),
        (
            Method::GET,
            "jobs",
            // warden-wnic.2: Multiregion is a configuration even on job stubs.
            json!([{"ID":"demo","JobSummary":{"Namespace":"default"},"Meta":{"key":TOKEN},"Periodic":true,"ParameterizedJob":false,"Multiregion":{"Regions":[{"Name":"west","Meta":{"key":TOKEN}}]}}]),
            json!([{"ID":"demo","JobSummary":{"Namespace":"default"},"Periodic":true,"ParameterizedJob":false}]),
        ),
        (
            Method::GET,
            "job/demo",
            json!({"ID":"demo","Stop":false,"Status":"running","TaskGroups":[{"Env":TOKEN}],"Payload":TOKEN}),
            json!({"ID":"demo","Stop":false,"Status":"running"}),
        ),
        (
            Method::GET,
            "job/demo/summary",
            json!({"Summary":{"group":{"Running":1,"Info":TOKEN}}}),
            json!({"Summary":{"group":{"Running":1}}}),
        ),
        (
            Method::GET,
            "job/demo/allocations",
            json!([{"ID":"a","ClientStatus":"running","ClientDescription":TOKEN}]),
            json!([{"ID":"a","ClientStatus":"running"}]),
        ),
        (
            Method::GET,
            "allocation/a",
            json!({"ID":"a","Job":{"TaskGroups":[{"Name":"web","Tasks":[{"Name":"task","Env":TOKEN}]}]}}),
            json!({"ID":"a","Job":{"TaskGroups":[{"Name":"web","Tasks":[{"Name":"task"}]}]}}),
        ),
        (
            Method::GET,
            "evaluation/e",
            json!({"Status":"complete","StatusDescription":TOKEN}),
            json!({"Status":"complete"}),
        ),
        (Method::GET, "job/demo/deployment", json!(null), json!(null)),
        (
            Method::DELETE,
            "job/demo",
            json!({"EvalID":"f","Other":TOKEN}),
            json!({"EvalID":"f"}),
        ),
    ] {
        let reply = send(&method, route, data).await.unwrap();
        assert_eq!(reply.status, 200);
        assert_eq!(
            reply.headers,
            vec![
                ("x-nomad-lastcontact".to_owned(), "1".to_owned()),
                ("x-nomad-knownleader".to_owned(), "true".to_owned())
            ]
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&reply.body).unwrap(),
            expected,
            "{route}"
        );
    }
}

#[tokio::test]
async fn malformed_or_oversize_job_and_token_echo_are_withheld() {
    for data in [
        // warden-wnic.2: never make special job types look ordinary to stop.
        json!({"ID":"demo","Periodic":{"Enabled":true}}),
        json!({"ID":"demo","ParameterizedJob":{"Payload":"optional"}}),
        json!({"ID":"demo","Multiregion":{"Regions":[{"Name":"west"}]}}),
        json!({"ID":TOKEN}),
        json!({"ID":TOKEN.to_ascii_uppercase()}),
        json!({"ID":"line\nbreak"}),
        json!({"ID":{"secret":"value"}}),
        json!({"ID":"demo","Other":"x".repeat(1024*1024)}),
    ] {
        assert!(send(&Method::GET, "job/demo", data).await.is_none());
    }
}
