use super::{
    Ledger, Method, PathAndQuery, Request, Scripted, TOKEN, approved, classify, execute, jobs,
    json, setup, token,
};
use serde_json::Value;
use warden_broker::{
    operation::Reply,
    testkit::{HttpsUpstream, TestBroker},
};
use warden_broker_proto::{
    Id,
    operation::{Provider, Scope},
};

const UNPLACED: &str = "why a group could not be placed";

fn nomad_in(namespace: &str, region: &str) -> Provider {
    Provider::Nomad {
        namespace: namespace.into(),
        region: region.into(),
    }
}

fn body(method: &Method) -> &'static [u8] {
    if method == Method::PUT {
        br#"{"Job":{"ID":"demo"}}"#
    } else {
        b""
    }
}

/// A Nomad that answers any number of calls, each with an approval of its own.
struct Nomad {
    _catalog: wiremock::MockServer,
    upstream: HttpsUpstream,
    broker: TestBroker,
    base: Scope,
}

impl Nomad {
    async fn new() -> Self {
        let any = PathAndQuery::from_static("/v1/jobs");
        let (catalog, upstream, broker, base, _) = setup(jobs(&any)).await;
        Self {
            _catalog: catalog,
            upstream,
            broker,
            base,
        }
    }

    /// What the agent gets of `data`, which Nomad answers `request` with, where the owner approved
    /// a call to `provider`.
    async fn send(&self, request: Request<'_>, provider: Provider, data: Value) -> Option<Reply> {
        let policy = classify(request).unwrap();
        let scope = Scope {
            operation: Id::random(),
            nonce: Id::random(),
            provider: Some(provider),
            authority: policy.authority,
            output: policy.output,
            ..self.base.clone()
        };
        let reply = send_request(request, data, &self.broker, &self.upstream, scope).await;
        // Nomad was asked, whether its answer was withheld or not: the login and the call.
        let received = self.upstream.received();
        let last = received.last().unwrap();
        assert_eq!(last.path_and_query, request.path_and_query.as_str());
        reply
    }

    async fn send_to(&self, method: &Method, route: &str, data: Value) -> Option<Reply> {
        let path: PathAndQuery = format!("/v1/{route}?namespace=build&region=west")
            .parse()
            .unwrap();
        let request = Request {
            method,
            body: body(method),
            ..jobs(&path)
        };
        self.send(request, nomad_in("build", "west"), data).await
    }
}

async fn send_request(
    request: Request<'_>,
    data: Value,
    broker: &TestBroker,
    upstream: &HttpsUpstream,
    scope: Scope,
) -> Option<Reply> {
    let ledger = Ledger::new(broker.state());
    let op = approved(broker, &scope, request).await;
    upstream.script_route(
        "/v1/acl/login",
        Scripted::with_body(200, token().to_string()),
    );
    upstream.script_route(
        request.path_and_query.as_str(),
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

// warden-z6jh. A named grant discloses only this node's scheduling status.
#[tokio::test]
async fn an_older_node_policy_cannot_authorize_status_disclosure() {
    let path =
        PathAndQuery::from_static("/v1/node/01234567-89ab-cdef-0123-456789abcdef?warden_status=1");
    let request = jobs(&path);
    let (_server, remote, broker, base, _) = setup(request).await;
    // The same route previously needed the generic nodes permission and returned
    // HTTP status only. A body instead makes it an unclassified request.
    for legacy in [
        classify(jobs(&PathAndQuery::from_static("/v1/nodes"))).unwrap(),
        classify(Request {
            body: b"{}",
            ..request
        })
        .unwrap(),
    ] {
        for (authority, output) in [
            (legacy.authority, base.output.clone()),
            (base.authority.clone(), legacy.output),
        ] {
            let scope = Scope {
                operation: Id::random(),
                nonce: Id::random(),
                provider: Some(legacy.provider.clone()),
                authority,
                output,
                ..base.clone()
            };
            assert!(
                send_request(request, json!({}), &broker, &remote, scope)
                    .await
                    .is_none()
            );
            assert!(remote.received().is_empty());
        }
    }
}

#[tokio::test]
async fn one_node_status_never_returns_the_inventory_or_node_secrets() {
    let id = "01234567-89ab-cdef-0123-456789abcdef";
    let path = format!("/v1/node/{id}?warden_status=1").parse().unwrap();
    let nomad = Nomad::new().await;
    let send_node = async |route: &PathAndQuery, data: Value| {
        let provider = nomad_in("default", "global");
        nomad.send(jobs(route), provider, data).await
    };
    let expected = json!({
        "ID":id, "Drain":false, "Status":"ready", "SchedulingEligibility":"eligible",
        "NodeResources":{"Cpu":{"CpuShares":2000},"Memory":{"MemoryMB":7168}}
    });
    let mut upstream = expected.clone();
    upstream["SecretID"] = json!(TOKEN);
    upstream["StatusDescription"] = json!(TOKEN);
    upstream["HTTPAddr"] = json!("192.0.2.1:4646");
    upstream["NodeResources"]["Cpu"]["Other"] = json!(TOKEN);
    upstream["NodeResources"]["Networks"] = json!([{"Device":TOKEN}]);
    let reply = send_node(&path, upstream.clone()).await.unwrap();
    assert_eq!(reply.headers, [] as [(String, String); 0]);
    assert_eq!(
        serde_json::from_slice::<Value>(&reply.body).unwrap(),
        expected
    );

    for (pointer, bad) in [
        ("/ID", json!("11234567-89ab-cdef-0123-456789abcdef")),
        ("/Status", json!("unexpected")),
        ("/Drain", json!(1)),
        ("/SchedulingEligibility", json!("other")),
        ("/NodeResources/Cpu", json!([2000])),
        ("/NodeResources/Cpu/CpuShares", json!(-1)),
        ("/NodeResources/Memory/MemoryMB", json!("1024")),
    ] {
        let mut malformed = upstream.clone();
        *malformed.pointer_mut(pointer).unwrap() = bad;
        assert!(send_node(&path, malformed).await.is_none(), "{pointer}");
    }
    for route in ["/v1/nodes".to_owned(), format!("/v1/node/{id}")] {
        let path = route.parse().unwrap();
        let reply = send_node(&path, upstream.clone()).await.unwrap();
        assert!(reply.body.is_empty() && reply.headers.is_empty());
    }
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
    let nomad = Nomad::new().await;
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
        let reply = nomad.send_to(&method, route, data).await.unwrap();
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
    let nomad = Nomad::new().await;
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
        let reply = nomad.send_to(&Method::GET, "job/demo", data).await;
        assert!(reply.is_none());
    }
}
