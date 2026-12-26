use super::{
    Fixture, Operation, STANDARD, Scripted, StatusCode, TEST_START, TestBroker, Value, json,
    request, token,
};
use base64::Engine as _;

const EVAL: &str = "11111111-1111-4111-8111-111111111111";
const ALLOC: &str = "22222222-2222-4222-8222-222222222222";
const NEXT: &str = "33333333-3333-4333-8333-333333333333";
const DEPLOYMENT: &str = "44444444-4444-4444-8444-444444444444";

fn get(path: &str) -> Value {
    let mut raw = request();
    raw["path_and_query"] = json!(path);
    raw
}

fn put(path: &str, body: &Value) -> Value {
    let mut raw = get(path);
    raw["method"] = json!("PUT");
    raw["body_b64"] = json!(STANDARD.encode(body.to_string()));
    raw
}

fn deploy(f: &Fixture) -> Value {
    let spec = json!({"ID":"demo","Name":"demo","Namespace":"default","Region":null});
    json!({"generation":f.generation,
        "plan":put("/v1/job/demo/plan",&json!({"Job":spec,"Diff":true,"SecretID":"","Region":"","Namespace":""})),
        "run":put("/v1/jobs",&json!({"Job":spec,"EnforceIndex":true,"JobModifyIndex":8})),
        "cleanup":true,"logs":{"task":"app","stream":"stdout"}})
}

async fn approve(f: &Fixture, deploy: &Value) -> (Value, String) {
    let response = f.post("deploy", deploy).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    let encoded = response.json()["operation_b64"].clone();
    let op = Operation::parse(
        &STANDARD.decode(encoded.as_str().unwrap()).unwrap(),
        TEST_START,
    )
    .unwrap();
    assert!(op.scope().deployment.is_some());
    let url = f.broker.capture.next().await.url.path().to_owned();
    let page = f.broker.get(&url).await;
    assert!(page.body.contains("PUT /v1/jobs"));
    let mut auth = f.broker.enroll_soft_passkey().await;
    let begin = f
        .broker
        .post_json(&format!("{url}/begin"), &json!({"target":op.digest()}))
        .await;
    let (ceremony, credential) = TestBroker::sign(&mut auth, &begin);
    let finish = f
        .broker
        .post_json(
            &format!("{url}/finish"),
            &json!({"ceremony":ceremony,"credential":credential}),
        )
        .await;
    assert_eq!(finish.status, StatusCode::OK);
    (encoded, url)
}

async fn propose(f: &Fixture, raw: &Value) -> super::TestResponse {
    f.post("create", &json!({"generation":f.generation,"request":raw}))
        .await
}

async fn child(f: &Fixture, raw: &Value) -> Value {
    let proposed = propose(f, raw).await;
    assert_eq!(proposed.status, StatusCode::OK, "{}", proposed.body);
    assert_eq!(proposed.json()["status"], "approved");
    proposed.json()["operation_b64"].clone()
}

async fn execute(f: &Fixture, encoded: &Value, raw: &Value, reply: Value) -> StatusCode {
    response(f, encoded, raw, reply).await.status
}

async fn response(f: &Fixture, encoded: &Value, raw: &Value, reply: Value) -> super::TestResponse {
    scripted(
        f,
        encoded,
        raw,
        Scripted::with_body(200, reply.to_string()).header("X-Nomad-Index", "42"),
    )
    .await
}

async fn scripted(
    f: &Fixture,
    encoded: &Value,
    raw: &Value,
    reply: Scripted,
) -> super::TestResponse {
    f.upstream.script_route(
        "/v1/acl/login",
        Scripted::with_body(200, token().to_string()),
    );
    f.upstream
        .script_route(raw["path_and_query"].as_str().unwrap(), reply);
    f.post("use", &json!({"operation_b64":encoded,"request":raw}))
        .await
}

fn plan(index: u64) -> Value {
    json!({"JobModifyIndex":index,"Diff":{"ID":"demo","Type":"Edited"},"FailedTGAllocs":null})
}

/// Approve a deployment and carry out its plan. Returns the registration it allows next.
pub(super) async fn planned(f: &Fixture) -> Value {
    let body = deploy(f);
    let (encoded, _) = approve(f, &body).await;
    let done = execute(f, &encoded, &body["plan"], plan(8)).await;
    assert_eq!(done, StatusCode::OK);
    body["run"].clone()
}

#[tokio::test]
async fn removing_the_saved_rule_after_planning_closes_the_window_and_blocks_registration() {
    // warden-wnic.17: retain the recorded plan result after authority ends.
    let f = Fixture::new().await;
    let body = deploy(&f);
    let encoded = f.post("deploy", &body).await.json()["operation_b64"].clone();
    let op = Operation::parse(
        &STANDARD.decode(encoded.as_str().unwrap()).unwrap(),
        TEST_START,
    )
    .unwrap();
    let url = f.broker.capture.next().await.url;
    super::automatic::save(&f, url.path(), op.digest().as_str(), true).await;
    assert_eq!(
        execute(&f, &encoded, &body["plan"], plan(8)).await,
        StatusCode::OK
    );
    assert!(
        f.broker
            .get(url.path())
            .await
            .body
            .contains("id=\"stop-operation\"")
    );
    let id: String = sqlx::query_scalar("SELECT id FROM proxy_rules")
        .fetch_one(&f.broker.state().pool)
        .await
        .unwrap();
    assert_eq!(
        f.broker
            .post_json(&format!("/proxy-rules/{id}/delete"), &json!({}))
            .await
            .status,
        StatusCode::OK
    );
    assert!(
        !f.broker
            .get(url.path())
            .await
            .body
            .contains("id=\"stop-operation\"")
    );
    assert_eq!(
        f.post("status", &json!({"operation_b64":encoded}))
            .await
            .json()["status"],
        "completed"
    );
    assert_eq!(
        propose(&f, &body["run"]).await.status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn saved_deployments_require_the_same_submission_and_a_fresh_verified_index() {
    let f = Fixture::new().await;
    let mut body = deploy(&f);
    body["cleanup"] = json!(false);
    let proposed = f.post("deploy", &body).await;
    let encoded = proposed.json()["operation_b64"].clone();
    let op = Operation::parse(
        &STANDARD.decode(encoded.as_str().unwrap()).unwrap(),
        TEST_START,
    )
    .unwrap();
    let url = f.broker.capture.next().await.url;
    super::automatic::save(&f, url.path(), op.digest().as_str(), true).await;
    for (index, submission, cleanup, status) in [
        (0, false, false, "pending"),
        (9, true, false, "pending"),
        (9, false, true, "pending"),
        (9, false, false, "approved"),
    ] {
        body["cleanup"] = json!(cleanup);
        body["generation"] = json!(super::automatic::launch(&f, &encoded).await);
        let mut run: Value = serde_json::from_slice(
            &STANDARD
                .decode(body["run"]["body_b64"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        run["JobModifyIndex"] = json!(index);
        if submission {
            run["Submission"] = json!({"Source":"changed"});
        } else {
            run.as_object_mut().unwrap().remove("Submission");
        }
        body["run"] = put("/v1/jobs", &run);
        let reply = f.post("deploy", &body).await;
        assert_eq!(reply.json()["status"], status, "{}", reply.body);
        if status == "approved" {
            assert_ne!(
                execute(&f, &reply.json()["operation_b64"], &body["plan"], plan(10)).await,
                StatusCode::OK
            );
        }
    }
}

// warden-wnic.4: a stale launch snapshot cannot outlive revocation of the plan.
#[tokio::test]
async fn revocation_after_launch_check_stops_the_registration_before_send() {
    use warden_broker::operation::{Error, Ledger, Status};
    use warden_broker_proto::operation::{Request, Transport};
    let f = Fixture::new().await;
    let body = deploy(&f);
    let (encoded, _) = approve(&f, &body).await;
    assert_eq!(
        execute(&f, &encoded, &body["plan"], plan(8)).await,
        StatusCode::OK
    );
    let parse = |v: &Value| {
        Operation::parse(&STANDARD.decode(v.as_str().unwrap()).unwrap(), TEST_START).unwrap()
    };
    let root = parse(&encoded);
    let registration = parse(&child(&f, &body["run"]).await);
    let ledger = Ledger::new(f.broker.state());
    let scope = registration.scope();
    let dispatch = ledger
        .consume(
            &registration,
            scope,
            Request {
                transport: Transport::Http,
                method: &http::Method::PUT,
                path_and_query: &"/v1/jobs".parse().unwrap(),
                headers: &[(
                    &http::header::ACCEPT,
                    &http::HeaderValue::from_static("*/*"),
                )],
                body: &STANDARD
                    .decode(body["run"]["body_b64"].as_str().unwrap())
                    .unwrap(),
            },
        )
        .await
        .unwrap();
    let result = dispatch
        .run(
            || async { Some(scope.clone()) },
            async |guard| {
                ledger.revoke(&root).await.unwrap();
                assert!(matches!(guard.before_send().await, Err(Error::Refused)));
                None::<()>
            },
        )
        .await;
    assert!(matches!(result, Err(Error::Uncertain)));
    assert_eq!(
        ledger.status(&registration).await.unwrap(),
        Status::Uncertain
    );
}

#[tokio::test]
async fn workflow_refuses_changed_job_disabled_cas_and_stale_plan() {
    let f = Fixture::new().await;
    let body = deploy(&f);
    let mut special = body.clone();
    let job = json!({"ID":"demo","periodic":{"Enabled":true}});
    special["plan"] = put("/v1/job/demo/plan", &json!({"Job":job,"Diff":true}));
    special["run"] = put("/v1/jobs", &json!({"Job":job,"EnforceIndex":true}));
    assert_eq!(
        f.post("deploy", &special).await.status,
        StatusCode::FORBIDDEN
    );
    for submit in [
        json!({"Job":{"ID":"demo"},"EnforceIndex":true}),
        json!({"Job":{"ID":"demo","Name":"demo","Namespace":"default","Region":null},"EnforceIndex":false}),
    ] {
        let mut bad = body.clone();
        bad["run"] = put("/v1/jobs", &submit);
        assert_eq!(f.post("deploy", &bad).await.status, StatusCode::FORBIDDEN);
    }
    let (root, _) = approve(&f, &body).await;
    assert_eq!(
        propose(&f, &body["run"]).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        execute(&f, &root, &body["plan"], plan(9)).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        propose(&f, &body["run"]).await.status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn failed_placement_cannot_unlock_registration() {
    let f = Fixture::new().await;
    let body = deploy(&f);
    let (root, _) = approve(&f, &body).await;
    let mut failed = plan(8);
    failed["FailedTGAllocs"] = json!({"app":{"NodesFiltered":2}});
    assert_eq!(
        execute(&f, &root, &body["plan"], failed).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        propose(&f, &body["run"]).await.status,
        StatusCode::FORBIDDEN
    );
}

async fn step(f: &Fixture, raw: &Value, reply: Value) -> StatusCode {
    let encoded = child(f, raw).await;
    execute(f, &encoded, raw, reply).await
}

async fn registered(f: &Fixture, logs: bool) {
    register(f, logs, false).await;
}

async fn register(f: &Fixture, logs: bool, cleanup: bool) {
    let mut body = deploy(f);
    body["cleanup"] = json!(cleanup);
    if !logs {
        body["logs"] = Value::Null;
    }
    let (root, _) = approve(f, &body).await;
    assert_eq!(
        execute(f, &root, &body["plan"], plan(8)).await,
        StatusCode::OK
    );
    assert_eq!(
        step(f, &body["run"], json!({"JobModifyIndex":9,"EvalID":EVAL})).await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn result_ids_require_the_registered_job_revision_and_matching_evaluation() {
    let f = Fixture::new().await;
    registered(&f, false).await;
    assert_eq!(propose(&f, &get(LIST)).await.status, StatusCode::FORBIDDEN);
    let eval = get(&format!("/v1/evaluation/{EVAL}"));
    let next = get(&format!("/v1/evaluation/{NEXT}"));
    let deployment = get(&format!("/v1/deployment/{DEPLOYMENT}?index=3&wait=10s"));
    let result = json!({"ID":EVAL,"JobID":"demo","Namespace":"default","JobModifyIndex":9,"NextEval":NEXT,"DeploymentID":DEPLOYMENT});
    for (key, value) in [
        ("ID", json!(NEXT)),
        ("JobID", json!("other")),
        ("JobModifyIndex", json!(10)),
        ("Namespace", json!("build")),
    ] {
        let mut mismatch = result.clone();
        mismatch[key] = value;
        assert_eq!(step(&f, &eval, mismatch).await, StatusCode::FORBIDDEN);
        for path in [&next, &deployment] {
            assert_eq!(propose(&f, path).await.status, StatusCode::FORBIDDEN);
        }
    }
    assert_eq!(step(&f, &eval, result).await, StatusCode::OK);
    assert_eq!(
        step(
            &f,
            &next,
            json!({"ID":NEXT,"JobID":"demo","Namespace":"default","JobModifyIndex":9})
        )
        .await,
        StatusCode::OK
    );
    for (id, index, status) in [
        (EVAL, 9, StatusCode::FORBIDDEN),
        (DEPLOYMENT, 8, StatusCode::FORBIDDEN),
        (DEPLOYMENT, 9, StatusCode::OK),
    ] {
        assert_eq!(
            step(
                &f,
                &deployment,
                json!({"ID":id,"JobID":"demo","Namespace":"default","JobModifyIndex":index})
            )
            .await,
            status
        );
    }
    let allocations = get(&format!("/v1/evaluation/{NEXT}/allocations"));
    assert_eq!(
        step(
            &f,
            &allocations,
            json!([{"ID":ALLOC,"EvalID":NEXT,"JobID":"demo","Namespace":"default"}])
        )
        .await,
        StatusCode::OK
    );
    for path in [
        format!("/v1/allocations?prefix={ALLOC}"),
        format!(
            "/v1/client/fs/logs/{ALLOC}?follow=false&offset=0&origin=start&task=app&type=stdout"
        ),
    ] {
        assert_eq!(propose(&f, &get(&path)).await.status, StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn log_access_is_limited_to_first_allocation_matching_task_and_stream() {
    let f = Fixture::new().await;
    registered(&f, true).await;
    let allocations = get(&format!("/v1/evaluation/{EVAL}/allocations"));
    let row = json!({"ID":ALLOC,"EvalID":EVAL,"JobID":"demo","Namespace":"default"});
    let mut other = row.clone();
    other["ID"] = json!(NEXT);
    other["EvalID"] = json!(NEXT);
    let list = get(&format!("/v1/allocations?prefix={ALLOC}"));
    assert_eq!(
        step(&f, &allocations, json!([row, other])).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(propose(&f, &list).await.status, StatusCode::FORBIDDEN);
    other["EvalID"] = json!(EVAL);
    assert_eq!(
        step(&f, &allocations, json!([row, other])).await,
        StatusCode::OK
    );
    assert_eq!(
        step(&f, &list, json!([row, other])).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(step(&f, &list, json!([row])).await, StatusCode::OK);
    let detail = get(&format!("/v1/allocation/{ALLOC}?namespace=default"));
    assert_eq!(step(&f, &detail, other).await, StatusCode::FORBIDDEN);
    assert_eq!(step(&f, &detail, row).await, StatusCode::OK);
    for (id, task, stream) in [
        (NEXT, "app", "stdout"),
        (ALLOC, "sidecar", "stdout"),
        (ALLOC, "app", "stderr"),
    ] {
        let log = get(&format!(
            "/v1/client/fs/logs/{id}?follow=false&offset=0&origin=start&task={task}&type={stream}"
        ));
        assert_eq!(propose(&f, &log).await.status, StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn approved_monitor_exhausts_its_read_budget_even_if_reservations_are_abandoned() {
    let f = Fixture::new().await;
    registered(&f, true).await;
    let request = get(&format!("/v1/evaluation/{EVAL}"));
    for _ in 0..24 {
        child(&f, &request).await;
    }
    assert_eq!(propose(&f, &request).await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn one_preflight_authorizes_one_exact_run_and_only_result_linked_monitoring() {
    let f = Fixture::new().await;
    let body = deploy(&f);
    let (root, url) = approve(&f, &body).await;
    assert_eq!(
        execute(&f, &root, &body["plan"], plan(8)).await,
        StatusCode::OK
    );
    let mut changed = body["run"].clone();
    changed["headers"] = json!([["accept", "Ki8q"], ["user-agent", "YQ=="]]);
    assert_eq!(propose(&f, &changed).await.status, StatusCode::FORBIDDEN);
    let run = &body["run"];
    let encoded = child(&f, run).await;
    assert_eq!(propose(&f, run).await.status, StatusCode::FORBIDDEN);
    assert_eq!(
        execute(&f, &encoded, run, json!({"JobModifyIndex":9,"EvalID":EVAL})).await,
        StatusCode::OK
    );
    let log = get(&format!(
        "/v1/client/fs/logs/{ALLOC}?follow=false&offset=0&origin=start&task=app&type=stdout"
    ));
    for wrong in [
        get(&format!("/v1/evaluation/{ALLOC}")),
        get(&format!("/v1/evaluation/{EVAL}?region=west")),
        log.clone(),
        get("/v1/acl/tokens"),
    ] {
        assert_eq!(propose(&f, &wrong).await.status, StatusCode::FORBIDDEN);
    }
    let eval = get(&format!("/v1/evaluation/{EVAL}?related=true"));
    let reference = child(&f, &eval).await;
    assert_eq!(execute(&f,&reference,&eval,json!({"ID":EVAL,"JobID":"demo","Namespace":"default","JobModifyIndex":9,"Status":"complete"})).await,StatusCode::OK);
    let allocations = get(&format!("/v1/evaluation/{EVAL}/allocations"));
    let reference = child(&f, &allocations).await;
    assert_eq!(
        execute(
            &f,
            &reference,
            &allocations,
            json!([{"ID":ALLOC,"EvalID":EVAL,"JobID":"demo","Namespace":"default"}])
        )
        .await,
        StatusCode::OK
    );
    child(&f, &log).await;
    assert_eq!(propose(&f, &log).await.status, StatusCode::FORBIDDEN);
    let pending = child(&f, &eval).await;
    let revoked = f
        .broker
        .post_json(&format!("{url}/revoke"), &json!({}))
        .await;
    assert_eq!(revoked.status, StatusCode::OK);
    assert_eq!(
        f.post("status", &json!({"operation_b64":pending}))
            .await
            .json()["status"],
        "revoked"
    );
    assert_eq!(
        f.post("use", &json!({"operation_b64":pending,"request":eval}))
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(propose(&f, &eval).await.status, StatusCode::FORBIDDEN);
}

const LIST: &str = "/v1/jobs?per_page=20&prefix=demo";
const DETAIL: &str = "/v1/job/demo?namespace=default";

fn revision() -> Value {
    json!({"ID":"demo","Namespace":"default","JobModifyIndex":9})
}

fn purge() -> Value {
    let mut cleanup = get(
        "/v1/job/demo?eval_priority=0&global=false&namespace=default&no_shutdown_delay=false&purge=true",
    );
    cleanup["method"] = json!("DELETE");
    cleanup
}

#[tokio::test]
async fn both_purge_forms_require_independent_approval() {
    let mut cleanup = get("/v1/job/demo?purge=true");
    cleanup["method"] = json!("DELETE");
    for request in [cleanup, purge()] {
        let f = Fixture::new().await;
        register(&f, false, true).await;
        verify_cleanup(&f, request).await;
    }
}

async fn verify_cleanup(f: &Fixture, cleanup: Value) {
    for wrong in [
        get("/v1/jobs?per_page=20&prefix=dem"),
        get(DETAIL),
        cleanup.clone(),
    ] {
        assert_eq!(propose(f, &wrong).await.status, StatusCode::FORBIDDEN);
    }
    let list = get(LIST);
    let encoded = child(f, &list).await;
    let rows = json!([{"ID":"demo-other","Namespace":"default","JobModifyIndex":9},revision()]);
    let reply = response(f, &encoded, &list, rows).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.json()["headers"], json!([]));
    let data: Value = serde_json::from_slice(
        &STANDARD
            .decode(reply.json()["body_b64"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        data,
        json!([{"ID":"demo","Namespace":"default","JobModifyIndex":9,"JobSummary":{"Namespace":"default"}}])
    );
    assert_eq!(propose(f, &list).await.status, StatusCode::FORBIDDEN);
    assert_eq!(propose(f, &cleanup).await.status, StatusCode::FORBIDDEN);
    let detail = get(DETAIL);
    let mut job = revision();
    job["Name"] = json!("not-disclosed");
    let reply = response(f, &child(f, &detail).await, &detail, job).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.json()["headers"], json!([]));
    let data: Value = serde_json::from_slice(
        &STANDARD
            .decode(reply.json()["body_b64"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(data, revision());
    assert_eq!(propose(f, &get(DETAIL)).await.status, StatusCode::FORBIDDEN);
    let mut wrong = cleanup.clone();
    wrong["path_and_query"] = json!("/v1/job/demo?global=true&purge=true");
    assert_eq!(propose(f, &wrong).await.status, StatusCode::FORBIDDEN);
    assert_eq!(propose(f, &cleanup).await.json()["status"], "pending");
    assert_eq!(propose(f, &cleanup).await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn ambiguous_or_failed_lookup_cannot_advance_cleanup() {
    for (path, reply) in [
        (
            LIST,
            Scripted::with_body(200, json!([revision(), revision()]).to_string()),
        ),
        (LIST, Scripted::status(404)),
        (DETAIL, Scripted::status(404)),
    ] {
        let f = Fixture::new().await;
        register(&f, false, true).await;
        if path == DETAIL {
            assert_eq!(
                step(&f, &get(LIST), json!([revision()])).await,
                StatusCode::OK
            );
        }
        let raw = get(path);
        let encoded = child(&f, &raw).await;
        assert_eq!(
            scripted(&f, &encoded, &raw, reply).await.status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            propose(&f, &get(DETAIL)).await.status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(propose(&f, &purge()).await.status, StatusCode::FORBIDDEN);
    }
}

// warden-wnic.20: both lookups must resolve the registered revision.
#[tokio::test]
async fn cleanup_rejects_other_jobs_and_revision_changes() {
    for (field, value) in [
        ("ID", json!("demo-other")),
        ("Namespace", json!("other")),
        ("JobModifyIndex", json!(10)),
    ] {
        for list in [true, false] {
            let f = Fixture::new().await;
            register(&f, false, true).await;
            let mut wrong = revision();
            wrong[field] = value.clone();
            let status = if list {
                step(&f, &get(LIST), json!([wrong])).await
            } else {
                assert_eq!(
                    step(&f, &get(LIST), json!([revision()])).await,
                    StatusCode::OK
                );
                step(&f, &get(DETAIL), wrong).await
            };
            assert_eq!(status, StatusCode::FORBIDDEN);
        }
    }
}
