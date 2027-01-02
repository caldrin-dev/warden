use super::rules::always;
use super::{Fixture, STANDARD, Scripted, StatusCode, Value, json, operation, request};
use base64::Engine as _;
use futures_util::future::join_all;

pub(super) const EVAL: &str = "11111111-1111-4111-8111-111111111111";
const ALLOC: &str = "22222222-2222-4222-8222-222222222222";
const NEXT: &str = "33333333-3333-4333-8333-333333333333";
const DEPLOYMENT: &str = "44444444-4444-4444-8444-444444444444";

pub(super) fn get(path: &str) -> Value {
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
    let job = f.job();
    let spec = json!({"ID":job,"Name":job,"Namespace":"default","Region":null});
    json!({"generation":f.generation,
        "plan":put(&format!("/v1/job/{job}/plan"),&json!({"Job":spec,"Diff":true,"SecretID":"","Region":"","Namespace":""})),
        "run":put("/v1/jobs",&json!({"Job":spec,"EnforceIndex":true,"JobModifyIndex":8})),
        "cleanup":true,"logs":{"task":"app","stream":"stdout"}})
}

async fn approve(f: &Fixture, deploy: &Value) -> Value {
    let response = f.post("deploy", deploy).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    let encoded = response.json()["operation_b64"].clone();
    assert!(operation(&encoded).scope().deployment.is_some());
    let url = f.rung().await.url.path().to_owned();
    let page = f.broker.get(&url).await;
    assert!(page.body.contains("PUT /v1/jobs"));
    f.approve(&url).await;
    encoded
}

pub(super) async fn propose(f: &Fixture, raw: &Value) -> super::TestResponse {
    f.post("create", &json!({"generation":f.generation,"request":raw}))
        .await
}

pub(super) async fn child(f: &Fixture, raw: &Value) -> Value {
    let proposed = propose(f, raw).await;
    assert_eq!(proposed.status, StatusCode::OK, "{}", proposed.body);
    assert_eq!(proposed.json()["status"], "approved");
    proposed.json()["operation_b64"].clone()
}

pub(super) async fn execute(f: &Fixture, encoded: &Value, raw: &Value, reply: Value) -> StatusCode {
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
        Scripted::with_body(200, f.token().to_string()),
    );
    f.upstream
        .script_route(raw["path_and_query"].as_str().unwrap(), reply);
    f.post("use", &json!({"operation_b64":encoded,"request":raw}))
        .await
}

/// What Nomad answers to the plan of the job of `f`.
fn planned_change(f: &Fixture) -> Value {
    let mut answer = plan(8);
    answer["Diff"]["ID"] = json!(f.job());
    answer
}

fn plan(index: u64) -> Value {
    json!({"JobModifyIndex":index,"Diff":{"ID":"demo","Type":"Edited"},"FailedTGAllocs":null})
}

/// Approve a deployment and carry out its plan. Returns the registration it allows next.
pub(super) async fn planned(f: &Fixture) -> Value {
    let body = deploy(f);
    let encoded = approve(f, &body).await;
    let done = execute(f, &encoded, &body["plan"], planned_change(f)).await;
    assert_eq!(done, StatusCode::OK);
    body["run"].clone()
}

/// Send `raw`, which Nomad answers with the HTTP status `status`.
pub(super) async fn answered_with(f: &Fixture, encoded: &Value, raw: &Value, status: u16) {
    let reply = scripted(f, encoded, raw, Scripted::status(status)).await;
    assert_eq!(reply.json()["status"], status, "{}", reply.body);
}

/// Approve a deployment, whose plan Nomad answers with the HTTP status `status`.
pub(super) async fn unplanned(f: &Fixture, status: u16) {
    let body = deploy(f);
    let encoded = approve(f, &body).await;
    answered_with(f, &encoded, &body["plan"], status).await;
    let next = propose(f, &body["run"]).await;
    assert_eq!(next.status, StatusCode::FORBIDDEN, "{}", next.body);
}

#[tokio::test]
async fn revoking_the_deployment_after_planning_blocks_registration() {
    let f = Fixture::new().await;
    let body = deploy(&f);
    let encoded = approve(&f, &body).await;
    assert_eq!(
        execute(&f, &encoded, &body["plan"], plan(8)).await,
        StatusCode::OK
    );
    let reference = json!({"operation_b64":encoded});
    assert_eq!(f.status(&reference).await, "completed");
    f.revoke(&encoded).await;
    assert_eq!(f.status(&reference).await, "revoked");
    assert_eq!(
        propose(&f, &body["run"]).await.status,
        StatusCode::FORBIDDEN
    );
}

// warden-wnic.4: a stale launch snapshot cannot outlive revocation of the plan.
#[tokio::test]
async fn revocation_after_launch_check_stops_the_registration_before_send() {
    use warden_broker::operation::{Error, Ledger, Sent, Status};
    use warden_broker_proto::operation::{Request, Transport};
    let f = Fixture::new().await;
    let body = deploy(&f);
    let encoded = approve(&f, &body).await;
    assert_eq!(
        execute(&f, &encoded, &body["plan"], plan(8)).await,
        StatusCode::OK
    );
    let root = operation(&encoded);
    let registration = operation(&child(&f, &body["run"]).await);
    let ledger = Ledger::new(f.broker.state());
    let scope = registration.scope();
    let dispatch = ledger
        .consume(
            &registration,
            scope,
            Request {
                transport: Transport::Http,
                method: &http::Method::PUT,
                host: None,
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
                Sent::<u16>::Unknown
            },
        )
        .await;
    assert!(matches!(result, Err(Error::Uncertain)));
    assert_eq!(
        ledger.status(&registration).await.unwrap(),
        Some(Status::Uncertain)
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
    // Only a call to AWS has a host, and the registration is sent much later than the plan.
    for call in ["plan", "run"] {
        let mut hosted = body.clone();
        hosted[call]["host"] = json!("iam.amazonaws.com");
        let refused = f.post("deploy", &hosted).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{call}");
    }
    for submit in [
        json!({"Job":{"ID":"demo"},"EnforceIndex":true}),
        json!({"Job":{"ID":"demo","Name":"demo","Namespace":"default","Region":null},"EnforceIndex":false}),
    ] {
        let mut bad = body.clone();
        bad["run"] = put("/v1/jobs", &submit);
        assert_eq!(f.post("deploy", &bad).await.status, StatusCode::FORBIDDEN);
    }
    let root = approve(&f, &body).await;
    assert_eq!(
        propose(&f, &body["run"]).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        execute(&f, &root, &body["plan"], plan(9)).await,
        StatusCode::BAD_GATEWAY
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
    let root = approve(&f, &body).await;
    let mut failed = plan(8);
    failed["FailedTGAllocs"] = json!({"app":{"NodesFiltered":2}});
    let reply = response(&f, &root, &body["plan"], failed).await;
    assert_eq!(reply.status, StatusCode::BAD_GATEWAY);
    // The plan was sent: neither its reason nor its status reads as a refusal.
    let told = "was sent and answered, but Nomad cannot place every group";
    assert!(reply.body.contains(told), "{}", reply.body);
    assert_eq!(
        propose(&f, &body["run"]).await.status,
        StatusCode::FORBIDDEN
    );
}

pub(super) async fn step(f: &Fixture, raw: &Value, reply: Value) -> StatusCode {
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
    let root = approve(f, &body).await;
    register_approved(f, &root, &body).await;
}

/// Carry out the plan and the registration of `body`, which was approved as `root`.
async fn register_approved(f: &Fixture, root: &Value, body: &Value) {
    assert_eq!(
        execute(f, root, &body["plan"], planned_change(f)).await,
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
    assert_eq!(propose(&f, &list(&f)).await.status, StatusCode::FORBIDDEN);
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
        assert_eq!(step(&f, &eval, mismatch).await, StatusCode::BAD_GATEWAY);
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
        (EVAL, 9, StatusCode::BAD_GATEWAY),
        (DEPLOYMENT, 8, StatusCode::BAD_GATEWAY),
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
        StatusCode::BAD_GATEWAY
    );
    assert_eq!(propose(&f, &list).await.status, StatusCode::FORBIDDEN);
    other["EvalID"] = json!(EVAL);
    assert_eq!(
        step(&f, &allocations, json!([row, other])).await,
        StatusCode::OK
    );
    assert_eq!(
        step(&f, &list, json!([row, other])).await,
        StatusCode::BAD_GATEWAY
    );
    assert_eq!(step(&f, &list, json!([row])).await, StatusCode::OK);
    let detail = get(&format!("/v1/allocation/{ALLOC}?namespace=default"));
    assert_eq!(step(&f, &detail, other).await, StatusCode::BAD_GATEWAY);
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
    let root = approve(&f, &body).await;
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
    f.revoke(&root).await;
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

/// The two reads that find the job to clean up.
fn list(f: &Fixture) -> Value {
    get(&format!("/v1/jobs?per_page=20&prefix={}", f.job()))
}

fn detail(f: &Fixture) -> Value {
    get(&format!("/v1/job/{}?namespace=default", f.job()))
}

fn revision(f: &Fixture) -> Value {
    json!({"ID":f.job(),"Namespace":"default","JobModifyIndex":9})
}

fn delete(f: &Fixture, query: &str) -> Value {
    let mut cleanup = get(&format!("/v1/job/{}?{query}", f.job()));
    cleanup["method"] = json!("DELETE");
    cleanup
}

fn purge(f: &Fixture) -> Value {
    delete(
        f,
        "eval_priority=0&global=false&namespace=default&no_shutdown_delay=false&purge=true",
    )
}

#[tokio::test]
async fn both_purge_forms_require_independent_approval() {
    let launches = Fixture::several_with_a_passkey(2).await;
    let forms = [delete(&launches[0], "purge=true"), purge(&launches[1])];
    join_all(launches.iter().zip(forms).map(async |(f, request)| {
        register(f, false, true).await;
        verify_cleanup(f, request).await;
    }))
    .await;
}

async fn verify_cleanup(f: &Fixture, cleanup: Value) {
    for wrong in [
        get("/v1/jobs?per_page=20&prefix=dem"),
        detail(f),
        cleanup.clone(),
    ] {
        assert_eq!(propose(f, &wrong).await.status, StatusCode::FORBIDDEN);
    }
    let list = list(f);
    let encoded = child(f, &list).await;
    let other = format!("{}-other", f.job());
    let rows = json!([{"ID":other,"Namespace":"default","JobModifyIndex":9},revision(f)]);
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
        json!([{"ID":f.job(),"Namespace":"default","JobModifyIndex":9,"JobSummary":{"Namespace":"default"}}])
    );
    assert_eq!(propose(f, &list).await.status, StatusCode::FORBIDDEN);
    assert_eq!(propose(f, &cleanup).await.status, StatusCode::FORBIDDEN);
    let detail = detail(f);
    let mut job = revision(f);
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
    assert_eq!(data, revision(f));
    assert_eq!(propose(f, &detail).await.status, StatusCode::FORBIDDEN);
    let wrong = delete(f, "global=true&purge=true");
    assert_eq!(propose(f, &wrong).await.status, StatusCode::FORBIDDEN);
    assert_eq!(propose(f, &cleanup).await.json()["status"], "pending");
    assert_eq!(propose(f, &cleanup).await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn ambiguous_or_failed_lookup_cannot_advance_cleanup() {
    /// What the lookup that fails is, and what Nomad answers to it.
    enum Failed {
        Ambiguous,
        NoList,
        NoDetail,
    }
    let rows = [Failed::Ambiguous, Failed::NoList, Failed::NoDetail];
    let launches = Fixture::several_with_a_passkey(rows.len()).await;
    join_all(launches.iter().zip(rows).map(async |(f, failed)| {
        register(f, false, true).await;
        let (raw, reply) = match failed {
            Failed::Ambiguous => {
                let twice = json!([revision(f), revision(f)]).to_string();
                (list(f), Scripted::with_body(200, twice))
            }
            Failed::NoList => (list(f), Scripted::status(404)),
            Failed::NoDetail => {
                let listed = step(f, &list(f), json!([revision(f)])).await;
                assert_eq!(listed, StatusCode::OK);
                (detail(f), Scripted::status(404))
            }
        };
        let encoded = child(f, &raw).await;
        let answer = scripted(f, &encoded, &raw, reply).await;
        assert_eq!(answer.status, StatusCode::BAD_GATEWAY);
        for next in [detail(f), purge(f)] {
            assert_eq!(propose(f, &next).await.status, StatusCode::FORBIDDEN);
        }
    }))
    .await;
}

#[tokio::test]
async fn a_launch_can_deploy_again_once_its_deployment_is_over() {
    for (f, cancelled) in Fixture::several_with_a_passkey(2)
        .await
        .into_iter()
        .zip([true, false])
    {
        let body = deploy(&f);
        let root = approve(&f, &body).await;
        assert_ne!(f.post("deploy", &body).await.status, StatusCode::OK);
        if cancelled {
            let ended = f.post("cancel", &json!({"operation_b64":root})).await;
            assert_eq!(ended.status, StatusCode::OK, "{}", ended.body);
        } else {
            f.broker.clock.advance(300);
        }
        approve(&f, &body).await;
    }
}

// warden-wnic.20: both lookups must resolve the registered revision.
#[tokio::test]
async fn cleanup_rejects_other_jobs_and_revision_changes() {
    let wrong = [
        ("ID", None),
        ("Namespace", Some(json!("other"))),
        ("JobModifyIndex", Some(json!(10))),
    ];
    // Each in a deployment of its own: those with the wrong list in one launch, those with the
    // wrong job in another, which go through them together. A rule that approves the first
    // deployment of a launch approves its others.
    let launches = Fixture::several_with_a_passkey(2).await;
    let scenes = [(&launches[0], true), (&launches[1], false)];
    for (nth, (field, value)) in wrong.iter().enumerate() {
        if nth > 0 {
            // The ones before are over.
            launches[0].broker.clock.advance(300);
        }
        join_all(scenes.map(async |(f, in_list)| {
            let mut body = deploy(f);
            body["cleanup"] = json!(true);
            body["logs"] = Value::Null;
            let root = if nth == 0 {
                let (_, _, first) = Box::pin(always(f, "deploy", &body)).await;
                first["operation_b64"].clone()
            } else {
                f.renew().await;
                let again = f.post("deploy", &body).await;
                assert_eq!(again.json()["status"], "approved", "{}", again.body);
                again.json()["operation_b64"].clone()
            };
            register_approved(f, &root, &body).await;
            let mut wrong = revision(f);
            let other_job = || json!(format!("{}-other", f.job()));
            wrong[field] = value.clone().unwrap_or_else(other_job);
            let status = if in_list {
                step(f, &list(f), json!([wrong])).await
            } else {
                let listed = step(f, &list(f), json!([revision(f)])).await;
                assert_eq!(listed, StatusCode::OK);
                step(f, &detail(f), wrong).await
            };
            assert_eq!(
                status,
                StatusCode::BAD_GATEWAY,
                "{field}, in the list: {in_list}"
            );
        }))
        .await;
    }
}
