//! Real isolation and signed launcher against a scripted HTTPS broker.
use super::{HANG, scope, stream};
use crate::common::all_at_once;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http_body_util::{BodyExt as _, Full};
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
    header::{HeaderName, HeaderValue},
};
use serde_json::{Value, json};
use std::{
    convert::Infallible,
    fs,
    io::Read as _,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use warden_broker_proto::{
    launch::{self, Create, Deploy, Execute, Register},
    operation::{self, Operation},
};

const EVAL: &str = "11111111-1111-4111-8111-111111111111";
const NEXT: &str = "22222222-2222-4222-8222-222222222222";
const FIRST: &str = "99999999-9999-4999-8999-999999999999";
const JOB: &str = r#"{"Job":{"ID":"demo","Name":"demo"}}"#;
const PURGE: &str = "/v1/job/demo?eval_priority=0&global=false&namespace=default&no_shutdown_delay=false&purge=true";

#[derive(Default, Clone, Copy, PartialEq)]
enum Case {
    #[default]
    Complete,
    OtherWorkflow,
    ChangedInput,
    OtherParent,
    FailedPlan,
    NoAllocation,
    FailedMonitor,
    Follow,
    Unsorted,
}

#[derive(Default)]
struct Broker {
    case: Case,
    node: Option<launch::Request>,
    input: PathBuf,
    registration: Option<Register>,
    parent: Option<operation::Digest>,
    deployed: usize,
    calls: Vec<String>,
    closed: usize,
}

impl Broker {
    fn bind(&self, request: &launch::Request, digest: Option<operation::Digest>) -> Operation {
        let mut scope = scope(self.registration.clone().unwrap(), super::now() + 200);
        scope.deployment = digest;
        let headers: Vec<_> = request
            .headers
            .iter()
            .map(|(k, v)| {
                (
                    k.parse::<HeaderName>().unwrap(),
                    HeaderValue::from_bytes(&STANDARD.decode(v).unwrap()).unwrap(),
                )
            })
            .collect();
        let pairs: Vec<_> = headers.iter().map(|(k, v)| (k, v)).collect();
        Operation::bind(
            &scope,
            operation::Request {
                transport: operation::Transport::Http,
                method: &request.method.parse().unwrap(),
                host: None,
                path_and_query: &request.path_and_query.parse().unwrap(),
                headers: &pairs,
                body: &STANDARD.decode(&request.body_b64).unwrap(),
            },
            super::now(),
        )
        .unwrap()
    }

    fn response(&mut self, path: &str, body: &[u8]) -> Value {
        match path {
            "/v1/launch/register" => {
                let registration: Register = serde_json::from_slice(body).unwrap();
                // Without it every operation ends with the first lease.
                assert_eq!(registration.protocol, Some(3));
                assert!(self.registration.replace(registration).is_none());
                json!({"origin":"https://cluster.invalid","end_before":super::now()+300,"credential":super::CREDENTIAL.as_str()})
            }
            "/v1/launch/deploy" => {
                let deploy: Deploy = serde_json::from_slice(body).unwrap();
                assert_eq!(
                    deploy.generation,
                    self.registration.as_ref().unwrap().generation
                );
                assert_eq!(deploy.plan.path_and_query, "/v1/job/demo/plan");
                assert_eq!(deploy.run.path_and_query, "/v1/jobs");
                assert!(deploy.cleanup);
                if matches!(
                    self.case,
                    Case::NoAllocation | Case::Follow | Case::Unsorted
                ) {
                    let log = deploy.logs.as_ref().unwrap();
                    assert_eq!((&*log.task, &*log.stream), ("app", "stderr"));
                } else {
                    assert!(deploy.logs.is_none());
                }
                let digest = (self.case != Case::OtherWorkflow).then(|| deploy.digest().unwrap());
                let op = self.bind(&deploy.plan, digest);
                self.parent = Some(op.digest());
                self.deployed += 1;
                json!({"operation_b64":STANDARD.encode(op.encode()),"status":"approved"})
            }
            "/v1/launch/create" => {
                let body: Create = serde_json::from_slice(body).unwrap();
                let root = if self.case == Case::OtherParent || body.request.method == "DELETE" {
                    None
                } else {
                    self.parent.clone()
                };
                let op = self.bind(&body.request, root);
                json!({"operation_b64":STANDARD.encode(op.encode()),"status":"approved"})
            }
            "/v1/launch/use" => {
                let body: Execute = serde_json::from_slice(body).unwrap();
                if body.request.path_and_query.starts_with("/v1/node/") {
                    let response = json!({"ID": FIRST, "Status":"ready","Drain":false,
                        "SchedulingEligibility":"eligible",
                        "NodeResources":{"Cpu":{"CpuShares":2000},"Memory":{"MemoryMB":4096}}});
                    let status = if body.request.path_and_query.contains(EVAL) {
                        409
                    } else {
                        200
                    };
                    assert!(self.node.replace(body.request).is_none());
                    return json!({"status":status,"headers":[],"body_b64":STANDARD.encode(response.to_string())});
                }
                let target = body.request.path_and_query;
                self.calls.push(target.clone());
                let mut status = 200;
                let response = match target.as_str() {
                    "/v1/job/demo/plan" => {
                        if self.case == Case::ChangedInput {
                            fs::write(&self.input, r#"{"Job":{"ID":"other"}}"#).unwrap();
                        }
                        if self.case == Case::FailedPlan {
                            status = 409;
                        }
                        json!({"JobModifyIndex":0,"Diff":{"ID":"demo","Type":"Added"},"Annotations":{"DesiredTGUpdates":{"task":{"Place":1}}}})
                    }
                    "/v1/jobs" => json!({"JobModifyIndex":13,"EvalID":EVAL}),
                    p if p.ends_with("/allocations")
                        && (self.case == Case::Unsorted || p.contains(NEXT)) =>
                    {
                        let id = if p.contains(NEXT) { NEXT } else { EVAL };
                        json!([{"ID":FIRST,"JobID":"demo","Namespace":"default","EvalID":id},
                        {"ID":"33333333-3333-4333-8333-333333333333","JobID":"demo","Namespace":"default","EvalID":id}])
                    }
                    p if p.ends_with("/allocations") => json!([]),
                    p if p.starts_with("/v1/evaluation/") => {
                        if self.case == Case::FailedMonitor {
                            status = 503;
                        }
                        let next = (self.case == Case::Follow && p.contains(EVAL)).then_some(NEXT);
                        json!({"ID":if p.contains(NEXT){NEXT}else{EVAL},"NextEval":next,"Status":"complete","JobID":"demo","Namespace":"default","JobModifyIndex":13})
                    }
                    "/v1/jobs?per_page=20&prefix=demo" => {
                        json!([{"ID":"demo","JobModifyIndex":13,"Namespace":"default","JobSummary":{"Namespace":"default"}}])
                    }
                    "/v1/job/demo?namespace=default" => {
                        json!({"ID":"demo","JobModifyIndex":13,"Namespace":"default"})
                    }
                    PURGE => json!({"EvalID":EVAL}),
                    _ => panic!("unexpected target {target}"),
                };
                json!({"status":status,"headers":[],"body_b64":STANDARD.encode(response.to_string())})
            }
            _ => panic!("unexpected route {path}"),
        }
    }
}

async fn handle(
    shared: Arc<Mutex<Broker>>,
    mut req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let path = req.uri().path().to_owned();
    super::assert_caller(&path, req.headers(), false);
    if path.starts_with("/v1/launch/stream/") {
        use futures_util::{SinkExt as _, StreamExt as _};
        use tokio_tungstenite::{
            WebSocketStream,
            tungstenite::{Message, handshake::derive_accept_key, protocol::Role},
        };
        let key = derive_accept_key(req.headers()["sec-websocket-key"].as_bytes());
        let upgraded = hyper::upgrade::on(&mut req);
        tokio::spawn(async move {
            let mut ws = WebSocketStream::from_raw_socket(
                hyper_util::rt::TokioIo::new(upgraded.await.unwrap()),
                Role::Server,
                None,
            )
            .await;
            let execute: Execute =
                serde_json::from_str(ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
            shared
                .lock()
                .unwrap()
                .calls
                .push(execute.request.path_and_query);
            ws.send(Message::text(
                r#"{"kind":"head","status":200,"headers":[]}"#,
            ))
            .await
            .unwrap();
            ws.send(Message::binary(b"deployment-log".as_slice()))
                .await
                .unwrap();
            ws.send(Message::text(r#"{"kind":"end"}"#)).await.unwrap();
        });
        return Ok(Response::builder()
            .status(101)
            .header("upgrade", "websocket")
            .header("connection", "Upgrade")
            .header("sec-websocket-accept", key)
            .body(Full::new(Bytes::new()))
            .unwrap());
    }
    let body = req.into_body().collect().await.unwrap().to_bytes();
    let mut state = shared.lock().unwrap();
    if path == "/v1/launch/close" {
        state.closed += 1;
        return Ok(Response::builder()
            .status(204)
            .body(Full::new(Bytes::new()))
            .unwrap());
    }
    Ok(Response::new(Full::new(
        state.response(&path, &body).to_string().into(),
    )))
}

/// What the stand-in for Nomad is started with before the arguments of the launcher.
const STAND_IN: &str = "nomad-fixture";

/// The enrollment of this program as `nomad`: it runs the one test that is then [`nomad`].
fn enrolled() -> String {
    let this = std::env::current_exe().unwrap().canonicalize().unwrap();
    let test = concat!(
        "e2e_signed::launch::deploy::",
        "one_approved_deployment_binds_plan_run_and_monitor_in_order"
    );
    let args = ["--exact", "--nocapture", test, "--", STAND_IN];
    format!(
        "nomad = {{ path = '{}', args = {args:?} }}\n",
        this.display()
    )
}

/// Call `path` of the launcher as a tool with libcurl does, with `body` if it changes something.
async fn call(path: &str, body: Option<&str>) {
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
    let (mut connection, address) = stream::connect(false).await;
    let method = match body {
        _ if path.contains("purge=true") => "DELETE",
        Some(_) => "PUT",
        None => "GET",
    };
    let form = body.map_or_else(String::new, |body| {
        let length = body.len();
        format!("Content-Length: {length}\r\nContent-Type: application/x-www-form-urlencoded\r\n")
    });
    let head = format!("{method} {path} HTTP/1.1\r\nHost: {address}\r\nAccept: */*\r\n{form}\r\n");
    let sent = head + body.unwrap_or_default();
    connection.write_all(sent.as_bytes()).await.unwrap();
    connection.flush().await.unwrap();
    let mut answer = BufReader::new(connection);
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        if answer.read_line(&mut head).await.unwrap_or(0) == 0 {
            std::process::exit(2);
        }
    }
    let status: u16 = head.split(' ').nth(1).unwrap().parse().unwrap();
    // `nomad operator api` ends well even after a refusal.
    if status >= 400 && !path.contains("/v1/node/") {
        std::process::exit(2);
    }
    let head = head.to_ascii_lowercase();
    let length = head.split("content-length: ").nth(1);
    let Some(length) = length.map(|rest| rest.lines().next().unwrap().parse().unwrap()) else {
        // In chunks, whose last one is empty.
        let mut line = String::new();
        while line != "0\r\n" {
            print!("{line}");
            line.clear();
            assert_ne!(answer.read_line(&mut line).await.unwrap(), 0);
        }
        return;
    };
    let mut body = vec![0; length];
    answer.read_exact(&mut body).await.unwrap();
    print!("{}", String::from_utf8(body).unwrap());
}

/// The stand-in for Nomad: makes the calls of the real one for `args`, and ends with its code.
async fn nomad(args: &[&str]) -> i32 {
    let mut input = String::new();
    let mut read = || {
        std::io::stdin().read_to_string(&mut input).unwrap();
        input.clone()
    };
    match args {
        ["operator", "api", "-X", "GET", path] => {
            assert_eq!(read(), "");
            call(path, None).await;
        }
        ["operator", "api", "-X", "PUT", path] => {
            let body = read();
            // This worker exercises a changed body from the sandboxed tool.
            let is_changed = path.contains("/v1/node/33333333-");
            call(path, Some(if is_changed { "{}" } else { &body })).await;
        }
        ["alloc", "logs", "-stderr", id, "app"] => {
            let query = "follow=false&offset=0&origin=start&task=app&type=stderr";
            call(&format!("/v1/client/fs/logs/{id}?{query}"), None).await;
        }
        ["job", "stop", "-purge", "-detach", "demo"] => {
            call("/v1/jobs?per_page=20&prefix=demo", None).await;
            call("/v1/job/demo?namespace=default", None).await;
            call(PURGE, None).await;
        }
        ["job", "plan", "-json", .., "-"] => {
            call("/v1/job/demo/plan", Some(&read())).await;
            // A plan that proposes changes.
            return 1;
        }
        ["job", "run", "-check-index=0", "-json", "-"] => {
            let body = read();
            call("/v1/jobs", Some(&body)).await;
            let next = body.contains("follow-up").then_some(NEXT);
            for id in [Some(EVAL), next].into_iter().flatten() {
                call(&format!("/v1/evaluation/{id}?related=true"), None).await;
                call(&format!("/v1/evaluation/{id}/allocations"), None).await;
            }
        }
        _ => return 2,
    }
    0
}

#[tokio::test(flavor = "multi_thread")]
async fn one_approved_deployment_binds_plan_run_and_monitor_in_order() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(at) = args.iter().position(|arg| arg == STAND_IN) {
        let args: Vec<&str> = args[at + 1..].iter().map(String::as_str).collect();
        std::process::exit(nomad(&args).await);
    }
    all_at_once(
        // The one with the most calls first, as the test lasts as long as that one.
        [
            Case::Follow,
            Case::Unsorted,
            Case::Complete,
            Case::FailedMonitor,
            Case::OtherWorkflow,
            Case::ChangedInput,
            Case::OtherParent,
            Case::FailedPlan,
            Case::NoAllocation,
        ],
        |case| async move {
            let state = Arc::new(Mutex::new(Broker {
                case,
                ..Broker::default()
            }));
            let shared = state.clone();
            let (serve, cli, dir) = stream::server(move |req| handle(shared.clone(), req)).await;
            let input = dir.join("job.json");
            fs::write(
                &input,
                if case == Case::Follow {
                    r#"{"Job":{"ID":"demo","Name":"follow-up"}}"#
                } else {
                    JOB
                },
            )
            .unwrap();
            state.lock().unwrap().input = input.clone();
            let profile = cli.config_path().with_file_name("launch.toml");
            let original = fs::read_to_string(&profile).unwrap();
            fs::write(profile, original + &enrolled()).unwrap();
            let mut command = tokio::process::Command::from(cli.command());
            command.current_dir(dir).kill_on_drop(true).args([
                "launch",
                "--goal",
                "deploy fixture",
                "--input",
                "job.json",
                "--deploy-index",
                "0",
                "--cleanup",
            ]);
            if matches!(case, Case::NoAllocation | Case::Follow | Case::Unsorted) {
                command.args(["--logs", "app", "--stderr"]);
            }
            command.args(["--", "nomad"]);
            let result = tokio::time::timeout(HANG, command.output())
                .await
                .unwrap()
                .unwrap();
            serve.abort();
            let state = state.lock().unwrap();
            assert_eq!(
                result.status.success(),
                matches!(case, Case::Complete | Case::Follow | Case::Unsorted),
                "{result:?} {:?}",
                state.calls
            );
            assert_eq!((state.deployed, state.closed), (1, 1), "{result:?}");
            verify_calls(case, &state, &result);
        },
    )
    .await;
}

fn verify_calls(case: Case, state: &Broker, result: &std::process::Output) {
    match case {
        Case::Unsorted | Case::Follow => {
            assert!(String::from_utf8_lossy(&result.stdout).contains("deployment-log"));
            let index = if case == Case::Follow { 6 } else { 4 };
            assert_eq!(
                state.calls[index],
                format!(
                    "/v1/client/fs/logs/{FIRST}?follow=false&offset=0&origin=start&task=app&type=stderr"
                )
            );
            assert!(state.calls[index + 3].contains("purge=true"));
        }
        Case::FailedMonitor => {
            assert_eq!(
                state.calls,
                [
                    "/v1/job/demo/plan",
                    "/v1/jobs",
                    "/v1/evaluation/11111111-1111-4111-8111-111111111111?related=true"
                ]
            );
            // The job runs, so nothing may read as if it had been refused.
            let said = String::from_utf8_lossy(&result.stderr);
            assert!(said.contains("PUT /v1/jobs (answered 200)"), "{said}");
            assert!(!said.contains("refused"), "{said}");
        }
        Case::Complete => assert_eq!(
            state.calls,
            [
                "/v1/job/demo/plan",
                "/v1/jobs",
                "/v1/evaluation/11111111-1111-4111-8111-111111111111?related=true",
                "/v1/evaluation/11111111-1111-4111-8111-111111111111/allocations",
                "/v1/jobs?per_page=20&prefix=demo",
                "/v1/job/demo?namespace=default",
                PURGE
            ]
        ),
        Case::OtherWorkflow => assert!(state.calls.is_empty(), "{:?}", state.calls),
        Case::NoAllocation => {
            assert_eq!(state.calls.len(), 4);
            assert!(String::from_utf8_lossy(&result.stderr).contains("no matching allocation"));
        }
        _ => assert_eq!(state.calls, ["/v1/job/demo/plan"]),
    }
}

#[tokio::test]
async fn a_tailnet_takes_no_deployment() {
    let broker = super::HttpsUpstream::start().await;
    let key = warden_broker::test_keys::random_key(ssh_key::Algorithm::Ed25519);
    let cli = super::SignedCli::new(&key);
    let checkout = super::setup(&cli, &broker);
    fs::write(checkout.join("job.json"), JOB).unwrap();
    let profile = cli.config_path().with_file_name("launch.toml");
    let original = fs::read_to_string(&profile).unwrap();
    fs::write(profile, format!("{original}nomad = '/usr/bin/true'\n")).unwrap();
    let registered = serde_json::json!({"origin":"https://api.invalid","tailnet":"example.ts.net",
        "end_before":super::now() + 300,"credential":super::CREDENTIAL.as_str()});
    let registered = super::Scripted::with_body(200, registered.to_string());
    broker.script_route("/v1/launch/register", registered);
    broker.script_route("/v1/launch/close", super::Scripted::status(204));
    let result = tokio::process::Command::from(cli.command())
        .current_dir(&checkout)
        .args(["launch", "--goal", "deployment", "--input", "job.json"])
        .args(["--deploy-index", "0", "--", "nomad"])
        .output()
        .await
        .unwrap();
    let said = String::from_utf8(result.stderr).unwrap();
    assert!(said.contains("this target is a tailnet"), "{said}");
    assert_eq!(result.status.code(), Some(1), "{said}");
    let calls = broker.received();
    let paths: Vec<_> = calls.iter().map(|call| &*call.path_and_query).collect();
    assert_eq!(paths, ["/v1/launch/register", "/v1/launch/close"]);
}

// warden-z6jh. The ordinary Nomad CLI requests the withheld inventory first.
#[tokio::test(flavor = "multi_thread")]
async fn one_named_worker_call_needs_no_inventory() {
    const CHANGED: &str = "33333333-3333-4333-8333-333333333333";
    all_at_once(
        [
            ("status", FIRST, "GET", "?warden_status=1", ""),
            ("status", NEXT, "GET", "?warden_status=1", ""),
            (
                "enable",
                EVAL,
                "PUT",
                "/eligibility",
                r#"{"Eligibility":"eligible"}"#,
            ),
            ("enable", CHANGED, "PUT", "/eligibility", ""),
            (
                "enable",
                FIRST,
                "PUT",
                "/eligibility",
                r#"{"Eligibility":"eligible"}"#,
            ),
            (
                "disable",
                FIRST,
                "PUT",
                "/eligibility",
                r#"{"Eligibility":"ineligible"}"#,
            ),
            (
                "drain",
                FIRST,
                "PUT",
                "/drain",
                r#"{"DrainSpec":{"Deadline":0}}"#,
            ),
            (
                "cancel-drain",
                FIRST,
                "PUT",
                "/drain",
                r#"{"DrainSpec":null,"MarkEligible":false}"#,
            ),
        ],
        |(action, id, method, suffix, expected)| async move {
            let state = Arc::new(Mutex::new(Broker::default()));
            let shared = state.clone();
            let (serve, cli, dir) = stream::server(move |req| handle(shared.clone(), req)).await;
            let profile = cli.config_path().with_file_name("launch.toml");
            let original = fs::read_to_string(&profile).unwrap();
            fs::write(profile, original + &enrolled()).unwrap();
            let result = tokio::time::timeout(
                HANG,
                tokio::process::Command::from(cli.command())
                    .current_dir(dir)
                    .kill_on_drop(true)
                    .args([
                        "launch",
                        "--goal",
                        "maintain worker",
                        "--",
                        "nomad",
                        "worker",
                        action,
                        id,
                    ])
                    .output(),
            )
            .await
            .unwrap()
            .unwrap();
            serve.abort();
            let _ = serve.await;
            let state = state.lock().unwrap();
            assert_eq!(result.status.success(), id == FIRST, "{action}: {result:?}");
            assert_eq!(state.calls, [] as [String; 0]);
            assert_eq!(state.closed, 1);
            if id == CHANGED {
                assert!(state.node.is_none());
                return;
            }
            let request = state.node.as_ref().unwrap();
            assert_eq!(request.method, method);
            assert_eq!(request.path_and_query, format!("/v1/node/{id}{suffix}"));
            assert_eq!(
                STANDARD.decode(&request.body_b64).unwrap(),
                expected.as_bytes()
            );
        },
    )
    .await;
}

#[tokio::test]
async fn malformed_node_commands_are_refused_before_registration() {
    let broker = super::HttpsUpstream::start().await;
    let cli = super::SignedCli::new(&warden_broker::test_keys::random_key(
        ssh_key::Algorithm::Ed25519,
    ));
    let checkout = super::setup(&cli, &broker);
    fs::write(checkout.join("input"), "{}").unwrap();
    let profile = cli.config_path().with_file_name("launch.toml");
    let original = fs::read_to_string(&profile).unwrap();
    fs::write(profile, format!("{original}nomad = '/usr/bin/true'\n")).unwrap();
    for (flags, args) in [
        (vec![], vec!["disable", "99999999"]),
        (
            vec![],
            vec!["drain", "99999999-9999-4999-8999-99999999999A"],
        ),
        (
            vec![],
            vec!["enable", "99999999-9999-4999-8999-9999999999/?"],
        ),
        (vec![], vec!["status", FIRST, "-verbose"]),
        (vec![], vec!["purge", FIRST]),
        (vec!["--stdin"], vec!["disable", FIRST]),
        (vec!["--input", "input"], vec!["drain", FIRST]),
    ] {
        let result = tokio::process::Command::from(cli.command())
            .current_dir(&checkout)
            .args(["launch", "--goal", "maintain worker"])
            .args(flags)
            .args(["--", "nomad", "worker"])
            .args(args)
            .output()
            .await
            .unwrap();
        assert_eq!(result.status.code(), Some(1), "{result:?}");
        assert!(broker.received().is_empty());
    }
}

#[tokio::test]
async fn deployment_refuses_other_tools_commands_and_controller_scopes_before_registration() {
    let broker = super::HttpsUpstream::start().await;
    let cli = super::SignedCli::new(&warden_broker::test_keys::random_key(
        ssh_key::Algorithm::Ed25519,
    ));
    let checkout = super::setup(&cli, &broker);
    fs::write(checkout.join("job.json"), JOB).unwrap();
    let profile = cli.config_path().with_file_name("launch.toml");
    let original = fs::read_to_string(&profile).unwrap();
    fs::write(profile, format!("{original}nomad = '/usr/bin/true'\n")).unwrap();
    for (tail, code) in [
        (vec!["--", "curl"], 1),
        (vec!["--", "nomad", "job", "run"], 1),
        (vec!["--managed", "--", "nomad"], 64),
        (vec!["--stdin", "--", "nomad"], 64),
        (vec!["--logs", "../unsafe", "--", "nomad"], 1),
    ] {
        let result = tokio::process::Command::from(cli.command())
            .current_dir(&checkout)
            .args([
                "launch",
                "--goal",
                "deployment",
                "--input",
                "job.json",
                "--deploy-index",
                "0",
            ])
            .args(tail)
            .output()
            .await
            .unwrap();
        assert_eq!(result.status.code(), Some(code), "{result:?}");
        assert!(broker.received().is_empty());
    }
}
