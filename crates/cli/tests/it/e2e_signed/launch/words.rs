//! What the launcher tells the agent on stderr: real launcher and sandboxed curl, with a
//! scripted broker.

use std::{
    convert::Infallible,
    process::{Output, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use http_body_util::{BodyExt as _, Full};
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
    header::{HeaderName, HeaderValue},
};
use rustix::process::{Pid, Signal, kill_process};
use serde_json::{Value, json};
use tokio::{io::AsyncReadExt as _, process::Command, task::JoinHandle};
use warden_broker::testkit::wait::within_hang;
use warden_broker_proto::{
    launch::{self, Create, Execute, LIVE_SECS, Register},
    operation::{self, Operation},
};

use super::{CREDENTIAL, HANG, SignedCli, now, scope, stream};

const ORIGIN: &str = "https://cluster.invalid";
const DEPLOYMENT: &str = "/v1/deployment/1";
const MISSING: &str = "/v1/evaluation/missing";
const JOB: &str = "/v1/job/demo";
/// Its answer is as large as an answer can be.
const LARGE: &str = "/v1/job/large";
const LIMIT: &str = "too many new requests: at most 10 every 600 s\u{1b}[2J. Try again in 412 s";
const WAITS: &str = "waits for the owner's approval";
const CHECK: &str = "Check what was done before you run the command again";

/// A broker that has the owner approve each call to a path in `asks` after a few polls, refuses
/// those to `limited` and approves all others at once.
#[derive(Default)]
struct Broker {
    asks: &'static [&'static str],
    limited: &'static str,
    /// The path of a call whose answer is lost after it was sent.
    lost: &'static str,
    /// The path of a call that has no answer yet when the one to `limited` is refused.
    held: &'static str,
    is_under_way: bool,
    /// How many calls the launcher asked for.
    created: Arc<AtomicUsize>,
    registration: Option<Register>,
    polls: usize,
}

impl Broker {
    /// The operation for `request`, which waits for the owner for 30 minutes.
    fn bind(&self, request: &launch::Request) -> String {
        let issued = now() - 1;
        let end = issued + 1800 + LIVE_SECS;
        let scope = scope(self.registration.clone().unwrap(), end);
        let headers: Vec<(HeaderName, HeaderValue)> = request
            .headers
            .iter()
            .map(|(name, value)| {
                let value = STANDARD.decode(value).unwrap();
                let value = HeaderValue::from_bytes(&value).unwrap();
                (name.parse().unwrap(), value)
            })
            .collect();
        let pairs: Vec<_> = headers.iter().map(|(name, value)| (name, value)).collect();
        let request = operation::Request {
            transport: operation::Transport::Http,
            method: &request.method.parse().unwrap(),
            host: None,
            path_and_query: &request.path_and_query.parse().unwrap(),
            headers: &pairs,
            body: &STANDARD.decode(&request.body_b64).unwrap(),
        };
        STANDARD.encode(Operation::bind(&scope, request, now()).unwrap().encode())
    }

    /// Whether the answer to this call must wait. The one to `held`, once sent, has none.
    fn holds(&mut self, route: &str, body: &[u8]) -> bool {
        if self.held.is_empty() {
            return false;
        }
        match route {
            "use" => {
                let Execute { request, .. } = serde_json::from_slice(body).unwrap();
                let is_held = path(&request) == self.held;
                self.is_under_way |= is_held;
                is_held
            }
            "create" => {
                let Create { request, .. } = serde_json::from_slice(body).unwrap();
                path(&request) == self.limited && !self.is_under_way
            }
            _ => false,
        }
    }

    fn answer(&mut self, route: &str, body: &[u8]) -> Response<Full<Bytes>> {
        let told = match route {
            "register" => {
                self.registration = Some(serde_json::from_slice(body).unwrap());
                json!({"origin":ORIGIN,"end_before":now() + 300,"credential":CREDENTIAL.as_str()})
            }
            "create" => {
                self.created.fetch_add(1, Ordering::Relaxed);
                let Create { request, .. } = serde_json::from_slice(body).unwrap();
                let path = path(&request);
                if path == self.limited {
                    let refusal = json!({"error":LIMIT}).to_string();
                    return Response::builder()
                        .status(429)
                        .header("retry-after", "412")
                        .body(Full::new(refusal.into()))
                        .unwrap();
                }
                self.polls = 0;
                let asks = self.asks.contains(&path);
                let status = if asks { "pending" } else { "approved" };
                json!({"operation_b64":self.bind(&request),"status":status})
            }
            "status" => {
                self.polls += 1;
                let mut entry: Value = serde_json::from_slice(body).unwrap();
                let status = if self.polls < 2 {
                    "pending"
                } else {
                    "approved"
                };
                entry["status"] = json!(status);
                entry
            }
            "use" => {
                let Execute { request, .. } = serde_json::from_slice(body).unwrap();
                let large = "x".repeat(1024 * 1024);
                let (status, answer) = match path(&request) {
                    lost if lost == self.lost => {
                        let failure = json!({"error":"launch state unavailable"}).to_string();
                        return Response::builder()
                            .status(503)
                            .body(Full::new(failure.into()))
                            .unwrap();
                    }
                    DEPLOYMENT => (200, r#"{"ID":"1","Status":"failed"}"#),
                    MISSING => (404, ""),
                    LARGE => (200, large.as_str()),
                    _ => (200, "[]"),
                };
                json!({"status":status,"headers":[],"body_b64":STANDARD.encode(answer)})
            }
            "close" => {
                return Response::builder()
                    .status(204)
                    .body(Full::new(Bytes::new()))
                    .unwrap();
            }
            _ => panic!("unexpected call to {route}"),
        };
        Response::new(Full::new(told.to_string().into()))
    }
}

fn path(request: &launch::Request) -> &str {
    request.path_and_query.split('?').next().unwrap()
}

/// The launch of a curl that makes `calls`, each a method and a target: one after the other, or
/// at once if the broker holds one. With it come what keeps the broker running.
async fn prepare(broker: Broker, calls: &[(&str, &str)]) -> (JoinHandle<()>, SignedCli, Command) {
    let is_parallel = !broker.held.is_empty();
    let is_failing = !broker.limited.is_empty() || !broker.lost.is_empty();
    let broker = Arc::new(Mutex::new(broker));
    let (serve, cli, dir) = stream::server(move |req: Request<Incoming>| {
        let broker = broker.clone();
        async move {
            let route = req.uri().path().replace("/v1/launch/", "");
            let body = req.into_body().collect().await.unwrap().to_bytes();
            while broker.lock().unwrap().holds(&route, &body) {
                tokio::task::yield_now().await;
            }
            Ok::<_, Infallible>(broker.lock().unwrap().answer(&route, &body))
        }
    })
    .await;
    let mut command = Command::from(cli.command());
    command
        .current_dir(dir)
        .kill_on_drop(true)
        .args(["launch", "--goal", "deploy", "--", "curl", "-q"]);
    if is_parallel {
        command.args(["--parallel", "--parallel-immediate"]);
    }
    for (index, (method, target)) in calls.iter().enumerate() {
        if index > 0 {
            command.arg("--next");
        }
        command.args(["-fsS", "-X", method]);
        if is_failing {
            // It repeats a call that is answered with 429 or 502, if it can.
            command.args(["--retry", "3"]);
        }
        if *method != "GET" {
            command.args(["-d", "body-secret"]);
        }
        command.arg(format!("{ORIGIN}{target}"));
    }
    (serve, cli, command)
}

/// Launch a curl that makes `calls`, as [`prepare`] says.
async fn launch(broker: Broker, calls: &[(&str, &str)]) -> (Output, String) {
    let (serve, _cli, mut command) = prepare(broker, calls).await;
    let output = tokio::time::timeout(HANG, command.output());
    let output = output.await.unwrap().unwrap();
    serve.abort();
    let said = String::from_utf8(output.stderr.clone()).unwrap();
    (output, said)
}

/// The broker does not say what became of the second call, which Nomad may have carried out.
#[tokio::test]
async fn a_call_whose_answer_is_lost_at_the_broker_is_named_and_not_called_refused() {
    let created = Arc::new(AtomicUsize::new(0));
    let broker = Broker {
        lost: JOB,
        created: created.clone(),
        ..Broker::default()
    };
    let calls = [("PUT", "/v1/jobs"), ("DELETE", JOB)];
    let (output, said) = launch(broker, &calls).await;
    assert_eq!(output.status.code(), Some(1), "{said}");
    for part in [
        "PUT /v1/jobs (answered 200)",
        "the outcome is unknown for DELETE /v1/job/demo",
        "DELETE /v1/job/demo failed: ",
        "may have sent (503 Service Unavailable): launch state unavailable",
        CHECK,
    ] {
        assert_eq!(said.matches(part).count(), 1, "{part}: {said}");
    }
    assert!(!said.contains("refused"), "{said}");
    // The tool did not make the call again.
    assert_eq!(created.load(Ordering::Relaxed), 2, "{said}");
}

#[tokio::test]
async fn a_call_under_way_is_named_when_the_refusal_of_another_ends_the_launch() {
    let limited = "/v1/evaluation/1";
    let broker = Broker {
        held: JOB,
        limited,
        ..Broker::default()
    };
    let (output, said) = launch(broker, &[("DELETE", JOB), ("GET", limited)]).await;
    assert_eq!(output.status.code(), Some(1), "{said}");
    for part in [
        "the outcome is unknown for DELETE /v1/job/demo.",
        "GET /v1/evaluation/1 was not sent: broker refused",
        CHECK,
    ] {
        assert_eq!(said.matches(part).count(), 1, "{part}: {said}");
    }
}

/// The launcher has the whole answer, of which the tool has read only a part.
#[tokio::test]
async fn an_interrupt_before_the_tool_read_its_answer_names_the_call() {
    let calls = [("PUT", LARGE)];
    let (serve, _cli, mut command) = prepare(Broker::default(), &calls).await;
    let mut launcher = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = launcher.stdout.take().unwrap();
    // The rest is more than fits in the pipes, so the launch cannot end by itself.
    within_hang("the answer", stdout.read_exact(&mut [0]))
        .await
        .unwrap();
    let pid = Pid::from_raw(launcher.id().unwrap().try_into().unwrap()).unwrap();
    kill_process(pid, Signal::TERM).unwrap();
    let output = within_hang("the end", launcher.wait_with_output()).await;
    serve.abort();
    let said = String::from_utf8(output.unwrap().stderr).unwrap();
    assert!(said.contains("launch terminated"), "{said}");
    let named = format!("PUT {LARGE} (answered 200)");
    assert!(said.contains(&named), "{said}");
    assert!(said.contains(CHECK), "{said}");
}

#[tokio::test]
async fn a_refusal_has_the_reason_of_the_broker_and_what_was_done_before() {
    let limited = "/v1/evaluation/1";
    for (method, is_change) in [("PUT", true), ("GET", false)] {
        let created = Arc::new(AtomicUsize::new(0));
        let broker = Broker {
            limited,
            created: created.clone(),
            ..Broker::default()
        };
        let calls = [(method, "/v1/jobs?token=query-secret"), ("GET", limited)];
        let (output, said) = launch(broker, &calls).await;
        assert_eq!(output.status.code(), Some(1), "{said}");
        // The tool did not ask again.
        assert_eq!(created.load(Ordering::Relaxed), 2, "{said}");
        // The control character of the reason does not reach the terminal.
        let reason = LIMIT.replace('\u{1b}', "?");
        assert_eq!(said.matches(&reason).count(), 1, "{said}");
        let done = said.matches("PUT /v1/jobs (answered 200)").count();
        assert_eq!(done, usize::from(is_change), "{said}");
        assert_eq!(said.contains(CHECK), is_change, "{said}");
        assert!(!said.contains("secret"), "{said}");
    }
}

/// Nothing was refused: the tool itself fails, as on a deployment that did not succeed.
#[tokio::test]
async fn a_tool_that_fails_after_a_change_has_it_named() {
    let calls = [("PUT", "/v1/jobs"), ("GET", MISSING)];
    let (output, said) = launch(Broker::default(), &calls).await;
    assert_eq!(output.status.code(), Some(1), "{said}");
    assert!(said.contains("tool failed"), "{said}");
    assert!(said.contains("PUT /v1/jobs (answered 200)"), "{said}");
    assert!(said.contains(CHECK), "{said}");
}

#[tokio::test]
async fn each_call_that_waits_for_the_owner_is_said_once_and_never_on_stdout() {
    let broker = Broker {
        asks: &["/v1/jobs", "/v1/allocations"],
        ..Broker::default()
    };
    // The one in the middle is approved at once, as by a rule.
    let calls = [
        ("PUT", "/v1/jobs?token=query-secret"),
        ("GET", "/v1/evaluations"),
        ("GET", "/v1/allocations"),
    ];
    let (output, said) = launch(broker, &calls).await;
    assert!(output.status.success(), "{said}");
    assert_eq!(output.stdout, b"[][][]");
    assert_eq!(said.matches(WAITS).count(), 2, "{said}");
    for call in ["PUT /v1/jobs", "GET /v1/allocations"] {
        let line = format!("warden: {call} {WAITS}, for up to 30 minutes.");
        assert_eq!(said.matches(&line).count(), 1, "{said}");
    }
    assert!(!said.contains("secret"), "{said}");
    // A launch that succeeds has nothing to check.
    assert!(!said.contains(CHECK), "{said}");
}

#[tokio::test]
async fn an_answer_that_lacks_a_description_is_said_once() {
    let calls = [
        ("GET", "/v1/jobs"),
        ("GET", DEPLOYMENT),
        ("GET", DEPLOYMENT),
    ];
    let (output, said) = launch(Broker::default(), &calls).await;
    assert!(output.status.success(), "{said}");
    let note = format!("the answer to GET {DEPLOYMENT} lacks what warden withholds");
    assert_eq!(said.matches(&note).count(), 1, "{said}");
    assert_eq!(said.lines().count(), 1, "{said}");
}
