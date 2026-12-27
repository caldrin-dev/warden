//! What the launcher tells the agent on stderr: real launcher and sandboxed curl, with a
//! scripted broker.

use std::{
    convert::Infallible,
    process::Output,
    sync::{Arc, Mutex},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use http_body_util::{BodyExt as _, Full};
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
    header::{HeaderName, HeaderValue},
};
use serde_json::{Value, json};
use warden_broker_proto::{
    launch::{self, Create, Execute, LIVE_SECS, Register},
    operation::{self, Operation},
};

use super::{HANG, now, scope, stream};

const ORIGIN: &str = "https://cluster.invalid";
const DEPLOYMENT: &str = "/v1/deployment/1";
const MISSING: &str = "/v1/evaluation/missing";
const LIMIT: &str = "too many new requests: at most 10 every 600 s\u{1b}[2J. Try again in 412 s";
const WAITS: &str = "waits for the owner's approval";
const CHECK: &str = "Check what was done before you run the command again";

/// A broker that has the owner approve each call to a path in `asks` after a few polls, refuses
/// those to `limited` and approves all others at once.
#[derive(Default)]
struct Broker {
    asks: &'static [&'static str],
    limited: &'static str,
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
            path_and_query: &request.path_and_query.parse().unwrap(),
            headers: &pairs,
            body: &STANDARD.decode(&request.body_b64).unwrap(),
        };
        STANDARD.encode(Operation::bind(&scope, request, now()).unwrap().encode())
    }

    fn answer(&mut self, route: &str, body: &[u8]) -> Response<Full<Bytes>> {
        let told = match route {
            "register" => {
                self.registration = Some(serde_json::from_slice(body).unwrap());
                json!({"origin":ORIGIN,"end_before":now() + 300})
            }
            "create" => {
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
                let (status, answer) = match path(&request) {
                    DEPLOYMENT => (200, r#"{"ID":"1","Status":"failed"}"#),
                    MISSING => (404, ""),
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

/// Launch a curl that makes `calls`, each a method and a target, one after the other.
async fn launch(broker: Broker, calls: &[(&str, &str)]) -> (Output, String) {
    let broker = Arc::new(Mutex::new(broker));
    let (serve, cli, dir) = stream::server(move |req: Request<Incoming>| {
        let broker = broker.clone();
        async move {
            let route = req.uri().path().replace("/v1/launch/", "");
            let body = req.into_body().collect().await.unwrap().to_bytes();
            Ok::<_, Infallible>(broker.lock().unwrap().answer(&route, &body))
        }
    })
    .await;
    let mut command = tokio::process::Command::from(cli.command());
    command
        .current_dir(dir)
        .kill_on_drop(true)
        .args(["launch", "--goal", "deploy", "--", "curl", "-q"]);
    for (index, (method, target)) in calls.iter().enumerate() {
        if index > 0 {
            command.arg("--next");
        }
        command.args(["-fsS", "-X", method]);
        if *method != "GET" {
            command.args(["-d", "body-secret"]);
        }
        command.arg(format!("{ORIGIN}{target}"));
    }
    let output = tokio::time::timeout(HANG, command.output());
    let output = output.await.unwrap().unwrap();
    serve.abort();
    let said = String::from_utf8(output.stderr.clone()).unwrap();
    (output, said)
}

#[tokio::test]
async fn a_refusal_has_the_reason_of_the_broker_and_what_was_done_before() {
    let limited = "/v1/evaluation/1";
    for (method, is_change) in [("PUT", true), ("GET", false)] {
        let broker = Broker {
            limited,
            ..Broker::default()
        };
        let calls = [(method, "/v1/jobs?token=query-secret"), ("GET", limited)];
        let (output, said) = launch(broker, &calls).await;
        assert_eq!(output.status.code(), Some(1), "{said}");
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
