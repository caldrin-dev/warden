//! The tool of a launch stops waiting for its call: real launcher, sandboxed tool and broker.

use std::{
    collections::HashMap,
    convert::Infallible,
    path::PathBuf,
    process::{Output, Stdio},
    sync::{Arc, Mutex},
};

use http_body_util::{BodyExt as _, Full};
use hyper::{Request, Response, body::Bytes, body::Incoming};
use rustix::process::{Pid, Signal, kill_process, kill_process_group, test_kill_process};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader, Lines},
    process::{Child, ChildStdout, Command},
    sync::Notify,
    time::timeout,
};
use warden_broker::testkit::{
    CapturingNotifier, HttpsUpstream, TestBroker, github_app::RSA2048_PKCS8, upstream::Gate,
    upstream::Scripted, wait::within_hang,
};
use warden_broker_proto::Window;
use zeroize::Zeroizing;

use super::{HANG, SignedCli, profile, stream::connect, stream::serve};

const JOBS: &str = "/v1/jobs?namespace=build&region=west";

/// Stops the first call to a route on its way to the broker or back.
struct Hold {
    route: &'static str,
    /// Whether the broker has the call already.
    answered: bool,
    reached: Notify,
    release: Notify,
}

/// The way from the launcher to the broker.
struct Front {
    broker: TestBroker,
    /// The origin of the scheduler.
    scheduler: String,
    hold: Mutex<Option<Arc<Hold>>>,
    /// Whether the broker is one without the route for a command that left.
    is_old: bool,
    /// Each call of the launcher with its answer.
    calls: Mutex<Vec<(String, Value)>>,
}

impl Front {
    async fn handle(self: Arc<Self>, req: Request<Incoming>) -> Response<Full<Bytes>> {
        let (parts, body) = req.into_parts();
        let route = parts.uri.path().replace("/v1/launch/", "");
        let body = body.collect().await.unwrap().to_bytes();
        let hold = self
            .hold
            .lock()
            .unwrap()
            .take_if(|hold| hold.route == route);
        if let Some(hold) = hold.as_ref().filter(|hold| !hold.answered) {
            hold.reached.notify_one();
            hold.release.notified().await;
        }
        let (status, body) = if self.is_old && route == "abandon" {
            (hyper::StatusCode::NOT_FOUND, String::new())
        } else {
            let answer = self
                .broker
                .api_send(Request::from_parts(parts, body.into()))
                .await;
            // The scheduler of the test has no name, which the launcher needs for its own
            // certificate and for nothing else.
            let named = answer
                .body
                .replace(&self.scheduler, "https://cluster.invalid");
            (answer.status, named)
        };
        let told = serde_json::from_str(&body).unwrap_or_default();
        self.calls.lock().unwrap().push((route, told));
        if let Some(hold) = hold.filter(|hold| hold.answered) {
            hold.reached.notify_one();
            hold.release.notified().await;
        }
        let mut response = Response::new(Full::new(body.into()));
        *response.status_mut() = status;
        response
    }

    /// Hold the next call to `route`.
    fn hold(&self, route: &'static str, answered: bool) -> Arc<Hold> {
        let hold = Arc::new(Hold {
            route,
            answered,
            reached: Notify::new(),
            release: Notify::new(),
        });
        *self.hold.lock().unwrap() = Some(hold.clone());
        hold
    }

    /// The answers of the broker to the calls to `route`.
    fn answers(&self, route: &str) -> Vec<Value> {
        let calls = self.calls.lock().unwrap();
        let to_route = calls.iter().filter(|(called, _)| called == route);
        to_route.map(|(_, answer)| answer.clone()).collect()
    }
}

/// A launch whose tool made a call and waits for its answer.
struct Fixture {
    front: Arc<Front>,
    upstream: HttpsUpstream,
    launcher: Child,
    said: Lines<BufReader<ChildStdout>>,
    tool: Pid,
    _cli: SignedCli,
}

impl Fixture {
    /// Start one whose tool behaves as `mode` says, with a hold on `route` from the start.
    async fn start(mode: &str, is_old: bool, route: Option<&'static str>) -> (Self, Arc<Hold>) {
        let upstream = HttpsUpstream::start().await;
        let broker = TestBroker::new().await;
        broker.clock.follow_system();
        let key = broker.enroll_nomad_launcher(nomad(&upstream)).await;
        let audience = broker.state().audience.to_string();
        let front = Arc::new(Front {
            broker,
            scheduler: upstream.origin(),
            hold: Mutex::default(),
            is_old,
            calls: Mutex::default(),
        });
        let hold = front.hold(route.unwrap_or("none"), false);
        let shared = front.clone();
        let (_, origin, ca) = serve(move |req| {
            let front = shared.clone();
            async move { Ok::<_, Infallible>(front.handle(req).await) }
        })
        .await;
        let cli = SignedCli::new(&key);
        let checkout = profile(&cli, &origin, ca.as_bytes());
        let config = std::fs::read_to_string(cli.config_path()).unwrap();
        let config = config.replace("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", &audience);
        std::fs::write(cli.config_path(), config).unwrap();
        let mut launcher = launcher(&cli, &checkout, mode);
        let mut said = BufReader::new(launcher.stdout.take().unwrap()).lines();
        let pid = heard(&mut said, "asked by ").await;
        let tool = Pid::from_raw(pid.parse().unwrap()).unwrap();
        let fixture = Self {
            front,
            upstream,
            launcher,
            said,
            tool,
            _cli: cli,
        };
        (fixture, hold)
    }

    /// Have the tool leave as its mode says, and wait until it has.
    async fn leave(&mut self) {
        kill_process(self.tool, Signal::USR1).unwrap();
        heard(&mut self.said, "left").await;
    }

    async fn token(&self) -> String {
        CapturingNotifier::token(&self.front.broker.capture.next().await)
    }

    async fn approve(&self, token: &str) {
        let done = self.front.broker.approve(token, Window::M15).await;
        assert!(done.status.is_success(), "{}", done.body);
    }

    /// What ended the request, once something did.
    async fn cause(&self) -> Value {
        let ended = self
            .front
            .broker
            .wait_for_audit_kind("request_ended", 1)
            .await;
        ended[0]["by"].clone()
    }

    /// Wait for the end of the launcher, whose tool can end if it still runs.
    async fn finish(self) -> (Arc<Front>, HttpsUpstream, Output) {
        // A tool that left has perhaps ended already.
        let _ = kill_process(self.tool, Signal::USR2);
        let output = timeout(HANG, self.launcher.wait_with_output());
        (self.front, self.upstream, output.await.unwrap().unwrap())
    }
}

/// The scheduler at `upstream`, as the broker's policy has it.
fn nomad(upstream: &HttpsUpstream) -> HashMap<String, Zeroizing<String>> {
    let cert = rcgen::generate_simple_self_signed(vec!["broker.example".to_owned()]).unwrap();
    let identity = format!("{}{}", cert.cert.pem(), cert.signing_key.serialize_pem());
    [
        ("origin", upstream.origin()),
        ("ca_pem", upstream.ca_pem().to_owned()),
        ("identity_pem", identity),
        ("auth_method", "native".to_owned()),
        ("audience", "scheduler".to_owned()),
        (
            "jwt_key",
            String::from_utf8(RSA2048_PKCS8.to_vec()).unwrap(),
        ),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), Zeroizing::new(value)))
    .collect()
}

fn launcher(cli: &SignedCli, checkout: &PathBuf, mode: &str) -> Child {
    let tools = cli.config_path().with_file_name("launch.toml");
    let this = std::env::current_exe().unwrap().canonicalize().unwrap();
    let enrolled = std::fs::read_to_string(&tools).unwrap();
    std::fs::write(tools, format!("{enrolled}tool = '{}'\n", this.display())).unwrap();
    Command::from(cli.command())
        .current_dir(checkout)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        // As a shell starts a command, so that a signal can reach what a terminal's does.
        .process_group(0)
        .args(["launch", "--goal", "list jobs", "--", "tool"])
        .args(["a_tool_that_leaves_ends_its_request", "--nocapture", mode])
        .spawn()
        .unwrap()
}

/// What follows `mark` in the next line of the tool that has it.
async fn heard(said: &mut Lines<BufReader<ChildStdout>>, mark: &str) -> String {
    within_hang(mark, async {
        loop {
            let line = said.next_line().await.unwrap().expect("the tool ended");
            if let Some((_, rest)) = line.split_once(mark) {
                return rest.to_owned();
            }
        }
    })
    .await
}

/// The tool. It makes one call, says so, and then does as `mode` says.
async fn tool(mode: &str) {
    use tokio::signal::unix::{SignalKind, signal};
    let mut leave = signal(SignalKind::user_defined1()).unwrap();
    let mut end = signal(SignalKind::user_defined2()).unwrap();
    let (mut connection, address) = connect(false).await;
    let call = format!("GET {JOBS} HTTP/1.1\r\nHost: {address}\r\nAccept: */*\r\n\r\n");
    connection.write_all(call.as_bytes()).await.unwrap();
    connection.flush().await.unwrap();
    if mode == "half-fixture" {
        // The end of the TLS stream, and of the TCP stream under it.
        connection.shutdown().await.unwrap();
    }
    println!("\nasked by {}", std::process::id());
    if mode == "half-fixture" {
        let mut answer = String::new();
        connection.read_to_string(&mut answer).await.unwrap();
        println!("\n{}", answer.lines().next().unwrap());
        return;
    }
    leave.recv().await;
    if mode == "exit-fixture" {
        println!("\nleft");
        drop(connection);
        std::process::exit(7);
    }
    drop(connection);
    println!("\nleft");
    end.recv().await;
}

/// Nothing was sent, and the broker ended the call as `status` because its command left.
fn assert_abandoned(front: &Front, upstream: &HttpsUpstream, output: &Output, status: &str) {
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{said}");
    assert!(said.contains("stopped waiting"), "{said}");
    assert!(!said.contains("did not confirm"), "{said}");
    let answers = front.answers("abandon");
    assert_eq!(answers.len(), 1, "{said}");
    assert_eq!(answers[0]["status"], status);
    assert_eq!(answers[0]["ended"]["by"], "caller timeout");
    assert_eq!(front.answers("use"), [] as [Value; 0]);
    assert!(upstream.received().is_empty());
}

#[tokio::test]
async fn a_tool_that_leaves_ends_its_request() {
    if let Some(mode) = std::env::args().find(|arg| arg.ends_with("-fixture")) {
        tool(&mode).await;
        return;
    }
    for mode in ["stay-fixture", "exit-fixture"] {
        let (mut f, _) = Fixture::start(mode, false, None).await;
        f.token().await;
        f.leave().await;
        // While the tool that stays still runs.
        assert_eq!(f.cause().await, "caller timeout", "{mode}");
        if mode == "stay-fixture" {
            test_kill_process(f.tool).unwrap();
        }
        let (front, upstream, output) = f.finish().await;
        assert_abandoned(&front, &upstream, &output, "cancelled");
        let said = String::from_utf8_lossy(&output.stderr);
        assert_eq!(said.contains("exit status: 7"), mode == "exit-fixture");
    }
}

#[tokio::test]
async fn a_tool_that_leaves_while_its_request_is_made_leaves_none_waiting() {
    for mode in ["stay-fixture", "exit-fixture"] {
        let (mut f, create) = Fixture::start(mode, false, Some("create")).await;
        within_hang("the creation", create.reached.notified()).await;
        f.leave().await;
        if mode == "exit-fixture" {
            within_hang("the end of the tool", async {
                while test_kill_process(f.tool).is_ok() {
                    tokio::task::yield_now().await;
                }
            })
            .await;
        }
        create.release.notify_one();
        assert_eq!(f.cause().await, "caller timeout", "{mode}");
        let (front, upstream, output) = f.finish().await;
        assert_abandoned(&front, &upstream, &output, "cancelled");
    }
}

#[tokio::test]
async fn an_approval_that_meets_a_tool_that_leaves_sends_nothing() {
    // The approval comes before the launcher asks for it, is on its way to the launcher, or
    // comes while the launcher tells the broker that the tool left.
    for (route, answered) in [("status", false), ("status", true), ("abandon", false)] {
        let (mut f, _) = Fixture::start("stay-fixture", false, None).await;
        let token = f.token().await;
        let approved_first = route == "status";
        if approved_first && answered {
            f.approve(&token).await;
        }
        let hold = f.front.hold(route, answered);
        if !approved_first {
            f.leave().await;
        }
        within_hang(route, hold.reached.notified()).await;
        if !answered {
            f.approve(&token).await;
        }
        if approved_first {
            f.leave().await;
        }
        hold.release.notify_one();
        let front = f.front.clone();
        within_hang("the end of the call", async {
            while front.answers("abandon").is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await;
        let (front, upstream, output) = f.finish().await;
        assert_abandoned(&front, &upstream, &output, "revoked");
    }
}

#[tokio::test]
async fn a_call_that_was_sent_keeps_its_outcome_when_the_tool_leaves() {
    let (mut f, _) = Fixture::start("exit-fixture", false, None).await;
    let token = f.token().await;
    let answer = Gate::new();
    script(&f.upstream, Some(&answer));
    f.approve(&token).await;
    within_hang("the call", async {
        while !f.upstream.received().iter().any(is_call) {
            tokio::task::yield_now().await;
        }
    })
    .await;
    f.leave().await;
    within_hang("the end of the tool", async {
        while test_kill_process(f.tool).is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    answer.open();
    let (front, upstream, output) = f.finish().await;
    assert!(!output.status.success(), "{output:?}");
    assert_eq!(front.answers("use")[0]["status"], 200);
    assert_eq!(front.answers("abandon"), [] as [Value; 0]);
    assert_eq!(upstream.received().iter().filter(|r| is_call(r)).count(), 1);
    let finished = front.broker.audit_events("proxy_operation").await;
    let outcomes: Vec<&Value> = finished.iter().map(|event| &event["outcome"]).collect();
    assert_eq!(*outcomes.last().unwrap(), "completed", "{outcomes:?}");
}

fn is_call(received: &warden_broker::testkit::Received) -> bool {
    received.path_and_query == JOBS
}

/// Have the scheduler answer a login, and the call once `gate` opens.
fn script(upstream: &HttpsUpstream, gate: Option<&Gate>) {
    let time = |offset| {
        let at = super::now() + offset;
        jiff::Timestamp::from_second(at).unwrap().to_string()
    };
    let token = json!({
        "Type":"management","Global":false,
        "SecretID":"11111111-2222-4333-8444-555555555555",
        "CreateTime":time(0),"ExpirationTime":time(120),
    });
    upstream.script_route("/v1/acl/login", Scripted::with_body(200, token.to_string()));
    let mut answer = Scripted::with_body(200, "[]").header("x-nomad-index", "42");
    if let Some(gate) = gate {
        answer = answer.held_by(gate);
    }
    upstream.script_route(JOBS, answer);
}

/// The end of its stream is not the end of the tool.
#[tokio::test]
async fn a_tool_that_only_closed_its_sending_side_gets_its_answer() {
    let (mut f, _) = Fixture::start("half-fixture", false, None).await;
    let token = f.token().await;
    // Asked again with the tool's side closed.
    let status = f.front.hold("status", false);
    within_hang("a poll", status.reached.notified()).await;
    status.release.notify_one();
    script(&f.upstream, None);
    f.approve(&token).await;
    assert_eq!(heard(&mut f.said, "HTTP/1.1 ").await, "200 OK");
    let (front, _, output) = f.finish().await;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(front.answers("abandon"), [] as [Value; 0]);
}

/// A terminal signals the launcher's process group, which the tool is not in.
#[tokio::test]
async fn an_interrupted_launch_ends_its_request_as_a_launch() {
    // Also when the tool is killed right after.
    for is_tool_killed in [false, true] {
        let (f, _) = Fixture::start("stay-fixture", false, None).await;
        f.token().await;
        let launcher = f.launcher.id().unwrap().try_into().unwrap();
        kill_process_group(Pid::from_raw(launcher).unwrap(), Signal::INT).unwrap();
        if is_tool_killed {
            // The launcher may have ended it already.
            let _ = kill_process(f.tool, Signal::KILL);
        }
        assert_eq!(f.cause().await, "launch closed");
        let (front, _, output) = f.finish().await;
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(said.contains("interrupted"), "{said}");
        assert_eq!(front.answers("abandon"), [] as [Value; 0]);
    }
}

#[tokio::test]
async fn an_older_broker_ends_the_request_with_its_launch() {
    let (mut f, _) = Fixture::start("exit-fixture", true, None).await;
    f.token().await;
    f.leave().await;
    assert_eq!(f.cause().await, "launch closed");
    let (front, upstream, output) = f.finish().await;
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("did not confirm"), "{said}");
    assert!(said.contains("exit status: 7"), "{said}");
    assert_eq!(front.answers("use"), [] as [Value; 0]);
    assert!(upstream.received().is_empty());
}
