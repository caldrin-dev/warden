//! The tool of a launch stops waiting for its call: real launcher, sandboxed tool and broker.

use std::{
    collections::HashMap,
    convert::Infallible,
    path::Path,
    process::{Output, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use http_body_util::{BodyExt as _, Full};
use hyper::{Request, Response, body::Bytes, body::Incoming};
use rustix::process::{Pid, Signal, kill_process, kill_process_group, test_kill_process};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader, Lines},
    net::TcpStream,
    process::{Child, ChildStdout, Command},
    sync::Notify,
    time::timeout,
};
use tokio_rustls::client::TlsStream;
use warden_broker::testkit::{
    CapturingNotifier, HttpsUpstream, TestBroker,
    github_app::RSA2048_PKCS8,
    upstream::Gate,
    upstream::Scripted,
    wait::{until, within_hang},
};
use warden_broker_proto::Window;
use zeroize::Zeroizing;

use super::{HANG, SignedCli, profile, stream::connect, stream::serve};
use crate::common::all_at_once;

const JOBS: &str = "/v1/jobs?namespace=build&region=west";
const JOB: &str = "/v1/job/demo";
const FORCE: &str = "/v1/job/demo/periodic/force?namespace=build&region=west";
const EXEC: &str = "/v1/client/allocation/11111111-1111-4111-8111-111111111111/exec?namespace=build&region=west&task=app&tty=false&command=%5B%22pwd%22%5D";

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
    broker: Arc<TestBroker>,
    /// The agent of the launcher, which no other launcher has.
    agent: String,
    /// The origin of the scheduler.
    scheduler: String,
    hold: Mutex<Option<Arc<Hold>>>,
    /// The route that the broker does not have.
    missing: Mutex<Option<&'static str>>,
    /// Each call of the launcher with its answer.
    calls: Mutex<Vec<(String, Value)>>,
}

impl Front {
    async fn handle(self: Arc<Self>, req: Request<Incoming>) -> Response<Full<Bytes>> {
        let (parts, body) = req.into_parts();
        let route = parts.uri.path().replace("/v1/launch/", "");
        let body = body.collect().await.unwrap().to_bytes();
        let hold = self.held(&route);
        if let Some(hold) = hold.as_ref().filter(|hold| !hold.answered) {
            hold.reached.notify_one();
            hold.release.notified().await;
        }
        let missing = *self.missing.lock().unwrap();
        let (status, body) = if missing == Some(route.as_str()) {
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

    fn held(&self, route: &str) -> Option<Arc<Hold>> {
        let mut hold = self.hold.lock().unwrap();
        hold.take_if(|hold| hold.route == route)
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

    /// What ended requests of this launcher, as the audit log has it.
    async fn ended(&self) -> Vec<Value> {
        let mut made = self.broker.audit_events("request_created").await;
        made.retain(|made| made["agent"] == *self.agent);
        let mut ended = self.broker.audit_events("request_ended").await;
        ended.retain(|ended| made.iter().any(|made| made["id"] == ended["id"]));
        ended
    }

    /// What became of the calls of this launcher, as the audit log has it.
    async fn outcomes(&self) -> Vec<Value> {
        let mut calls = self.broker.audit_events("proxy_operation").await;
        calls.retain(|call| call["principal"]["agent"] == *self.agent);
        calls.iter().map(|call| call["outcome"].clone()).collect()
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

/// The broker of a test, for all its launches.
async fn started() -> Arc<TestBroker> {
    let broker = TestBroker::new().await;
    broker.clock.follow_system();
    Arc::new(broker)
}

/// Run `check` on each of `cases`, all at once on one broker.
async fn on_one_broker<C, F>(
    cases: impl IntoIterator<Item = C>,
    check: impl Fn(Arc<TestBroker>, C) -> F,
) where
    F: Future<Output = ()> + Send + 'static,
{
    let broker = started().await;
    all_at_once(cases, |case| check(broker.clone(), case)).await;
}

impl Fixture {
    /// Start one of a new agent of `broker`, with a scheduler of its own, whose tool behaves as
    /// `mode` says, with a hold on `route` from the start.
    async fn start(
        broker: &Arc<TestBroker>,
        mode: &str,
        is_old: bool,
        route: Option<&'static str>,
    ) -> (Self, Arc<Hold>) {
        static STARTED: AtomicUsize = AtomicUsize::new(0);
        let number = STARTED.fetch_add(1, Ordering::Relaxed);
        let (agent, target) = (format!("launcher-{number}"), format!("cluster-{number}"));
        let upstream = HttpsUpstream::start().await;
        let key = broker
            .enroll_nomad_launcher_as(&agent, &target, nomad(&upstream))
            .await;
        let audience = broker.state().audience.to_string();
        let front = Arc::new(Front {
            broker: broker.clone(),
            agent: agent.clone(),
            scheduler: upstream.origin(),
            hold: Mutex::default(),
            missing: Mutex::new(is_old.then_some("abandon")),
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
        let config = config
            .replace("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", &audience)
            .replace("'build-agent'", &format!("'{agent}'"));
        std::fs::write(cli.config_path(), config).unwrap();
        let launches = cli.config_path().with_file_name("launch.toml");
        let text = std::fs::read_to_string(&launches).unwrap();
        let text = text.replace("'cluster'", &format!("'{target}'"));
        std::fs::write(launches, text).unwrap();
        let mut child = launcher(&cli, &checkout, mode);
        let mut said = BufReader::new(child.stdout.take().unwrap()).lines();
        let pid = heard(&mut said, "asked by ").await;
        let tool = Pid::from_raw(pid.parse().unwrap()).unwrap();
        let fixture = Self {
            front,
            upstream,
            launcher: child,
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
        let Front { broker, agent, .. } = &*self.front;
        CapturingNotifier::token(&broker.capture.next_of(agent).await)
    }

    async fn approve(&self, token: &str) {
        let done = self.front.broker.approve(token, Window::M15).await;
        assert!(done.status.is_success(), "{}", done.body);
    }

    /// Approve the call and wait until the scheduler has it. It answers once the gate opens,
    /// unless the answer `is_lost`.
    async fn send(&self, is_lost: bool) -> Gate {
        let token = self.token().await;
        let answer = Gate::new();
        script(&self.upstream, Some(&answer), is_lost);
        self.approve(&token).await;
        until("the call", || self.upstream.received().iter().any(is_call)).await;
        answer
    }

    /// What ended the request, once something did.
    async fn cause(&self) -> Value {
        within_hang("the end of the request", async {
            loop {
                if let Some(ended) = self.front.ended().await.first() {
                    return ended["by"].clone();
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
    }

    /// Wait for the end of the tool, which its launcher sees only later.
    async fn tool_ended(&self) {
        until("the end of the tool", || {
            test_kill_process(self.tool).is_err()
        })
        .await;
    }

    /// Wait for the end of the launcher, whose tool can end if it still runs.
    async fn finish(self) -> (Arc<Front>, HttpsUpstream, Output) {
        // A tool that left has perhaps ended already.
        let _ = kill_process(self.tool, Signal::USR2);
        self.ended().await
    }

    /// Wait for the end of the launcher.
    async fn ended(self) -> (Arc<Front>, HttpsUpstream, Output) {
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

fn launcher(cli: &SignedCli, checkout: &Path, mode: &str) -> Child {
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
    let mut connection = ask(mode).await;
    if mode == "half-fixture" {
        // The end of the TLS stream, and of the TCP stream under it.
        connection.shutdown().await.unwrap();
    }
    println!("\nasked by {}", std::process::id());
    if matches!(mode, "refused-fixture" | "job-fixture") {
        // The command fails once it has the answer, so that the launch says what to check.
        let mut answer = String::new();
        BufReader::new(connection)
            .read_line(&mut answer)
            .await
            .unwrap();
        println!("\n{}", answer.trim_end());
        std::process::exit(7);
    }
    if mode == "half-fixture" {
        let mut answer = String::new();
        connection.read_to_string(&mut answer).await.unwrap();
        println!("\n{}", answer.lines().next().unwrap());
        return;
    }
    leave.recv().await;
    // Another call, which keeps the launch going after the first one was left and answered.
    let second = if mode.starts_with("two-") {
        let second = ask(mode).await;
        leave.recv().await;
        Some(second)
    } else {
        None
    };
    let code = match mode {
        "exit-fixture" => Some(7),
        "done-fixture" => Some(0),
        _ => None,
    };
    if let Some(code) = code {
        println!("\nleft");
        drop(connection);
        std::process::exit(code);
    }
    drop(connection);
    println!("\nleft");
    if mode == "again-fixture" || second.is_some() {
        let mut answer = String::new();
        // The launcher can close the connection without the end of the TLS stream.
        let _ = ask(mode).await.read_to_string(&mut answer).await;
        println!("\nagain {}", answer.lines().next().unwrap());
    }
    end.recv().await;
    match mode {
        "two-fail-fixture" => std::process::exit(7),
        "two-stay-fixture" => {
            println!("\nmore");
            std::future::pending::<()>().await;
        }
        _ => {}
    }
}

/// Connect to the launcher and make the call of `mode`.
async fn ask(mode: &str) -> TlsStream<TcpStream> {
    let (mut connection, address) = connect(false).await;
    let (path, upgrade) = if mode == "exec-fixture" {
        let upgrade = "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
                       Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
        (EXEC, upgrade)
    } else if mode == "job-fixture" {
        (JOB, "")
    } else {
        (JOBS, "")
    };
    // Every call but this one only reads.
    let (method, path, length) = if mode == "refused-fixture" {
        ("POST", FORCE, "Content-Length: 0\r\n")
    } else {
        ("GET", path, "")
    };
    let call = format!(
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nAccept: */*\r\n{length}{upgrade}\r\n"
    );
    connection.write_all(call.as_bytes()).await.unwrap();
    connection.flush().await.unwrap();
    connection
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

#[tokio::test(flavor = "multi_thread")]
async fn a_tool_that_leaves_ends_its_request() {
    if let Some(mode) = std::env::args().find(|arg| arg.ends_with("-fixture")) {
        tool(&mode).await;
        return;
    }
    // The one that opens an exec stays too.
    on_one_broker(
        ["stay-fixture", "exec-fixture", "exit-fixture"],
        |broker, mode| async move {
            let (mut f, _) = Fixture::start(&broker, mode, false, None).await;
            f.token().await;
            f.leave().await;
            // While the tool that stays still runs.
            assert_eq!(f.cause().await, "caller timeout", "{mode}");
            if mode != "exit-fixture" {
                test_kill_process(f.tool).unwrap();
            }
            let (front, upstream, output) = f.finish().await;
            assert_abandoned(&front, &upstream, &output, "cancelled");
            let said = String::from_utf8_lossy(&output.stderr);
            assert_eq!(said.contains("exit status: 7"), mode == "exit-fixture");
        },
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tool_that_leaves_while_its_request_is_made_leaves_none_waiting() {
    on_one_broker(
        ["stay-fixture", "exit-fixture"],
        |broker, mode| async move {
            let (mut f, create) = Fixture::start(&broker, mode, false, Some("create")).await;
            within_hang("the creation", create.reached.notified()).await;
            f.leave().await;
            if mode == "exit-fixture" {
                f.tool_ended().await;
            }
            create.release.notify_one();
            assert_eq!(f.cause().await, "caller timeout", "{mode}");
            let (front, upstream, output) = f.finish().await;
            assert_abandoned(&front, &upstream, &output, "cancelled");
        },
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_that_cannot_be_made_after_the_tool_left_ends_the_launch() {
    on_one_broker(
        ["stay-fixture", "exit-fixture"],
        |broker, mode| async move {
            let (mut f, create) = Fixture::start(&broker, mode, false, Some("create")).await;
            within_hang("the creation", create.reached.notified()).await;
            f.leave().await;
            *f.front.missing.lock().unwrap() = Some("create");
            create.release.notify_one();
            let (front, upstream, output) = f.finish().await;
            let said = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "{said}");
            assert!(said.contains("404"), "{said}");
            assert_eq!(front.answers("close").len(), 1, "{said}");
            assert_eq!(front.answers("use"), [] as [Value; 0]);
            assert!(upstream.received().is_empty());
        },
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_approval_that_meets_a_tool_that_leaves_sends_nothing() {
    // The approval comes before the launcher asks for it, is on its way to the launcher, or
    // comes while the launcher tells the broker that the tool left.
    on_one_broker(
        [("status", false), ("status", true), ("abandon", false)],
        |broker, (route, answered)| async move {
            let (mut f, _) = Fixture::start(&broker, "stay-fixture", false, None).await;
            let token = f.token().await;
            let approved_first = route == "status";
            let hold = if approved_first && answered {
                // No look of the launcher may meet the approval before the hold is there, or it
                // sends the call. So it waits in the one before.
                let before = f.front.hold(route, true);
                within_hang(route, before.reached.notified()).await;
                f.approve(&token).await;
                let hold = f.front.hold(route, answered);
                before.release.notify_one();
                hold
            } else {
                f.front.hold(route, answered)
            };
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
            until("the end of the call", || {
                !front.answers("abandon").is_empty()
            })
            .await;
            let (front, upstream, output) = f.finish().await;
            assert_abandoned(&front, &upstream, &output, "revoked");
        },
    )
    .await;
}

/// Else its agent reads a timeout and has the same change made twice.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_that_was_sent_and_left_ends_the_launch_with_its_outcome() {
    // A tool can fail, end well, or stay and make its call again.
    on_one_broker(
        [
            ("exit-fixture", false, "answered 200"),
            ("done-fixture", false, "answered 200"),
            ("exit-fixture", true, "outcome is unknown"),
            ("again-fixture", false, "answered 200"),
        ],
        |broker, (mode, is_lost, outcome)| async move {
            let (mut f, _) = Fixture::start(&broker, mode, false, None).await;
            let answer = f.send(is_lost).await;
            f.leave().await;
            let mut stderr = BufReader::new(f.launcher.stderr.take().unwrap());
            let mut said = String::new();
            let waits = "has no answer yet";
            if mode == "again-fixture" {
                assert_eq!(heard(&mut f.said, "again ").await, "HTTP/1.1 403 Forbidden");
            } else {
                within_hang("the notice", async {
                    while !said.contains(waits) {
                        assert_ne!(stderr.read_line(&mut said).await.unwrap(), 0, "{said}");
                    }
                })
                .await;
            }
            answer.open();
            within_hang("the end", stderr.read_to_string(&mut said))
                .await
                .unwrap();
            // Also when the tool still runs.
            let (front, upstream, output) = f.ended().await;
            assert!(!output.status.success(), "{mode}: {said}");
            assert!(said.contains(outcome), "{mode}: {said}");
            assert!(said.contains("was sent"), "{mode}: {said}");
            let notices = usize::from(mode != "again-fixture");
            assert_eq!(said.matches(waits).count(), notices, "{mode}: {said}");
            assert_eq!(front.answers("create").len(), 1, "{mode}: {said}");
            assert_eq!(front.answers("abandon"), [] as [Value; 0]);
            assert_eq!(upstream.received().iter().filter(|r| is_call(r)).count(), 1);
            let outcomes = front.outcomes().await;
            let is_completed = outcomes.iter().any(|outcome| outcome == "completed");
            assert_eq!(is_completed, !is_lost, "{outcomes:?}");
        },
    )
    .await;
}

/// What ends a launch whose tool left a call that was sent and waits for another one.
#[derive(Debug, Clone, Copy)]
enum End {
    Signal(Signal),
    /// The broker does not take the other call.
    BrokerGone,
    /// Nobody reads what the tool prints any more.
    OutputClosed,
    ToolExit,
}

/// An agent that reads only why the launch ended has the same change made twice.
#[tokio::test(flavor = "multi_thread")]
async fn whatever_ends_a_launch_it_says_that_a_call_was_sent_and_left() {
    on_one_broker(
        [
            ("two-stay-fixture", End::Signal(Signal::INT), "interrupted"),
            ("two-stay-fixture", End::Signal(Signal::TERM), "terminated"),
            ("two-stay-fixture", End::BrokerGone, "404"),
            ("two-stay-fixture", End::OutputClosed, "Broken pipe"),
            ("two-done-fixture", End::ToolExit, "tool ended"),
            ("two-fail-fixture", End::ToolExit, "exit status: 7"),
        ],
        |broker, (mode, end, reason)| async move {
            let (mut f, _) = Fixture::start(&broker, mode, false, None).await;
            let answer = f.send(false).await;
            let second = f.front.hold("create", false);
            kill_process(f.tool, Signal::USR1).unwrap();
            within_hang("the second call", second.reached.notified()).await;
            f.leave().await;
            // The launcher has noticed that the tool left once it refuses a third call.
            assert_eq!(heard(&mut f.said, "again ").await, "HTTP/1.1 403 Forbidden");
            answer.open();
            until("the answer", || !f.front.answers("use").is_empty()).await;

            let Fixture {
                front,
                upstream,
                launcher,
                said,
                tool,
                _cli,
            } = f;
            let mut stdout = Some(said);
            match end {
                End::Signal(signal) => {
                    let group = launcher.id().unwrap().try_into().unwrap();
                    kill_process_group(Pid::from_raw(group).unwrap(), signal).unwrap();
                }
                End::BrokerGone => {
                    *front.missing.lock().unwrap() = Some("create");
                    second.release.notify_one();
                }
                End::OutputClosed => {
                    stdout = None;
                    kill_process(tool, Signal::USR2).unwrap();
                }
                End::ToolExit => {
                    kill_process(tool, Signal::USR2).unwrap();
                    second.release.notify_one();
                }
            }
            let output = within_hang("the end", launcher.wait_with_output()).await;
            let output = output.unwrap();
            drop(stdout);
            let said = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "{end:?}: {said}");
            assert!(said.contains("was sent"), "{end:?}: {said}");
            assert!(said.contains(reason), "{end:?}: {said}");
            assert_eq!(front.answers("use").len(), 1, "{end:?}: {said}");
            assert_eq!(upstream.received().iter().filter(|r| is_call(r)).count(), 1);
        },
    )
    .await;
}

fn is_call(received: &warden_broker::testkit::Received) -> bool {
    received.path_and_query == JOBS
}

/// Have the scheduler answer a login, and the call once `gate` opens, unless the answer `is_lost`.
fn script(upstream: &HttpsUpstream, gate: Option<&Gate>, is_lost: bool) {
    login(upstream);
    let mut answer = Scripted::with_body(200, "[]").header("x-nomad-index", "42");
    if let Some(gate) = gate {
        answer = answer.held_by(gate);
    }
    if is_lost {
        answer = answer.cut();
    }
    upstream.script_route(JOBS, answer);
}

fn login(upstream: &HttpsUpstream) {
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
}

/// warden-l2gl: only a confirmed answer clears the dispatch warning.
#[tokio::test(flavor = "multi_thread")]
async fn a_withheld_job_needs_confirmation_to_rule_out_an_unknown_outcome() {
    on_one_broker([false, true], |broker, missing_status| async move {
        let (f, _) = Fixture::start(&broker, "job-fixture", false, None).await;
        let token = f.token().await;
        login(&f.upstream);
        let job = json!({"ID":"demo","Periodic":{"Enabled":true}});
        f.upstream
            .script_route(JOB, Scripted::with_body(200, job.to_string()));
        let hold = f.front.hold("use", true);
        f.approve(&token).await;
        within_hang("the withheld job", hold.reached.notified()).await;
        if missing_status {
            *f.front.missing.lock().unwrap() = Some("status");
        }
        hold.release.notify_one();
        let (_, _, output) = f.ended().await;
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{said}");
        assert!(said.contains("withheld"), "{said}");
        assert_eq!(said.contains("outcome uncertain"), missing_status, "{said}");
        assert!(!said.contains("was not sent"), "{said}");
    })
    .await;
}

/// The broker knows that nothing was sent, so the launch asks for no check.
#[tokio::test]
async fn a_call_that_was_never_sent_leaves_nothing_to_check() {
    let (f, _) = Fixture::start(&started().await, "refused-fixture", false, None).await;
    let token = f.token().await;
    f.upstream
        .script_route("/v1/acl/login", Scripted::with_body(403, "denied"));
    f.approve(&token).await;
    let (_, upstream, output) = f.ended().await;
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{said}");
    assert!(said.contains("Not sent:"), "{said}");
    assert!(!said.contains("may have changed something"), "{said}");
    assert!(!said.contains("outcome is unknown"), "{said}");
    let received = upstream.received();
    assert!(received.iter().all(|call| call.path_and_query != FORCE));
}

/// The end of its stream is not the end of the tool.
#[tokio::test]
async fn a_tool_that_only_closed_its_sending_side_gets_its_answer() {
    let (mut f, _) = Fixture::start(&started().await, "half-fixture", false, None).await;
    let token = f.token().await;
    // Asked again with the tool's side closed.
    let status = f.front.hold("status", false);
    within_hang("a poll", status.reached.notified()).await;
    status.release.notify_one();
    script(&f.upstream, None, false);
    f.approve(&token).await;
    assert_eq!(heard(&mut f.said, "HTTP/1.1 ").await, "200 OK");
    let (front, _, output) = f.finish().await;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(front.answers("abandon"), [] as [Value; 0]);
}

/// A terminal signals the launcher's process group, which the tool is not in.
#[tokio::test(flavor = "multi_thread")]
async fn an_interrupted_launch_ends_its_request_as_a_launch() {
    // Also when the tool is killed right after.
    on_one_broker(
        [
            (Signal::INT, false, "interrupted"),
            (Signal::INT, true, "interrupted"),
            (Signal::TERM, false, "terminated"),
        ],
        |broker, (signal, is_tool_killed, how)| async move {
            let (f, _) = Fixture::start(&broker, "stay-fixture", false, None).await;
            f.token().await;
            let launcher = f.launcher.id().unwrap().try_into().unwrap();
            kill_process_group(Pid::from_raw(launcher).unwrap(), signal).unwrap();
            if is_tool_killed {
                // The launcher may have ended it already.
                let _ = kill_process(f.tool, Signal::KILL);
            }
            assert_eq!(f.cause().await, "launch closed");
            let (front, _, output) = f.finish().await;
            let said = String::from_utf8_lossy(&output.stderr);
            assert!(said.contains(how), "{said}");
            assert_eq!(front.answers("abandon"), [] as [Value; 0]);
        },
    )
    .await;
}

#[tokio::test]
async fn an_older_broker_ends_the_request_with_its_launch() {
    let (mut f, _) = Fixture::start(&started().await, "exit-fixture", true, None).await;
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
