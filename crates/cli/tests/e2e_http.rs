//! End to end: the real `warden` binary against an in-process broker (behind a
//! stand-in for Tailscale Serve) that calls a local HTTPS upstream for it.
//! The secret lives only in the broker's backend: the CLI must never see it.

use std::fs;
use std::io::BufReader;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, Command, Output, Stdio};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tempfile::TempDir;
use warden_broker::testkit::upstream::BINARY_BODY;
use warden_broker::testkit::{CapturingNotifier, HttpsUpstream, TestBroker};
use warden_broker_proto::Window;

#[path = "e2e_http/local_failures.rs"]
mod local_failures;

const SECRET_NAME: &str = "svc";
const SECRET: &str = "s3cr3t-api-token-0123456789";

/// Everything the CLI writes lives under one short temporary root.
struct Cli {
    root: TempDir,
    key: String,
}

impl Cli {
    fn new(server: &url::Url, agent: &str, key: String) -> Self {
        let root = tempfile::Builder::new()
            .prefix("wdh")
            .tempdir_in("/tmp")
            .unwrap();
        for sub in ["config/warden", "state", "tmp"] {
            fs::create_dir_all(root.path().join(sub)).unwrap();
        }
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.path().join("config/warden/config.toml"))
            .unwrap();
        write!(f, "server = \"{server}\"\nagent = \"{agent}\"\n").unwrap();
        Self { root, key }
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_warden"));
        cmd.env("XDG_CONFIG_HOME", self.root.path().join("config"))
            .env("XDG_STATE_HOME", self.root.path().join("state"))
            .env("TMPDIR", self.root.path().join("tmp"))
            .env("WARDEN_AGENT_KEY", &self.key)
            .stdin(Stdio::null());
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command().args(args).output().unwrap()
    }

    /// Every file under the CLI's directories containing `needle`.
    fn files_containing(&self, needle: &str) -> Vec<PathBuf> {
        fn walk(dir: &Path, needle: &[u8], hits: &mut Vec<PathBuf>) {
            for entry in fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                let kind = entry.file_type().unwrap();
                if kind.is_dir() {
                    walk(&path, needle, hits);
                } else if kind.is_file() {
                    let bytes = fs::read(&path).unwrap();
                    if bytes.windows(needle.len()).any(|w| w == needle) {
                        hits.push(path);
                    }
                }
            }
        }
        let mut hits = Vec::new();
        walk(self.root.path(), needle.as_bytes(), &mut hits);
        hits
    }
}

struct Setup {
    broker: TestBroker,
    upstream: HttpsUpstream,
    cli: Cli,
}

async fn setup() -> Setup {
    let broker = TestBroker::new().await;
    let upstream = HttpsUpstream::start().await;
    broker
        .backend
        .set_api_secret(upstream.policy(SECRET_NAME), SECRET);
    let urls = broker.spawn_behind_serve().await;
    let key = broker.add_agent("e2e").await;
    let cli = Cli::new(&urls.api, "e2e", key);
    Setup {
        broker,
        upstream,
        cli,
    }
}

fn spawn_request(cli: &Cli, scope: &[&str]) -> Child {
    cli.command()
        .args(["request", "api", SECRET_NAME])
        .args(scope)
        .args(["--for", "15m", "--goal", "call the e2e api"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// Request read-only api access, approve it as the owner, return the CLI's
/// output.
async fn request_and_approve(s: &Setup) -> Output {
    request_scope_and_approve(s, &[]).await
}

/// Request api access with the extra `scope` arguments, approve it as the
/// owner, return the CLI's output.
async fn request_scope_and_approve(s: &Setup, scope: &[&str]) -> Output {
    let child = spawn_request(&s.cli, scope);
    let token = CapturingNotifier::token(&s.broker.capture.next().await);
    let approved = s.broker.approve(&token, Window::M15).await;
    assert!(approved.status.is_success(), "{}", approved.body);
    tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .unwrap()
        .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_request_api_approve_and_call() {
    let s = setup().await;
    let req = request_scope_and_approve(&s, &["--methods", "GET,POST"]).await;
    assert_eq!(req.status.code(), Some(0), "stderr: {}", text(&req.stderr));
    let granted = text(&req.stdout);
    assert!(
        granted.contains("can modify: POST") && granted.contains("methods GET, POST"),
        "{granted}"
    );
    let Some((grant, _)) = granted
        .strip_prefix("approved: grant ")
        .and_then(|r| r.split_once(" until "))
    else {
        panic!("unexpected stdout: {granted}");
    };

    let call = s
        .cli
        .run(&["http", SECRET_NAME, "GET", &s.upstream.url("/hello"), "-i"]);
    assert_eq!(
        call.status.code(),
        Some(0),
        "stderr: {}",
        text(&call.stderr)
    );
    assert_eq!(text(&call.stdout), "hello from upstream");
    let head = text(&call.stderr);
    assert!(head.starts_with("HTTP 200"), "{head}");
    assert!(head.contains("content-type: text/plain"), "{head}");

    // The broker injected the secret; the agent never held it.
    let received = s.upstream.received();
    assert_eq!(received.len(), 1);
    assert_eq!(
        received[0].headers["authorization"].to_str().unwrap(),
        format!("Bearer {SECRET}")
    );

    // A POST with a body and a header, and an echo that would carry the
    // secret back if the broker did not redact it.
    let post = s.cli.run(&[
        "http",
        SECRET_NAME,
        "POST",
        &s.upstream.url("/echo"),
        "-H",
        "X-Trace: abc:def",
        "-d",
        "payload",
    ]);
    assert_eq!(
        post.status.code(),
        Some(0),
        "stderr: {}",
        text(&post.stderr)
    );
    let echoed = text(&post.stdout);
    assert!(echoed.contains("body: payload"), "{echoed}");
    assert!(echoed.contains("[REDACTED]"), "{echoed}");
    assert_eq!(
        s.upstream.received()[1].headers["x-trace"]
            .to_str()
            .unwrap(),
        "abc:def"
    );

    let status = s.cli.run(&["status"]);
    assert_eq!(status.status.code(), Some(0));
    assert!(text(&status.stdout).contains(grant));

    // No secret, in any encoding, reached the agent's output or disk.
    let encodings = [SECRET.to_owned(), STANDARD.encode(SECRET)];
    for needle in &encodings {
        for out in [&req, &call, &post, &status] {
            assert!(!text(&out.stdout).contains(needle.as_str()));
            assert!(!text(&out.stderr).contains(needle.as_str()));
        }
        assert_eq!(s.cli.files_containing(needle), Vec::<PathBuf>::new());
    }
    assert_ne!(
        s.cli.files_containing("\"grant_id\""),
        [] as [std::path::PathBuf; 0]
    );

    let revoke = s.cli.run(&["revoke", grant]);
    assert_eq!(revoke.status.code(), Some(0), "{}", text(&revoke.stderr));
    let after = s
        .cli
        .run(&["http", SECRET_NAME, "GET", &s.upstream.url("/hello")]);
    assert_eq!(after.status.code(), Some(5));
}

/// A grant the local clock thinks is live but the broker says has expired
/// ends `warden http` like having no grant: exit 5, with what to do next, and
/// the dead record gone. Nothing is sent upstream.
#[tokio::test(flavor = "multi_thread")]
async fn e2e_http_grant_expired_on_the_broker_exits_5() {
    let s = setup().await;
    let req = request_and_approve(&s).await;
    assert_eq!(req.status.code(), Some(0), "stderr: {}", text(&req.stderr));
    let granted = text(&req.stdout);
    let Some((grant, _)) = granted
        .strip_prefix("approved: grant ")
        .and_then(|r| r.split_once(" until "))
    else {
        panic!("unexpected stdout: {granted}");
    };
    s.broker.clock.advance(3600);

    assert_ne!(s.cli.files_containing(grant), [] as [std::path::PathBuf; 0]);
    let out = s
        .cli
        .run(&["http", SECRET_NAME, "GET", &s.upstream.url("/hello")]);
    assert_eq!(out.status.code(), Some(5), "{}", text(&out.stderr));
    assert_eq!(out.stdout, [] as [u8; 0]);
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("expired")
            && stderr.contains(grant)
            && stderr.contains("warden request api"),
        "{stderr}"
    );
    assert!(!stderr.contains(SECRET), "{stderr}");
    assert_eq!(s.cli.files_containing(grant), [] as [std::path::PathBuf; 0]);
    assert!(s.upstream.received().is_empty());
}

/// A denied request says not to retry and whom to ask, and exits 2.
#[tokio::test(flavor = "multi_thread")]
async fn e2e_request_denied_says_what_to_do_next() {
    let s = setup().await;
    let child = spawn_request(&s.cli, &[]);
    let token = CapturingNotifier::token(&s.broker.capture.next().await);
    let denied = s.broker.deny(&token).await;
    assert!(denied.status.is_success(), "{}", denied.body);
    let out = tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    assert_eq!(out.stdout, [] as [u8; 0]);
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("denied")
            && stderr.contains("Do not send the same request")
            && stderr.contains("ask the owner"),
        "{stderr}"
    );
    assert!(!stderr.contains(SECRET), "{stderr}");
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_http_without_grant_exits_5() {
    let s = setup().await;
    let out = s
        .cli
        .run(&["http", SECRET_NAME, "GET", &s.upstream.url("/hello")]);
    assert_eq!(out.status.code(), Some(5));
    assert_eq!(out.stdout, [] as [u8; 0]);
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("no active api grant for svc") && stderr.contains("warden request api"),
        "{stderr}"
    );
    assert!(s.upstream.received().is_empty());
}

/// A grant still recorded on this machine but revoked on the broker (by
/// the owner, from another machine) ends `warden http` with the revoked exit
/// code and says so; nothing is sent upstream.
#[tokio::test(flavor = "multi_thread")]
async fn e2e_http_grant_revoked_on_the_broker_exits_4() {
    let s = setup().await;
    let req = request_and_approve(&s).await;
    assert_eq!(req.status.code(), Some(0), "stderr: {}", text(&req.stderr));
    let granted = text(&req.stdout);
    let Some((grant, _)) = granted
        .strip_prefix("approved: grant ")
        .and_then(|r| r.split_once(" until "))
    else {
        panic!("unexpected stdout: {granted}");
    };
    s.broker
        .state()
        .requests
        .revoke_grant(&grant.parse().unwrap(), "owner")
        .await
        .unwrap();

    // The local record is still there.
    assert_ne!(s.cli.files_containing(grant), [] as [std::path::PathBuf; 0]);
    let out = s
        .cli
        .run(&["http", SECRET_NAME, "GET", &s.upstream.url("/hello")]);
    assert_eq!(out.status.code(), Some(4), "{}", text(&out.stderr));
    assert_eq!(out.stdout, [] as [u8; 0]);
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("revoked")
            && stderr.contains(grant)
            && stderr.contains("warden request api"),
        "{stderr}"
    );
    assert!(s.upstream.received().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_http_fail_flag_exit_22() {
    let s = setup().await;
    let req = request_and_approve(&s).await;
    assert_eq!(req.status.code(), Some(0), "stderr: {}", text(&req.stderr));
    let url = s.upstream.url("/status/404");

    let plain = s.cli.run(&["http", SECRET_NAME, "GET", &url]);
    assert_eq!(plain.status.code(), Some(0));
    assert_eq!(text(&plain.stdout), "status 404");

    let failing = s.cli.run(&["http", SECRET_NAME, "GET", &url, "--fail"]);
    assert_eq!(failing.status.code(), Some(22));
    // The body is still written.
    assert_eq!(text(&failing.stdout), "status 404");
    assert!(text(&failing.stderr).contains("404"));

    let ok = s.cli.run(&[
        "http",
        SECRET_NAME,
        "GET",
        &s.upstream.url("/status/399"),
        "--fail",
    ]);
    assert_eq!(ok.status.code(), Some(0));
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_http_binary_body_is_written_raw() {
    let s = setup().await;
    let req = request_and_approve(&s).await;
    assert_eq!(req.status.code(), Some(0));
    let out = s
        .cli
        .run(&["http", SECRET_NAME, "GET", &s.upstream.url("/binary")]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, BINARY_BODY);
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_http_body_from_stdin_and_local_limits() {
    let s = setup().await;
    let req = request_scope_and_approve(&s, &["--methods", "GET,POST"]).await;
    assert_eq!(req.status.code(), Some(0));
    let url = s.upstream.url("/echo");

    let mut child = s
        .cli
        .command()
        .args(["http", SECRET_NAME, "POST", &url, "--data-file", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"from stdin")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("body: from stdin"));

    // Over 1 MiB is refused before anything is sent.
    let big = s.cli.root.path().join("big");
    fs::write(&big, vec![b'a'; 1024 * 1024 + 1]).unwrap();
    let before = s.upstream.received().len();
    let refused = s.cli.run(&[
        "http",
        SECRET_NAME,
        "POST",
        &url,
        "--data-file",
        big.to_str().unwrap(),
    ]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        text(&refused.stderr).contains("1 MiB"),
        "{}",
        text(&refused.stderr)
    );
    assert_eq!(s.upstream.received().len(), before);

    // Bad header syntax is refused locally.
    let bad = s
        .cli
        .run(&["http", SECRET_NAME, "GET", &url, "-H", ": no name"]);
    assert_ne!(bad.status.code(), Some(0));
    assert_eq!(s.upstream.received().len(), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_http_broker_refusal_prints_message_and_exits_1() {
    let s = setup().await;
    let req = request_and_approve(&s).await;
    assert_eq!(req.status.code(), Some(0));
    // The CLI itself never sends a call outside the recorded scope ...
    let local = s
        .cli
        .run(&["http", SECRET_NAME, "POST", &s.upstream.url("/hello")]);
    assert_eq!(local.status.code(), Some(5));
    assert!(s.upstream.received().is_empty());

    // ... so widen the record by hand: the broker still refuses, because it
    // enforces the scope it stored at approval.
    let dir = s.cli.root.path().join("state/warden/api-grants");
    for entry in fs::read_dir(&dir).unwrap().flatten() {
        let mut record: serde_json::Value =
            serde_json::from_slice(&fs::read(entry.path()).unwrap()).unwrap();
        record["methods"] = serde_json::json!(["GET", "POST"]);
        fs::write(entry.path(), serde_json::to_vec(&record).unwrap()).unwrap();
    }
    let out = s
        .cli
        .run(&["http", SECRET_NAME, "POST", &s.upstream.url("/hello")]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stdout, [] as [u8; 0]);
    assert!(
        text(&out.stderr).contains("broker refused"),
        "{}",
        text(&out.stderr)
    );
    assert!(s.upstream.received().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_read_only_then_write_grant() {
    let s = setup().await;
    let read = request_and_approve(&s).await;
    assert_eq!(read.status.code(), Some(0), "{}", text(&read.stderr));
    let granted = text(&read.stdout);
    assert!(
        granted.contains("read-only") && !granted.contains("can modify"),
        "{granted}"
    );

    let url = s.upstream.url("/echo");
    let denied = s.cli.run(&["http", SECRET_NAME, "POST", &url, "-d", "x"]);
    assert_eq!(denied.status.code(), Some(5));
    let hint = text(&denied.stderr);
    assert!(
        hint.contains("allows POST /echo") && hint.contains("--methods POST"),
        "{hint}"
    );
    assert!(s.upstream.received().is_empty());

    let write = request_scope_and_approve(&s, &["--methods", "POST", "--path", "/echo"]).await;
    assert_eq!(write.status.code(), Some(0), "{}", text(&write.stderr));
    let granted = text(&write.stdout);
    assert!(
        granted.contains("can modify: POST") && granted.contains("/echo"),
        "{granted}"
    );

    let post = s.cli.run(&["http", SECRET_NAME, "POST", &url, "-d", "x"]);
    assert_eq!(post.status.code(), Some(0), "{}", text(&post.stderr));
    assert!(text(&post.stdout).contains("body: x"));
    // The write grant is narrow: other paths still need the read grant.
    let elsewhere = s
        .cli
        .run(&["http", SECRET_NAME, "POST", &s.upstream.url("/other")]);
    assert_eq!(elsewhere.status.code(), Some(5));
    let get = s
        .cli
        .run(&["http", SECRET_NAME, "GET", &s.upstream.url("/hello")]);
    assert_eq!(get.status.code(), Some(0), "{}", text(&get.stderr));
}

/// The id of the only request the broker holds.
async fn only_request_id(s: &Setup) -> String {
    let history = s.broker.state().requests.history(10).await.unwrap();
    assert_eq!(history.len(), 1);
    history[0].id.to_string()
}

/// Read the CLI's stderr until the line announcing the request appears.
async fn wait_for_waiting_line(child: &mut Child) -> BufReader<ChildStderr> {
    let stderr = BufReader::new(child.stderr.take().unwrap());
    wait_for_line(stderr, "waiting for approval").await
}

/// Read `stderr` until a line containing `needle` appears and hand it back
/// for the rest. The reads block, so they run off the async runtime, which
/// keeps serving the in-process broker meanwhile.
async fn wait_for_line(
    mut stderr: BufReader<ChildStderr>,
    needle: &'static str,
) -> BufReader<ChildStderr> {
    tokio::task::spawn_blocking(move || {
        use std::io::BufRead as _;
        let mut line = String::new();
        while !line.contains(needle) {
            line.clear();
            assert_ne!(stderr.read_line(&mut line).unwrap(), 0, "CLI exited early");
        }
        stderr
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_request_cancel() {
    use std::io::Read as _;

    let s = setup().await;

    // `warden request cancel <id>` from another terminal ends the waiting one.
    let mut child = spawn_request(&s.cli, &[]);
    let token = CapturingNotifier::token(&s.broker.capture.next().await);
    let mut stderr = wait_for_waiting_line(&mut child).await;
    let id = only_request_id(&s).await;
    let cancel = s.cli.run(&["request", "cancel", &id]);
    assert_eq!(cancel.status.code(), Some(0), "{}", text(&cancel.stderr));
    assert_eq!(text(&cancel.stdout), format!("cancelled: request {id}\n"));
    let out = tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out.status.code(), Some(6), "{}", text(&out.stderr));
    let mut rest = String::new();
    stderr.read_to_string(&mut rest).unwrap();
    assert!(rest.contains("request cancelled"), "{rest}");
    // A second cancel is refused; the approval link is dead.
    let again = s.cli.run(&["request", "cancel", &id]);
    assert_eq!(again.status.code(), Some(1));
    assert!(text(&again.stderr).contains("already decided"));
    let page = s.broker.get(&format!("/approve/{token}")).await;
    assert!(
        page.body.contains("Cancelled by the agent."),
        "{}",
        page.body
    );

    // Ctrl-C while waiting cancels the pending request and exits 130.
    let mut child = spawn_request(&s.cli, &["--path", "/echo"]);
    let token = CapturingNotifier::token(&s.broker.capture.next().await);
    let mut stderr = wait_for_waiting_line(&mut child).await;
    rustix::process::kill_process(
        rustix::process::Pid::from_child(&child),
        rustix::process::Signal::INT,
    )
    .unwrap();
    let out = tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out.status.code(), Some(130));
    let mut rest = String::new();
    stderr.read_to_string(&mut rest).unwrap();
    assert!(rest.contains("cancelled"), "{rest}");
    let page = s.broker.get(&format!("/approve/{token}")).await;
    assert!(
        page.body.contains("Cancelled by the agent."),
        "{}",
        page.body
    );
    let history = s.broker.state().requests.history(10).await.unwrap();
    let statuses: Vec<&str> = history.iter().map(|e| e.status.as_str()).collect();
    assert_eq!(statuses, ["cancelled", "cancelled"]);
    assert!(
        s.broker
            .state()
            .requests
            .active_grants()
            .await
            .unwrap()
            .is_empty()
    );
}

/// A harness ends a command with SIGTERM: like Ctrl-C, it withdraws the request
/// rather than leave the owner one nobody waits for.
#[tokio::test(flavor = "multi_thread")]
async fn e2e_sigterm_withdraws_the_request_like_ctrl_c() {
    use std::io::Read as _;

    let s = setup().await;
    let mut child = spawn_request(&s.cli, &[]);
    let mut stderr = wait_for_waiting_line(&mut child).await;
    rustix::process::kill_process(
        rustix::process::Pid::from_child(&child),
        rustix::process::Signal::TERM,
    )
    .unwrap();
    let out = tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    let mut rest = String::new();
    stderr.read_to_string(&mut rest).unwrap();
    assert_eq!(out.status.code(), Some(130), "{rest}");
    assert!(rest.contains("cancelled"), "{rest}");
    let history = s.broker.state().requests.history(10).await.unwrap();
    let statuses: Vec<&str> = history.iter().map(|e| e.status.as_str()).collect();
    assert_eq!(statuses, ["cancelled"]);
}

/// The harness may be gone, and its end of stderr with it, when the signal comes.
#[tokio::test(flavor = "multi_thread")]
async fn e2e_sigterm_withdraws_the_request_when_stderr_is_closed() {
    let s = setup().await;
    let mut child = spawn_request(&s.cli, &[]);
    drop(wait_for_waiting_line(&mut child).await);
    rustix::process::kill_process(
        rustix::process::Pid::from_child(&child),
        rustix::process::Signal::TERM,
    )
    .unwrap();
    let out = tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out.status.code(), Some(130));
    let history = s.broker.state().requests.history(10).await.unwrap();
    let statuses: Vec<&str> = history.iter().map(|e| e.status.as_str()).collect();
    assert_eq!(statuses, ["cancelled"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_request_refused_by_a_pending_one_prints_a_working_cancel() {
    let s = setup().await;

    let mut child = spawn_request(&s.cli, &[]);
    let _stderr = wait_for_waiting_line(&mut child).await;
    let id = only_request_id(&s).await;

    // The same secret and scope, but another goal: it does not attach to the
    // pending request.
    let refused = s.cli.run(&[
        "request",
        "api",
        SECRET_NAME,
        "--for",
        "15m",
        "--goal",
        "another goal",
    ]);
    assert_eq!(refused.status.code(), Some(1), "{}", text(&refused.stderr));
    let said = text(&refused.stderr);
    assert!(said.contains(&format!("id {id}")), "{said}");
    assert!(said.contains("within 10 minutes"), "{said}");
    assert!(said.contains("not waiting on it"), "{said}");
    assert_eq!(only_request_id(&s).await, id);

    // The command it prints withdraws the request, which ends the waiting CLI.
    let (_, command) = said.trim_end().rsplit_once(": warden ").unwrap();
    let cancel = s.cli.run(&command.split_whitespace().collect::<Vec<_>>());
    assert_eq!(cancel.status.code(), Some(0), "{}", text(&cancel.stderr));
    assert_eq!(text(&cancel.stdout), format!("cancelled: request {id}\n"));
    let out = tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out.status.code(), Some(6));
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_ctrl_c_leaves_the_same_request_made_elsewhere() {
    use std::io::Read as _;

    let s = setup().await;
    let first = spawn_request(&s.cli, &[]);
    let token = CapturingNotifier::token(&s.broker.capture.next().await);
    let id = only_request_id(&s).await;

    // The same request again: same fingerprint, so it waits on the first one,
    // which the broker says it did not make here.
    let mut second = spawn_request(&s.cli, &[]);
    let mut stderr = wait_for_waiting_line(&mut second).await;
    rustix::process::kill_process(
        rustix::process::Pid::from_child(&second),
        rustix::process::Signal::INT,
    )
    .unwrap();
    let out = tokio::task::spawn_blocking(move || second.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out.status.code(), Some(130));
    let mut rest = String::new();
    stderr.read_to_string(&mut rest).unwrap();
    assert!(
        rest.contains(&format!("request {id} was made elsewhere")),
        "{rest}"
    );
    assert!(rest.contains("left pending"), "{rest}");

    // The first command's request is still pending, and its approval serves it.
    assert_eq!(only_request_id(&s).await, id);
    let approved = s.broker.approve(&token, Window::M15).await;
    assert!(approved.status.is_success(), "{}", approved.body);
    let out = tokio::task::spawn_blocking(move || first.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_second_ctrl_c_exits_at_once() {
    use std::io::Read as _;

    // A broker that accepts connections and never answers: after Ctrl-C the
    // CLI would wait 5 s for its answer, then exit 130 saying the request may
    // have been made. Only the at-once path says "interrupted again", so the
    // output, not a time, tells the two exits apart.
    let s = setup().await;
    let hole = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = url::Url::parse(&format!("http://{}/", hole.local_addr().unwrap())).unwrap();
    let (connected, mut accepted) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = hole.accept().await {
            held.push(stream);
            let _ = connected.send(());
        }
    });
    let cli = Cli::new(&server, "e2e", s.cli.key.clone());
    let mut child = spawn_request(&cli, &[]);
    accepted.recv().await.unwrap();
    let pid = rustix::process::Pid::from_child(&child);
    let int = || rustix::process::kill_process(pid, rustix::process::Signal::INT).unwrap();

    // The first Ctrl-C starts the withdrawal and says how to skip it...
    int();
    let stderr = BufReader::new(child.stderr.take().unwrap());
    let mut stderr = wait_for_line(stderr, "Ctrl-C again").await;
    // ...and the second ends the process at once, with exit 130.
    int();
    let out = tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out.status.code(), Some(130));
    let mut rest = String::new();
    stderr.read_to_string(&mut rest).unwrap();
    assert!(rest.contains("interrupted again"), "{rest}");
    assert!(!rest.contains("expires unanswered"), "{rest}");
}

/// Kill a waiting `warden request` the hard way: it gets to withdraw nothing.
async fn kill(mut child: Child) {
    tokio::task::spawn_blocking(move || {
        child.kill().unwrap();
        child.wait().unwrap();
    })
    .await
    .unwrap();
}

/// The lines of a `warden status` section, up to the next heading.
fn section<'a>(status: &'a str, heading: &str) -> Vec<&'a str> {
    status
        .lines()
        .skip_while(|line| *line != heading)
        .skip(1)
        .take_while(|line| line.starts_with(' '))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_killed_requests_api_grant_can_be_found_and_collected() {
    let s = setup().await;
    let child = spawn_request(&s.cli, &[]);
    let token = CapturingNotifier::token(&s.broker.capture.next().await);
    kill(child).await;

    // It stays pending, and status says what it is, without the link.
    let status = s.cli.run(&["status"]);
    assert_eq!(status.status.code(), Some(0), "{}", text(&status.stderr));
    let listed = text(&status.stdout);
    let pending = section(&listed, "pending requests:");
    assert_eq!(pending.len(), 1, "{listed}");
    for part in [
        "api:svc read-only for 15m",
        "goal: call the e2e api",
        "fingerprint ",
    ] {
        assert!(pending[0].contains(part), "{listed}");
    }
    assert!(
        !listed.contains(&token) && !listed.contains("/approve"),
        "{listed}"
    );
    assert_eq!(s.broker.capture.rung().len(), 1, "status rang the owner");

    // The owner approves with nobody waiting: only the broker knows the grant.
    let approved = s.broker.approve(&token, Window::M15).await;
    assert!(approved.status.is_success(), "{}", approved.body);
    let listed = text(&s.cli.run(&["status"]).stdout);
    assert_eq!(section(&listed, "pending requests:"), [] as [&str; 0]);
    let grants = section(&listed, "broker grants:");
    assert_eq!(grants.len(), 1, "{listed}");
    assert!(grants[0].contains("warden request collect"), "{listed}");
    let (_, rest) = grants[0].split_once("grant ").unwrap();
    let grant = rest.split_whitespace().next().unwrap();
    let url = s.upstream.url("/hello");
    let without = s.cli.run(&["http", SECRET_NAME, "GET", &url]);
    assert_eq!(without.status.code(), Some(5), "{}", text(&without.stderr));

    let collected = s.cli.run(&["request", "collect", grant]);
    assert_eq!(
        collected.status.code(),
        Some(0),
        "{}",
        text(&collected.stderr)
    );
    let told = text(&collected.stdout);
    assert!(
        told.starts_with(&format!("approved: grant {grant} until ")),
        "{told}"
    );
    assert!(told.contains("scope: read-only"), "{told}");
    let with = s.cli.run(&["http", SECRET_NAME, "GET", &url]);
    assert_eq!(with.status.code(), Some(0), "{}", text(&with.stderr));
    assert_eq!(s.upstream.received().len(), 1);

    // Collecting again changes nothing, and status no longer calls it missing.
    let again = s.cli.run(&["request", "collect", grant]);
    assert_eq!(again.status.code(), Some(0), "{}", text(&again.stderr));
    let listed = text(&s.cli.run(&["status"]).stdout);
    assert!(!listed.contains("not on this machine"), "{listed}");
    assert_eq!(s.cli.files_containing(SECRET), [] as [PathBuf; 0]);
}

/// The same command again waits on the same request and the owner hears nothing
/// new, which is what the docs say to do while a lost run's request is pending.
#[tokio::test(flavor = "multi_thread")]
async fn e2e_same_api_request_again_picks_up_a_killed_runs_request() {
    let s = setup().await;
    let child = spawn_request(&s.cli, &[]);
    let token = CapturingNotifier::token(&s.broker.capture.next().await);
    kill(child).await;

    let mut child = spawn_request(&s.cli, &[]);
    let _stderr = wait_for_waiting_line(&mut child).await;
    let approved = s.broker.approve(&token, Window::M15).await;
    assert!(approved.status.is_success(), "{}", approved.body);
    let out = tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(text(&out.stdout).starts_with("approved: grant "));
    assert_eq!(s.broker.capture.rung().len(), 1, "the owner was rung again");
    let url = s.upstream.url("/hello");
    let call = s.cli.run(&["http", SECRET_NAME, "GET", &url]);
    assert_eq!(call.status.code(), Some(0), "{}", text(&call.stderr));
}

/// Have the owner approve an api request of `agent`, whose key is `key`, and
/// return the id of its grant, as the broker lists it for that agent.
async fn approved_on_the_broker(s: &Setup, agent: &str, key: &str) -> String {
    let request = TestBroker::api_request(SECRET_NAME, "call the e2e api", Window::M15);
    let (_, token) = s.broker.create_request(agent, request).await;
    let approved = s.broker.approve(&token, Window::M15).await;
    assert!(approved.status.is_success(), "{}", approved.body);
    let grants = s.broker.api_get(key, "/v1/grants").await.json();
    grants[0]["grant_id"].as_str().unwrap().to_owned()
}

/// `warden request collect` refuses `grant`, says so and leaves nothing behind.
fn assert_not_collected(s: &Setup, grant: &str) {
    let out = s.cli.run(&["request", "collect", grant]);
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(5), "{stderr}");
    assert!(stderr.contains("no live grant"), "{stderr}");
    assert_eq!(out.stdout, [] as [u8; 0]);
    assert_eq!(s.cli.files_containing(grant), [] as [PathBuf; 0]);
    let listed = text(&s.cli.run(&["status"]).stdout);
    assert_eq!(section(&listed, "local api grants:"), [] as [&str; 0]);
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_collect_refuses_a_grant_that_is_not_this_agents_or_not_live() {
    let s = setup().await;

    // Another agent's live grant: the same answer as one that does not exist.
    let other = s.broker.add_agent("other").await;
    let others = approved_on_the_broker(&s, "other", &other).await;
    assert_not_collected(&s, &others);

    // This agent's own, revoked.
    let key = s.cli.key.clone();
    let revoked = approved_on_the_broker(&s, "e2e", &key).await;
    let answer = s
        .broker
        .api_post(&key, &format!("/v1/grants/{revoked}/revoke"))
        .await;
    assert!(answer.status.is_success(), "{}", answer.body);
    assert_not_collected(&s, &revoked);

    // This agent's own, past its window.
    let expired = approved_on_the_broker(&s, "e2e", &key).await;
    s.broker.clock.advance(3600);
    assert_not_collected(&s, &expired);

    // The refusals came from the grant, not from a broken setup: a live one of
    // this agent is recorded, and the check above would have seen it.
    let live = approved_on_the_broker(&s, "e2e", &key).await;
    let out = s.cli.run(&["request", "collect", &live]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_ne!(s.cli.files_containing(&live), [] as [PathBuf; 0]);
}
