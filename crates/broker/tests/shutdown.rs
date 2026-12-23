//! What is under way when the broker stops is finished first, within a time limit: a
//! notice to the owner, and a proxied call whose agent has left.

use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use rustix::process::{Pid, Signal, kill_process};
use serde_json::json;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader, Lines};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, ChildStdout, Command};
use tokio::time::Instant;
use warden_broker::testkit::upstream::{Gate, Scripted};
use warden_broker::testkit::wait::{HANG, until, within_hang};
use warden_broker::testkit::{HttpsUpstream, TestBroker, audit_events, github_app_key};
use warden_broker_proto::{AgentName, RequestStatus, Window};

/// `warden-server serve` on the files in `dir`, telling the owner at `ntfy`.
struct Server {
    child: Child,
    lines: Lines<BufReader<ChildStdout>>,
}

impl Server {
    fn spawn(dir: &Path, ntfy: &str) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_warden-server"))
            .arg("serve")
            .env_clear()
            // Only `cargo llvm-cov` sets this: without it, this process reports no coverage.
            .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|file| ("LLVM_PROFILE_FILE", file)))
            .env("WARDEN_DB_PATH", dir.join("warden.db"))
            .env("WARDEN_AUDIT_PATH", dir.join("audit.jsonl"))
            .env("WARDEN_AUDIENCE_PATH", dir.join("audience"))
            .env("WARDEN_PUBLIC_URL", "https://warden.example.ts.net")
            .env("WARDEN_OWNER_LOGIN", "alice@example.com")
            .env("WARDEN_OP_CONNECT_URL", "http://127.0.0.1:9")
            .env("WARDEN_OP_CONNECT_TOKEN", "unused")
            .env("WARDEN_NOTIFY", "ntfy")
            .env("WARDEN_NOTIFY_NTFY_URL", ntfy)
            .env("WARDEN_API_LISTEN", "127.0.0.1:0")
            .env("WARDEN_APPROVAL_LISTEN", "127.0.0.1:0")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let lines = BufReader::new(child.stdout.take().unwrap()).lines();
        Self { child, lines }
    }

    /// Read the server's log up to a line that contains `needle`.
    async fn line(&mut self, needle: &str) {
        within_hang(needle, async {
            while let Some(line) = self.lines.next_line().await.unwrap() {
                if line.contains(needle) {
                    return;
                }
            }
            panic!("warden-server ended without printing {needle:?}");
        })
        .await;
    }

    fn terminate(&self) {
        let pid = i32::try_from(self.child.id().unwrap()).unwrap();
        kill_process(Pid::from_raw(pid).unwrap(), Signal::TERM).unwrap();
    }
}

/// Take the next notification, and leave it without an answer.
async fn notified(listener: &TcpListener) -> TcpStream {
    within_hang("a notification", async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut start = [0_u8; 5];
        stream.read_exact(&mut start).await.unwrap();
        assert_eq!(&start, b"POST ");
        stream
    })
    .await
}

#[tokio::test]
async fn a_stopping_server_finishes_telling_the_owner() {
    // A grant that ends within a day, so that the server tells the owner at its start.
    let broker = TestBroker::new().await;
    broker.backend.set_github_app(Some(github_app_key().0));
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let granted = i64::try_from(now.as_secs()).unwrap() - 29 * 86_400;
    broker.clock.set(granted);
    broker.add_agent("bot").await;
    broker
        .insert_scoped_github_grant("bot", &[("example-owner/example", 1)])
        .await;

    let ntfy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let url = format!("http://{}/warden", ntfy.local_addr().unwrap());
    let mut server = Server::spawn(broker.audit_path().parent().unwrap(), &url);
    let mut held = notified(&ntfy).await;

    server.terminate();
    server.line("finishing the work under way").await;
    // Asking again does not cut it short.
    server.terminate();
    held.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
        .await
        .unwrap();
    let status = within_hang("the server's exit", server.child.wait()).await;
    assert!(status.unwrap().success());
    let told = audit_events(broker.audit_path(), "github_token_renewal_notified");
    assert_eq!(told.len(), 1);
}

/// A broker with a proxied call that the upstream holds until the gate opens, and whose
/// agent has left.
async fn left_call() -> (TestBroker, HttpsUpstream, Gate) {
    let broker = TestBroker::new().await;
    let upstream = HttpsUpstream::start().await;
    broker
        .backend
        .set_api_secret(upstream.policy("svc"), "pr0xy-credential");
    let key = broker.add_agent("bot").await;
    let request = TestBroker::api_request("svc", "call the test api", Window::M30);
    let (created, token) = broker.create_request("bot", request).await;
    let done = broker.approve(&token, Window::M30).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let agent = AgentName::try_from("bot".to_owned()).unwrap();
    let requests = &broker.state().requests;
    let status = requests.status(&agent, &created.id, Duration::ZERO).await;
    let RequestStatus::Approved(grant) = status.unwrap() else {
        panic!("the request is approved");
    };

    let gate = Gate::new();
    upstream.script_route("/held", Scripted::status(200).held_by(&gate));
    let path = format!("/v1/grants/{}/http", grant.grant_id);
    let body = json!({
        "method": "GET", "url": upstream.url("/held"), "headers": [], "body_b64": null,
    });
    tokio::select! {
        _ = broker.api_post_json(&key, &path, &body) => panic!("the upstream holds the call"),
        () = until("the call reaching the upstream", || !upstream.received().is_empty()) => {}
    }
    (broker, upstream, gate)
}

#[tokio::test]
async fn a_stop_finishes_a_proxied_call_whose_agent_left() {
    let (broker, _upstream, gate) = left_call().await;
    let requests = &broker.state().requests;
    tokio::join!(
        biased;
        within_hang("the stop", requests.finish_at_shutdown(Instant::now() + HANG)),
        async { gate.open() }
    );
    // Without waiting for it: the process would be gone.
    assert_eq!(broker.audit_events("proxy_call").len(), 1);
}

#[tokio::test]
async fn a_call_that_does_not_end_cannot_outlast_the_time_allowed() {
    let (broker, _upstream, _gate) = left_call().await;
    let requests = &broker.state().requests;
    let deadline = Instant::now() + Duration::from_millis(50);
    within_hang("the stop", requests.finish_at_shutdown(deadline)).await;
    assert!(
        Instant::now() >= deadline,
        "it waits for the call until then"
    );
    assert_eq!(broker.audit_events("proxy_call_started").len(), 1);
    assert_eq!(broker.audit_events("proxy_call").len(), 0);
}
