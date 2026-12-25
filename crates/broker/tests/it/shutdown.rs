//! What is under way when the broker stops is finished first, within a time limit: a
//! notice to the owner, and a proxied call whose agent has left.

use std::fs::File;
use std::future::poll_fn;
use std::net::Ipv4Addr;
use std::path::Path;
use std::pin::pin;
use std::process::Stdio;
use std::task::Poll;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use rustix::io::Errno;
use rustix::process::{Pid, Signal, kill_process};
use serde_json::json;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader, Lines};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, ChildStdout, Command};
use tokio::time::Instant;
use warden_broker::audit::AuditEvent;
use warden_broker::testkit::upstream::{Gate, Scripted};
use warden_broker::testkit::wait::{HANG, until, within_hang};
use warden_broker::testkit::{HttpsUpstream, TestBroker, audit_events, github_app_key};
use warden_broker_proto::{AgentName, Id, RequestStatus, Window};

/// `warden-server serve` on the files in `dir`, telling the owner at `ntfy`.
struct Server {
    _files: crate::local_backend_support::Files,
    child: Child,
    lines: Lines<BufReader<ChildStdout>>,
}

impl Server {
    fn spawn(dir: &Path, ntfy: &str) -> Self {
        Self::spawn_with(dir, ntfy, &[])
    }

    /// [`Server::spawn`], with the variables `more` too.
    fn spawn_with(dir: &Path, ntfy: &str, more: &[(&str, &str)]) -> Self {
        let files = crate::local_backend_support::Files::new();
        files.policy("");
        let mut child = Command::new(env!("CARGO_BIN_EXE_warden-server"))
            .arg("serve")
            .env_clear()
            .envs(warden_broker::testkit::postgres_env())
            // Only `cargo llvm-cov` sets this: without it, this process reports no coverage.
            .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|file| ("LLVM_PROFILE_FILE", file)))
            .env("WARDEN_DB_PATH", dir.join("warden.db"))
            .env("WARDEN_AUDIT_PATH", dir.join("audit.jsonl"))
            .env("WARDEN_AUDIENCE_PATH", dir.join("audience"))
            .env("WARDEN_PUBLIC_URL", "https://warden.example.ts.net")
            .env("WARDEN_OWNER_LOGIN", "alice@example.com")
            .env("WARDEN_SECRET_BACKEND", "local")
            .env("WARDEN_LOCAL_POLICY_FILE", &files.settings.policy_file)
            .env("WARDEN_LOCAL_SECRETS_DIR", &files.settings.secrets_dir)
            .env("WARDEN_NOTIFY", "ntfy")
            .env("WARDEN_NOTIFY_NTFY_URL", ntfy)
            .env("WARDEN_API_LISTEN", "127.0.0.1:0")
            .env("WARDEN_APPROVAL_LISTEN", "127.0.0.1:0")
            .envs(more.iter().copied())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let lines = BufReader::new(child.stdout.take().unwrap()).lines();
        Self {
            child,
            lines,
            _files: files,
        }
    }

    /// Read the server's log up to a line that contains `needle`, or to its end, and
    /// return what was read.
    async fn log_to(&mut self, needle: &str) -> String {
        let mut log = String::new();
        within_hang("the server's log", async {
            while let Some(line) = self.lines.next_line().await.unwrap() {
                log.push_str(&line);
                log.push('\n');
                if line.contains(needle) {
                    break;
                }
            }
        })
        .await;
        log
    }

    /// Ask it to stop. It may have ended already.
    fn terminate(&self) {
        let pid = i32::try_from(self.child.id().unwrap()).unwrap();
        match kill_process(Pid::from_raw(pid).unwrap(), Signal::TERM) {
            Ok(()) | Err(Errno::SRCH) => {}
            Err(e) => panic!("cannot signal warden-server: {e}"),
        }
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
    // The server gives a notification 5 s, and a stop 10 s. On a machine that stalls for
    // longer, one of them runs out before this test answers: the server says so, and
    // then nothing was shown.
    within_hang("a stop within the server's own limits", async {
        while !Box::pin(stopped_while_telling_the_owner()).await {}
    })
    .await;
}

/// Stop a server that is telling the owner something, and check that it finishes that
/// first. False, with nothing checked, if one of the server's own time limits ran out.
async fn stopped_while_telling_the_owner() -> bool {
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
    let finishing = "finishing the work under way";
    let mut log = server.log_to(finishing).await;
    // Asking again does not cut it short.
    server.terminate();
    let answered = held
        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
        .await;
    log.push_str(&server.log_to("nothing: read to the end").await);
    let status = within_hang("the server's exit", server.child.wait()).await;
    assert!(status.unwrap().success(), "{log}");
    if log.contains("renewal notice failed") || log.contains("did not finish in time") {
        return false;
    }
    answered.unwrap();
    assert!(log.contains(finishing), "{log}");
    let told = audit_events(broker.audit_path(), "github_token_renewal_notified");
    assert_eq!(told.len(), 1, "{log}");
    true
}

/// A broker whose database holds a publish that was under way when it stopped, and the
/// grant of that publish, which has ended long ago.
async fn with_a_cut_publish() -> (TestBroker, Id) {
    let broker = TestBroker::new().await;
    broker.backend.set_github_app(Some(github_app_key().0));
    broker.add_agent("bot").await;
    let grant = broker
        .insert_scoped_github_grant("bot", &[("example-owner/example", 1)])
        .await;
    let release = json!({
        "kind": "release", "repository": "example-owner/example", "tag": "v1.2.3",
        "commit": "0123456789abcdef0123456789abcdef01234567", "key_fingerprint": "SHA256:x",
        "steps": {"tag": false, "publish": true}, "digest": "00",
    });
    let pool = &broker.state().pool;
    sqlx::query("UPDATE grants SET view = json_set(view, '$.access', json($1)) WHERE id = $2")
        .bind(release.to_string())
        .bind(grant.as_str())
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO release_steps (grant_id, publish_claimed_at) VALUES ($1, 1)")
        .bind(grant.as_str())
        .execute(pool)
        .await
        .unwrap();
    (broker, grant)
}

/// Let `server` tell the owner of the cut publish of `grant`, check what it records, and
/// stop it.
async fn tells_of_the_cut_publish(
    broker: &TestBroker,
    grant: &Id,
    ntfy: &TcpListener,
    mut server: Server,
) {
    let mut told = notified(ntfy).await;
    told.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
        .await
        .unwrap();
    let recorded = |kind| audit_events(broker.audit_path(), kind);
    until("the notice in the audit log", || {
        !recorded("release_publish_unconfirmed_notified").is_empty()
    })
    .await;
    let outcome = recorded("release_publish_unconfirmed");
    assert_eq!(outcome.len(), 1);
    assert_eq!(outcome[0]["grant_id"], grant.as_str());
    assert_eq!(outcome[0]["agent"], "bot");
    server.terminate();
    let status = within_hang("the server's exit", server.child.wait()).await;
    assert!(status.unwrap().success());
}

/// What a kill cut is made up for at the next start: a publish that was under way has no
/// outcome, so the server records one and tells the owner. Killed while it does, it tells
/// them again at the next start, and records no second outcome.
#[tokio::test]
async fn a_started_server_tells_the_owner_of_a_publish_that_was_cut() {
    let (broker, grant) = with_a_cut_publish().await;
    let dir = broker.audit_path().parent().unwrap();
    let ntfy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let url = format!("http://{}/warden", ntfy.local_addr().unwrap());
    let mut killed = Server::spawn(dir, &url);
    let held = notified(&ntfy).await;
    within_hang("the kill", killed.child.kill()).await.unwrap();
    drop(held);
    tells_of_the_cut_publish(&broker, &grant, &ntfy, Server::spawn(dir, &url)).await;
}

/// A server that cannot start is started over and over: it leaves the cut publish to the
/// start that succeeds, so that the owner is not told each time.
#[tokio::test]
async fn a_server_that_cannot_start_does_not_report_a_cut_publish() {
    let (broker, grant) = with_a_cut_publish().await;
    let dir = broker.audit_path().parent().unwrap();
    let ntfy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let url = format!("http://{}/warden", ntfy.local_addr().unwrap());
    let taken = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let taken = taken.local_addr().map(|addr| (taken, addr.to_string()));
    let (_listening, relay) = taken.unwrap();
    let key = dir.join("relay_host_key");
    let start = |listen: &str| {
        let more = [
            ("WARDEN_RELAY_PUBLIC_ADDR", "warden.example.ts.net:2222"),
            ("WARDEN_RELAY_HOST_KEY_PATH", key.to_str().unwrap()),
            ("WARDEN_RELAY_LISTEN", listen),
        ];
        Server::spawn_with(dir, &url, &more)
    };

    let mut failing = start(&relay);
    let log = failing.log_to("nothing: read to the end").await;
    let status = within_hang("the server's exit", failing.child.wait()).await;
    assert!(!status.unwrap().success(), "{log}");
    // It got as far as its other listeners.
    assert!(log.contains("warden-server listening"), "{log}");
    assert!(!log.contains("a release publish was cut"), "{log}");

    tells_of_the_cut_publish(&broker, &grant, &ntfy, start("127.0.0.1:0")).await;
}

/// The deployment marker must still identify the same database after a clean stop.
#[tokio::test]
async fn a_stopped_server_leaves_the_deployment_reopenable() {
    // On a machine whose disk stalls for longer than a stop may take, the server gives up
    // and says so: then nothing was shown.
    within_hang("a stop within the server's own limits", async {
        while !stopped_with_its_database_closed().await {}
    })
    .await;
}

/// Stop a server and reopen its database. False,
/// with nothing checked, if the server ran out of time to close it.
async fn stopped_with_its_database_closed() -> bool {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("warden.db");
    warden_broker::testkit::create_database(&path);
    let marker = std::fs::read(&path).unwrap();
    let mut server = Server::spawn(dir.path(), "http://127.0.0.1:9/warden");
    server.log_to("warden-server listening").await;
    server.terminate();
    let log = server.log_to("nothing: read to the end").await;
    let status = within_hang("the server's exit", server.child.wait()).await;
    assert!(status.unwrap().success(), "{log}");
    if log.contains("the database was not closed in time") {
        return false;
    }
    assert_eq!(std::fs::read(&path).unwrap(), marker);
    warden_broker::store::open_existing(&path)
        .await
        .unwrap()
        .close()
        .await;
    true
}

/// The entry of a revocation is written on a task of its own once the log is slow, and a
/// stop waits for that task: cut between the log and the database, it would be written
/// again.
#[tokio::test]
async fn a_stop_waits_for_the_audit_entry_of_a_revocation() {
    let broker = TestBroker::new().await;
    broker.backend.set_github_app(Some(github_app_key().0));
    broker.add_agent("bot").await;
    let grant = broker
        .insert_scoped_github_grant("bot", &[("example-owner/example", 1)])
        .await;
    let state = broker.state();
    let requests = &state.requests;
    let stall = state
        .audit
        .stall_appends(|event| matches!(event, AuditEvent::GrantRevoked { .. }));
    requests.set_audit_write_wait(Duration::ZERO).await;
    requests.revoke_grant(&grant, "owner").await.unwrap();
    within_hang("the entry on its way", stall.until_holding(1)).await;

    let mut stopping = pin!(requests.finish_at_shutdown(Instant::now() + HANG));
    tokio::select! {
        biased;
        () = &mut stopping => panic!("it did not wait for the entry"),
        () = tokio::task::yield_now() => {}
    }
    drop(stall);
    within_hang("the stop", stopping).await;
    assert_eq!(broker.audit_events("grant_revoked").len(), 1);
    assert_eq!(requests.unwritten_entry_count().await.unwrap(), 0);
}

#[tokio::test]
async fn a_stop_waits_for_an_audit_entry_nobody_waits_for() {
    let broker = TestBroker::new().await;
    let state = broker.state();
    state.audit.set_lock_wait(HANG).await;
    // Another writer has the log's lock, so the entry is on its way for now.
    let log = File::open(broker.audit_path()).unwrap();
    log.lock().unwrap();
    let id = Id::random();
    {
        let mut appending = pin!(state.audit.append(AuditEvent::Denied { id }));
        let first = poll_fn(|cx| Poll::Ready(appending.as_mut().poll(cx))).await;
        assert!(first.is_pending(), "the log is locked");
    }

    let mut stopping = pin!(state.requests.finish_at_shutdown(Instant::now() + HANG));
    tokio::select! {
        biased;
        () = &mut stopping => panic!("it did not wait for the entry"),
        () = tokio::task::yield_now() => {}
    }
    log.unlock().unwrap();
    within_hang("the stop", stopping).await;
    assert_eq!(broker.audit_events("denied").len(), 1);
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
