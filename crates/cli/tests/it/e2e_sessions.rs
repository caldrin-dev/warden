//! End to end: several sessions of one agent share its grants, so `warden status`
//! says what each grant is for and which session asked, and `warden revoke` ends
//! another session's grant only when told to.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};

use rustix::process::{Pid, Signal, kill_process};
use tempfile::TempDir;
use warden_broker::testkit::{CapturingNotifier, HttpsUpstream, TestBroker};
use warden_broker_proto::Window;

use crate::common::hasten;

const SECRET_NAME: &str = "svc";
const GOAL: &str = "read the e2e state";

struct Setup {
    broker: TestBroker,
    /// Where the CLI reaches the broker.
    api: String,
    /// Everything the CLI reads and writes.
    root: TempDir,
    key: String,
}

async fn setup() -> Setup {
    let broker = TestBroker::new().await;
    let upstream = HttpsUpstream::start().await;
    broker
        .backend
        .set_api_secret(upstream.policy(SECRET_NAME), "s3cr3t-api-token-0123456789");
    let urls = broker.spawn_behind_serve().await;
    let key = broker.add_agent("e2e").await;
    let root = TempDir::new().unwrap();
    configure(&root, urls.api.as_str());
    Setup {
        broker,
        api: urls.api.to_string(),
        root,
        key,
    }
}

/// Points the CLI at the server at `url`.
fn configure(root: &TempDir, url: &str) {
    let config = root.path().join("config/warden");
    fs::create_dir_all(&config).unwrap();
    fs::write(
        config.join("config.toml"),
        format!("server = \"{url}\"\nagent = \"e2e\"\n"),
    )
    .unwrap();
}

/// `warden` in a session named `session`, or in one with no name.
fn in_session(s: &Setup, session: Option<&str>) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_warden"));
    hasten(&mut cmd, s.root.path())
        .env("XDG_CONFIG_HOME", s.root.path().join("config"))
        .env("XDG_STATE_HOME", s.root.path().join("state"))
        .env("HOME", s.root.path())
        .env("WARDEN_AGENT_KEY", &s.key)
        .stdin(Stdio::null());
    match session {
        Some(label) => cmd.env("WARDEN_SESSION", label),
        None => cmd.env_remove("WARDEN_SESSION"),
    };
    cmd
}

/// The id of a grant that `session` asked for and the owner approved.
async fn grant_of(s: &Setup, session: Option<&str>) -> String {
    let child = in_session(s, session)
        .args(["request", "api", SECRET_NAME, "--for", "15m"])
        .args(["--goal", GOAL])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let token = CapturingNotifier::token(&s.broker.capture.next().await);
    let approved = s.broker.approve(&token, Window::M15).await;
    assert!(approved.status.is_success(), "{}", approved.body);
    let out = tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let stdout = String::from_utf8(out.stdout).unwrap();
    let (_, rest) = stdout.split_once("approved: grant ").unwrap();
    rest.split_whitespace().next().unwrap().to_owned()
}

/// Caches a GitHub token minted under `grant`, and returns where.
fn cache_token(s: &Setup, grant: &str) -> PathBuf {
    let path = s.root.path().join("state/warden/github-token.json");
    fs::write(
        &path,
        format!(
            r#"{{"version":4,"agent":"e2e","server":"{}","entries":[{{"repository":"o/r","repository_id":1,"grant_id":"{grant}","token":"ghs_e2e","expires_at":0,"asked":"default"}}]}}"#,
            s.api
        ),
    )
    .unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    path
}

/// Sends `signals` to `child` so that it finds them all at once, and returns what
/// it ended with.
async fn stop(child: Child, signals: &[Signal]) -> Output {
    let pid = Pid::from_raw(child.id().try_into().unwrap()).unwrap();
    kill_process(pid, Signal::STOP).unwrap();
    for signal in signals {
        kill_process(pid, *signal).unwrap();
    }
    kill_process(pid, Signal::CONT).unwrap();
    tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .unwrap()
        .unwrap()
}

fn revoke(s: &Setup, session: Option<&str>, args: &[&str]) -> Output {
    in_session(s, session)
        .arg("revoke")
        .args(args)
        .output()
        .unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// The `warden status` lines that name `grant`: its local record's, then the
/// broker's.
fn status_lines(s: &Setup, grant: &str) -> Vec<String> {
    let out = in_session(s, None).arg("status").output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .filter(|line| line.contains(grant))
        .map(str::to_owned)
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn status_shows_the_goal_session_and_api_scope_of_a_grant() {
    let s = setup().await;
    let grant = grant_of(&s, Some("release-work")).await;
    let lines = status_lines(&s, &grant);
    assert_eq!(lines.len(), 2, "{lines:?}");
    for line in &lines {
        // The read-only methods the secret's policy allows.
        assert!(line.contains("api:svc GET under /  "), "{line}");
    }
    let broker = &lines[1];
    assert!(broker.contains("session: \"release-work\""), "{broker}");
    assert!(broker.ends_with(&format!("goal: {GOAL}")), "{broker}");
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_refuses_the_grant_of_another_session() {
    let s = setup().await;
    for (holder, caller, named) in [
        (Some("release-work"), Some("docs-work"), "release-work"),
        (Some("release-work"), None, "release-work"),
        (None, Some("docs-work"), "the owner renewed it"),
    ] {
        let grant = grant_of(&s, holder).await;
        let refused = revoke(&s, caller, &[&grant]);
        let message = stderr(&refused);
        assert_eq!(refused.status.code(), Some(1), "{holder:?}: {message}");
        assert!(message.contains(named), "{holder:?}: {message}");
        assert!(message.contains("--other-session"), "{holder:?}: {message}");
        // Neither the broker's grant nor the local record is gone.
        assert_eq!(status_lines(&s, &grant).len(), 2, "{holder:?}");

        let forced = revoke(&s, caller, &[&grant, "--other-session"]);
        assert_eq!(forced.status.code(), Some(0), "{}", stderr(&forced));
        assert_eq!(status_lines(&s, &grant), [] as [String; 0], "{holder:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_ends_the_sessions_own_grant() {
    let s = setup().await;
    for (holder, caller, option) in [
        (Some("release-work"), Some("release-work"), &[][..]),
        (None, None, &[]),
        // A session that named itself on the request does so again here.
        (Some("release-work"), None, &["--session", "release-work"]),
    ] {
        let grant = grant_of(&s, holder).await;
        let args = [&[grant.as_str()][..], option].concat();
        let revoked = revoke(&s, caller, &args);
        assert_eq!(revoked.status.code(), Some(0), "{}", stderr(&revoked));
        assert_eq!(status_lines(&s, &grant), [] as [String; 0], "{holder:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unusable_session_variable_leaves_a_way_to_revoke() {
    let s = setup().await;
    let unusable = Some("two\nlines");
    let grant = grant_of(&s, Some("release-work")).await;
    let refused = revoke(&s, unusable, &[&grant]);
    let message = stderr(&refused);
    assert_eq!(refused.status.code(), Some(64), "{message}");
    for way_out in ["WARDEN_SESSION", "--session", "--other-session"] {
        assert!(message.contains(way_out), "{way_out}: {message}");
    }
    let revoked = revoke(&s, unusable, &[&grant, "--session", "release-work"]);
    assert_eq!(revoked.status.code(), Some(0), "{}", stderr(&revoked));
}

/// A broker that takes a connection and never answers does not keep a grant usable
/// here: stopping the command, as a person or a harness does, still removes it.
#[tokio::test(flavor = "multi_thread")]
async fn a_revoke_stopped_while_the_broker_hangs_removes_the_local_grant() {
    let s = setup().await;
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_url = format!("http://{}/", silent.local_addr().unwrap());
    for (signals, option) in [
        // Stopped while it asks whose grant it is.
        (&[Signal::INT][..], None),
        (&[Signal::TERM], None),
        // The terminal was closed.
        (&[Signal::HUP], None),
        // A second signal does not cut the local cleanup short.
        (&[Signal::INT, Signal::TERM], None),
        // Stopped while it tells the broker.
        (&[Signal::TERM], Some("--other-session")),
    ] {
        let grant = grant_of(&s, None).await;
        let token = cache_token(&s, &grant);
        configure(&s.root, &silent_url);
        let child = in_session(&s, None)
            .args(["revoke", &grant])
            .args(option)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Kept open: the command has called, and gets no answer.
        let _call = silent.accept().await.unwrap();
        let out = stop(child, signals).await;
        let message = stderr(&out);
        assert_eq!(out.status.code(), Some(130), "{signals:?}: {message}");
        assert!(message.contains(&grant), "{message}");
        assert!(
            message.contains("keeps nothing of it"),
            "{signals:?}: {message}"
        );
        assert!(!token.exists(), "{signals:?}");
        assert!(message.contains("run the same command again"), "{message}");

        // Only the broker still has it, and the same command finishes the job.
        configure(&s.root, &s.api);
        let left = status_lines(&s, &grant);
        assert_eq!(left.len(), 1, "{signals:?}: {left:?}");
        assert!(left[0].contains("not on this machine"), "{left:?}");
        let again = revoke(&s, None, &[&grant]);
        assert_eq!(again.status.code(), Some(0), "{}", stderr(&again));
    }
}

/// Reading the configuration and the key can block, as on a Keychain prompt. That
/// does not keep the grant usable here, nor the command from being stopped.
#[tokio::test(flavor = "multi_thread")]
async fn a_revoke_whose_key_cannot_be_read_yet_can_be_stopped() {
    let s = setup().await;
    let config = s.root.path().join("config/warden/config.toml");
    for option in [None, Some("--other-session")] {
        let grant = grant_of(&s, None).await;
        fs::remove_file(&config).unwrap();
        let made = Command::new("mkfifo").arg(&config).status().unwrap();
        assert!(made.success());
        let child = in_session(&s, None)
            .args(["revoke", &grant])
            .args(option)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Opens once the command reads the file, which then never ends.
        let writer = config.clone();
        let _unfinished = tokio::task::spawn_blocking(move || {
            fs::OpenOptions::new().write(true).open(writer).unwrap()
        })
        .await
        .unwrap();
        let out = stop(child, &[Signal::TERM]).await;
        assert_eq!(out.status.code(), Some(130), "{option:?}: {}", stderr(&out));

        fs::remove_file(&config).unwrap();
        configure(&s.root, &s.api);
        let left = status_lines(&s, &grant);
        assert_eq!(left.len(), 1, "{option:?}: {left:?}");
        assert!(left[0].contains("not on this machine"), "{left:?}");
    }
}

/// The harness that started the command may be gone, and its end of stderr with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_revoke_that_cannot_print_still_removes_the_local_grant() {
    let s = setup().await;
    let grant = grant_of(&s, None).await;
    let config = s.root.path().join("config/warden/config.toml");
    fs::write(&config, "not a configuration").unwrap();
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let status = in_session(&s, None)
        .args(["revoke", &grant])
        .stderr(writer)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(1));
    configure(&s.root, &s.api);
    let left = status_lines(&s, &grant);
    assert_eq!(left.len(), 1, "{left:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoke_reports_a_failed_cleanup_and_a_failed_call() {
    let s = setup().await;
    let grant = "0123456789abcdef0123456789abcdef";
    let dir = s.root.path().join("state/warden/grants").join(grant);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("grant.json"), "{").unwrap();
    fs::write(
        s.root.path().join("config/warden/config.toml"),
        "not a configuration",
    )
    .unwrap();
    let out = revoke(&s, None, &[grant, "--other-session"]);
    assert_eq!(out.status.code(), Some(1));
    let message = stderr(&out);
    let last = message
        .lines()
        .skip_while(|l| l.contains("warning"))
        .collect::<String>();
    assert!(last.contains("invalid grant.json"), "{message}");
    assert!(last.contains("config.toml"), "{message}");
    assert!(!dir.exists(), "{message}");
}
