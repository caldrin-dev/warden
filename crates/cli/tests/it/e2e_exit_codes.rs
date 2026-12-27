//! The real `warden` binary's exit code for a command line it does not run: a
//! usage error must not read as a denial (exit 2, tested with a real broker in
//! `e2e_http.rs`), and help and version output is a success. `warden prime`
//! informs, so it is a success even before `warden login`.

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixDatagram;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use tempfile::TempDir;
use warden_broker::test_wait::within_hang;
use warden_broker::testkit::TestBroker;

use crate::common::Cli;

const EXIT_USAGE: i32 = 64;

/// Runs `warden <args>` with nothing to read: none of these reach a command.
fn warden(args: &[&str]) -> Output {
    warden_writing_to(args, Stdio::piped(), Stdio::piped())
}

fn warden_writing_to(args: &[&str], stdout: Stdio, stderr: Stdio) -> Output {
    let home = TempDir::new().unwrap();
    Command::new(env!("CARGO_BIN_EXE_warden"))
        .args(args)
        .env("XDG_CONFIG_HOME", home.path().join("config"))
        .env("XDG_STATE_HOME", home.path().join("state"))
        .env_remove("WARDEN_AGENT_KEY")
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr)
        .output()
        .unwrap()
}

/// An output that refuses every write, as on a full disk: a socket with no peer.
fn unwritable() -> Stdio {
    OwnedFd::from(UnixDatagram::unbound().unwrap()).into()
}

/// The commands a session hook runs: one that failed would stop the session, or
/// hide the rules.
#[test]
fn prime_and_the_hooks_exit_0_when_nothing_can_be_written() {
    for args in [
        &["prime"][..],
        &["prime", "--brief"],
        &["hook", "session-start"],
        &["hook", "check"],
    ] {
        let out = warden_writing_to(args, unwritable(), Stdio::piped());
        assert_eq!(out.status.code(), Some(0), "{args:?}: {}", stderr(&out));
        let out = warden_writing_to(args, unwritable(), unwritable());
        assert_eq!(out.status.code(), Some(0), "{args:?}");
    }
    // Any other command fails.
    let out = warden_writing_to(&["--version"], unwritable(), Stdio::piped());
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn usage_errors_exit_64_and_show_the_usage_on_stderr() {
    for args in [
        &["--no-such-flag"][..],
        &["no-such-command"],
        &["doctor", "--no-such-flag"],
        &["request", "api"],
        &["http"],
        // Without a command, the parser prints the help as an error.
        &[],
    ] {
        let out = warden(args);
        assert_eq!(out.status.code(), Some(EXIT_USAGE), "{args:?}");
        assert_eq!(out.stdout, [] as [u8; 0], "{args:?}");
        assert!(
            stderr(&out).contains("Usage:"),
            "{args:?}: {}",
            stderr(&out)
        );
    }
}

#[test]
fn help_exits_0_on_stdout() {
    for args in [
        &["--help"][..],
        &["-h"],
        &["help"],
        &["doctor", "--help"],
        &["help", "request"],
    ] {
        let out = warden(args);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {}", stderr(&out));
        assert_eq!(out.stderr, [] as [u8; 0], "{args:?}");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("Usage:"),
            "{args:?}"
        );
    }
}

#[test]
fn version_exits_0_on_stdout() {
    for flag in ["--version", "-V"] {
        let out = warden(&[flag]);
        assert_eq!(out.status.code(), Some(0), "{flag}: {}", stderr(&out));
        assert_eq!(out.stderr, [] as [u8; 0], "{flag}");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            format!("warden {}", env!("CARGO_PKG_VERSION")),
            "{flag}"
        );
    }
}

#[test]
fn prime_without_configuration_exits_0_with_one_line() {
    for args in [&["prime"][..], &["prime", "--brief"]] {
        let out = warden(args);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {}", stderr(&out));
        assert_eq!(out.stderr, [] as [u8; 0], "{args:?}");
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        assert_eq!(stdout.lines().count(), 1, "{args:?}: {stdout}");
        assert!(stdout.contains("not set up"), "{args:?}: {stdout}");
    }
}

/// A command that is killed cannot withdraw its request: the broker ends it,
/// because nobody waits for it any more.
#[tokio::test(flavor = "multi_thread")]
async fn killed_client_ends_its_request() {
    let broker = TestBroker::new().await;
    let urls = broker.spawn_behind_serve().await;
    let key = broker.add_agent("e2e").await;
    let cli = Cli::new(&urls.api, "e2e", key);
    let mut child = cli
        .command()
        .args(["request", "ssh", "pi", "--user", "alice"])
        .args(["--for", "15m", "--goal", "run the e2e test"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // The owner is notified, so the request is on the broker.
    broker.capture.next().await;
    broker.wait_until_listened().await;
    let requests = broker.state().requests.clone();
    let requests = requests.with_unheard_after(Duration::ZERO);
    assert_eq!(requests.cancel_unheard().await.unwrap(), 0, "still waited");

    child.kill().unwrap();
    child.wait().unwrap();

    within_hang("the request to end", async {
        while requests.cancel_unheard().await.unwrap() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    let history = broker.state().requests.history(10).await.unwrap();
    let statuses: Vec<&str> = history.iter().map(|e| e.status.as_str()).collect();
    assert_eq!(statuses, ["caller_timeout"]);
}
