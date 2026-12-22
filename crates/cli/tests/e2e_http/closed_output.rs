//! A command whose stdout or stderr cannot be written ends as documented and
//! never panics (warden-sgeb).

use std::io::PipeWriter;
use std::os::unix::fs::PermissionsExt as _;

use super::*;

/// The write end of a pipe nothing reads any more, as after `| head` left.
fn closed() -> PipeWriter {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    writer
}

fn run_closing_stdout(cli: &Cli, args: &[&str]) -> Output {
    cli.command()
        .args(args)
        .stdout(closed())
        .stderr(Stdio::piped())
        .output()
        .unwrap()
}

#[track_caller]
fn assert_ends_quietly(out: &Output) {
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(text(&out.stderr), "");
}

#[tokio::test(flavor = "multi_thread")]
async fn listing_and_status_end_quietly_when_stdout_is_closed() {
    let s = setup().await;
    for args in [&["list"][..], &["list", "--json"], &["status"]] {
        assert_ends_quietly(&run_closing_stdout(&s.cli, args));
    }
}

/// `request api` whose stdout, and with `stderr_closed` stderr too, nothing reads.
async fn request_unread(s: &Setup, stderr_closed: bool) -> Output {
    let mut cmd = s.cli.command();
    cmd.args(["request", "api", SECRET_NAME])
        .args(["--for", "15m", "--goal", "call the e2e api"])
        .stdout(closed())
        .stderr(Stdio::piped());
    if stderr_closed {
        cmd.stderr(closed());
    }
    let child = cmd.spawn().unwrap();
    let token = CapturingNotifier::token(&s.broker.capture.next().await);
    let approved = s.broker.approve(&token, Window::M15).await;
    assert!(approved.status.is_success(), "{}", approved.body);
    tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_keeps_its_grant_when_its_output_is_closed() {
    for stderr_closed in [false, true] {
        let s = setup().await;
        let out = request_unread(&s, stderr_closed).await;
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        assert!(!text(&out.stderr).contains("panicked"));

        let url = s.upstream.url("/hello");
        // The body is the result: not delivering it is an error.
        let lost = run_closing_stdout(&s.cli, &["http", SECRET_NAME, "GET", &url]);
        assert_eq!(lost.status.code(), Some(1), "{}", text(&lost.stderr));
        assert!(
            text(&lost.stderr).starts_with("warden: "),
            "{}",
            text(&lost.stderr)
        );
        assert!(!text(&lost.stderr).contains("panicked"));

        // The headers go to stderr: losing them does not lose the body.
        let body = s
            .cli
            .command()
            .args(["http", SECRET_NAME, "GET", &url, "-i"])
            .stderr(closed())
            .output()
            .unwrap();
        assert_eq!(body.status.code(), Some(0));
        assert_ne!(body.stdout, [] as [u8; 0]);
    }
}

#[test]
fn setup_claude_runs_its_commands_when_stdout_is_closed() {
    let server = "http://127.0.0.1:9".parse().unwrap();
    let cli = Cli::new(&server, "e2e", "unused".to_owned());
    let ran = cli.root.path().join("ran");
    let claude = cli.root.path().join("claude");
    let script = format!("#!/bin/sh\necho \"$2\" >> '{}'\n", ran.display());
    fs::write(&claude, script).unwrap();
    fs::set_permissions(&claude, fs::Permissions::from_mode(0o700)).unwrap();
    let out = cli
        .command()
        .args(["setup", "claude"])
        .env("PATH", cli.root.path())
        .stdout(closed())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(text(&out.stderr), "");
    assert_eq!(fs::read_to_string(ran).unwrap().lines().count(), 3);
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn a_full_disk_on_stdout_is_an_error() {
    let s = setup().await;
    let full = fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let out = s
        .cli
        .command()
        .arg("status")
        .stdout(full)
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("cannot write to standard output"),
        "{}",
        text(&out.stderr)
    );
}
