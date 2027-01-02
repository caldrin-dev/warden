//! A command whose stdout or stderr cannot be written ends as documented and
//! never panics (warden-sgeb).

use std::io::{BufRead as _, PipeWriter, Read as _};
use std::net::TcpListener;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixDatagram;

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

/// An output that refuses every write, as on a full disk: a socket with no peer.
fn unwritable() -> OwnedFd {
    UnixDatagram::unbound().unwrap().into()
}

/// `request api` with its stdout on `stdout`, and with `stderr_closed` a stderr
/// nothing reads.
async fn request_unread(s: &Setup, stdout: impl Into<Stdio>, stderr_closed: bool) -> Output {
    let mut cmd = s.cli.command();
    cmd.args(["request", "api", SECRET_NAME])
        .args(["--for", "15m", "--goal", "call the e2e api"])
        .stdout(stdout)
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
    let mut s = setup().await;
    for stderr_closed in [false, true] {
        if stderr_closed {
            s.change_agent("another").await;
        }
        let out = request_unread(&s, closed(), stderr_closed).await;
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

/// Checks that `out` is an error that says `done` was done, so that an agent does
/// not repeat it or ask the owner again.
#[track_caller]
fn assert_done_but_unsaid(out: &Output, done: &str) {
    let said = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.contains(done), "{said}");
    assert!(said.contains("do not repeat this command"), "{said}");
    assert!(said.contains("`warden status`"), "{said}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_approved_request_that_cannot_say_so_names_its_grant() {
    let s = setup().await;
    let out = request_unread(&s, unwritable(), false).await;
    let status = text(&s.cli.run(&["status"]).stdout);
    let grant = status
        .split(|c: char| !c.is_ascii_alphanumeric())
        .find(|word| word.len() == 32)
        .unwrap_or_else(|| panic!("no grant in {status}"))
        .to_owned();
    assert_done_but_unsaid(&out, &format!("approved: grant {grant}"));

    // The grant works, and collecting it says the same.
    let body = s
        .cli
        .run(&["http", SECRET_NAME, "GET", &s.upstream.url("/hello")]);
    assert_eq!(body.status.code(), Some(0), "{}", text(&body.stderr));
    let collected = s
        .cli
        .command()
        .args(["request", "collect", &grant])
        .stdout(unwritable())
        .output()
        .unwrap();
    assert_done_but_unsaid(&collected, &format!("approved: grant {grant}"));
}

/// A broker that gives one release step's `answer`, whatever it is asked.
fn release_broker(answer: String) -> url::Url {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut request = BufReader::new(stream);
        let mut length = 0;
        loop {
            let mut line = String::new();
            request.read_line(&mut line).unwrap();
            let line = line.trim_end().to_ascii_lowercase();
            if line.is_empty() {
                break;
            }
            if let Some(value) = line.strip_prefix("content-length:") {
                length = value.trim().parse().unwrap();
            }
        }
        request.read_exact(&mut vec![0; length]).unwrap();
        write!(
            request.get_mut(),
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
             connection: close\r\n\r\n{answer}",
            answer.len()
        )
        .unwrap();
    });
    url.parse().unwrap()
}

#[test]
fn a_release_step_that_cannot_say_it_is_done_says_so_in_its_error() {
    const GRANT: &str = "0123456789abcdef0123456789abcdef";
    const REPOSITORY: &str = "example-owner/example-repo";
    let commit = "a".repeat(40);
    let sums = tempfile::NamedTempFile::new().unwrap();
    let steps = [
        (
            &["tag", REPOSITORY, "v1.2.3"][..],
            format!(r#""tag":"v1.2.3","object":"{commit}","commit":"{commit}""#),
            format!("tag v1.2.3 object {commit}"),
        ),
        (
            &[
                "sign-manifest",
                REPOSITORY,
                "v1.2.3",
                sums.path().to_str().unwrap(),
            ],
            r#""name":"SUMS","signature_name":"SUMS.sig","sha256":"00ff""#.to_owned(),
            "signature SUMS.sig".to_owned(),
        ),
        (
            &["publish", REPOSITORY, "v1.2.3"],
            r#""tag":"v1.2.3""#.to_owned(),
            "published v1.2.3".to_owned(),
        ),
    ];
    for (args, answer, done) in steps {
        let server = release_broker(format!(r#"{{"grant_id":"{GRANT}",{answer}}}"#));
        let out = Cli::new(&server, "e2e", format!("wdn_{}", "A".repeat(43)))
            .command()
            .arg("release")
            .args(args)
            .stdout(unwritable())
            .output()
            .unwrap();
        assert_done_but_unsaid(&out, &done);
        assert!(text(&out.stderr).contains(GRANT), "{}", text(&out.stderr));
    }
}

#[test]
fn setup_claude_runs_its_commands_when_stdout_is_closed() {
    let server = "http://127.0.0.1:9".parse().unwrap();
    let cli = Cli::new(&server, "e2e", "unused".to_owned());
    let ran = cli.root.path().join("ran");
    let claude = cli.root.path().join("claude");
    // It has an earlier release's plugin, turned off, and records every command that
    // changes something, with the directory it runs in.
    let script = format!(
        r#"#!/bin/sh
case "$*" in
"plugin marketplace list --json")
    echo '[{{"name":"warden","source":"github","repo":"caldrin-dev/warden","ref":"v0.1.0"}}]' ;;
"plugin list --json")
    echo '[{{"id":"warden@warden","scope":"user","enabled":false}}]' ;;
*) echo "$PWD $*" >> '{}' ;;
esac
"#,
        ran.display()
    );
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
    let add = format!(
        "/ plugin marketplace add caldrin-dev/warden#v{} --scope user",
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(
        fs::read_to_string(ran).unwrap().lines().collect::<Vec<_>>(),
        [
            "/ plugin marketplace remove warden --scope user",
            &add,
            "/ plugin install warden@warden --scope user",
            "/ plugin disable warden@warden --scope user",
        ]
    );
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
