//! End to end: `warden check` from the real binary against an in-process broker, and what its
//! exit code says.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpListener;
use std::process::{Output, Stdio};

use serde_json::{Value, json};
use warden_broker::testkit::{CapturingNotifier, FakeBackend, TestBroker};
use warden_broker_proto::Window;

use crate::common::{Cli, approve, approved_grant, now, write_private};

const EXIT_ERROR: i32 = 1;
const EXIT_NO_GRANT: i32 = 5;
const EXIT_USAGE: i32 = 64;

async fn setup() -> (TestBroker, Cli) {
    let broker = TestBroker::new().await;
    broker.clock.set(now());
    let secret = FakeBackend::example_api_secret();
    broker.backend.set_api_secret(secret, "not-a-real-secret");
    let key = broker.add_agent("build-agent").await;
    let urls = broker.spawn_behind_serve().await;
    let cli = Cli::new(&urls.api, "build-agent", key);
    (broker, cli)
}

/// Assert the exit code of `out`, and return what it printed.
fn exited(out: &Output, code: i32) -> (String, String) {
    let [stdout, stderr] = [&out.stdout, &out.stderr].map(|b| String::from_utf8_lossy(b).into());
    assert_eq!(out.status.code(), Some(code), "{stdout}{stderr}");
    (stdout, stderr)
}

#[tokio::test(flavor = "multi_thread")]
async fn check_exits_0_only_while_it_is_allowed_for_the_asked_time() {
    let (broker, cli) = setup().await;
    let ssh = |time: &'static str| ["check", "ssh", "pi", "--user", "alice", "--for", time];

    let (stdout, stderr) = exited(&cli.run(&ssh("10m")), EXIT_NO_GRANT);
    assert_eq!(stdout, "needs the owner's approval: ssh alice@pi\n");
    assert!(stderr.contains("warden request"), "{stderr}");
    assert_eq!(broker.capture.rung().len(), 0);

    let asking = cli
        .command()
        .args(["request", "ssh", "pi", "--user", "alice"])
        .args(["--goal", "run the e2e test"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let token = CapturingNotifier::token(&broker.capture.next().await);
    let (stdout, _) = exited(&cli.run(&ssh("10m")), EXIT_NO_GRANT);
    assert!(stdout.starts_with("waiting for the owner"), "{stdout}");
    approve(&broker, &token).await;
    approved_grant(asking).await;

    // The key of the grant on this machine is what the broker is asked about.
    let (stdout, stderr) = exited(&cli.run(&ssh("10m")), 0);
    assert!(stdout.starts_with("allowed until "), "{stdout}");
    assert_eq!(stderr, "");
    exited(&cli.run(&ssh("1d")), EXIT_NO_GRANT);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_grant_just_approved_for_an_hour_covers_an_hour() {
    let (broker, cli) = setup().await;
    let asking = cli
        .command()
        .args(["request", "ssh", "pi", "--user", "alice", "--for", "1h"])
        .args(["--goal", "run the e2e test"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let token = CapturingNotifier::token(&broker.capture.next().await);
    let approved = broker.approve(&token, Window::H1).await;
    assert!(approved.status.is_success(), "{}", approved.body);
    approved_grant(asking).await;
    exited(
        &cli.run(&["check", "ssh", "pi", "--user", "alice", "--for", "1h"]),
        0,
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn check_names_the_methods_and_the_path_as_a_request_does() {
    let (broker, cli) = setup().await;
    let asking = cli
        .command()
        .args(["request", "api", "github", "--methods", "get"])
        .args(["--path", "/v1/", "--goal", "run the e2e test"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let token = CapturingNotifier::token(&broker.capture.next().await);
    approve(&broker, &token).await;
    let asked = asking.wait_with_output().unwrap();
    exited(&asked, 0);
    for (methods, path, code, said) in [
        ("get", "/v1/", 0, "api github GET under /v1/\n"),
        ("Get, get", "/v1/x", 0, "api github GET,GET under /v1/x\n"),
        (
            "get,post",
            "/v1/",
            EXIT_NO_GRANT,
            "api github GET,POST under /v1/\n",
        ),
        (
            "get",
            "/admin/",
            EXIT_NO_GRANT,
            "api github GET under /admin/\n",
        ),
    ] {
        let args = [
            "check",
            "api",
            "github",
            "--methods",
            methods,
            "--path",
            path,
            "--for",
            "1m",
        ];
        let (stdout, _) = exited(&cli.run(&args), code);
        assert!(stdout.ends_with(said), "{stdout}");
    }
    let args = ["check", "api", "github", "--methods", "GET,"];
    exited(&cli.run(&args), EXIT_USAGE);
}

#[tokio::test(flavor = "multi_thread")]
async fn check_takes_a_repository_and_a_release() {
    let (_broker, cli) = setup().await;
    let commit = "1".repeat(40);
    let repository = "example-owner/example-repo";
    for (args, said) in [
        (
            &["check", "github", repository][..],
            "github token for example-owner/example-repo",
        ),
        (
            &[
                "check", "release", repository, "v1.2.3", "--commit", &commit,
            ],
            "release example-owner/example-repo v1.2.3",
        ),
    ] {
        let (stdout, _) = exited(&cli.run(args), EXIT_NO_GRANT);
        assert_eq!(stdout, format!("needs the owner's approval: {said}\n"));
    }
}

#[test]
fn the_help_of_a_request_calls_its_time_the_requested_duration() {
    let url = "http://127.0.0.1:9/".parse().unwrap();
    let cli = Cli::new(&url, "build-agent", format!("wdn_{}", "S".repeat(43)));
    for kind in ["ssh", "api", "signing", "github", "release"] {
        let (stdout, _) = exited(&cli.run(&["request", kind, "--help"]), 0);
        let said = "Requested duration, 1m to 365d";
        assert!(stdout.contains(said), "{kind}: {stdout}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn check_reads_a_list_from_a_file_and_prints_a_line_or_json_for_each() {
    let (_broker, cli) = setup().await;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("needs.json");
    let list = json!([
        {"access": {"kind": "ssh", "target": "pi", "user": "alice"}, "secs": 3600},
        {"access": {"kind": "api", "secret": "github", "methods": ["GET"]}, "secs": 60},
        {"access": {"kind": "ssh", "target": "pi", "user": "alice", "public_key": "none"},
         "secs": 60},
    ]);
    write_private(&file, &list.to_string());
    let file = file.to_str().unwrap();

    let (stdout, _) = exited(&cli.run(&["check", "--file", file]), EXIT_NO_GRANT);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 3, "{stdout}");
    assert_eq!(lines[0], "needs the owner's approval: ssh alice@pi");
    assert_eq!(lines[1], "needs the owner's approval: api github GET");
    assert!(lines[2].starts_with("not possible: ssh alice@pi: "));

    let (stdout, _) = exited(
        &cli.run(&["check", "--json", "--file", file]),
        EXIT_NO_GRANT,
    );
    let answers: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(answers["answers"][2]["answer"], "impossible");
    let (stdout, _) = exited(&cli.run(&["check", "signing", "--json"]), EXIT_NO_GRANT);
    let answers: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(answers, json!({"answers": [{"answer": "needs_approval"}]}));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_check_that_cannot_be_made_is_not_a_missing_permission() {
    let (_broker, cli) = setup().await;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("needs.json");
    write_private(&file, "[]");
    let file = file.to_str().unwrap();
    for args in [
        &["check"][..],
        &["check", "--file", file],
        &["check", "--file", file, "signing"],
        &["check", "signing", "--for", "0m"],
        &["check", "signing", "--goal", "Sign"],
    ] {
        let (stdout, _) = exited(&cli.run(args), EXIT_USAGE);
        assert_eq!(stdout, "", "{args:?}");
    }
    let missing = dir.path().join("missing.json");
    let missing = missing.to_str().unwrap();
    exited(&cli.run(&["check", "--file", missing]), EXIT_ERROR);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_older_broker_is_named_as_the_reason() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let cli = Cli::new(
        &url.parse().unwrap(),
        "build-agent",
        format!("wdn_{}", "S".repeat(43)),
    );
    // It has no such route.
    let broker = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = String::new();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut length = 0;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let lower = line.to_ascii_lowercase();
            if let Some(value) = lower.strip_prefix("content-length:") {
                length = value.trim().parse().unwrap();
            }
            if line == "\r\n" {
                break;
            }
            request.push_str(&line);
        }
        reader.read_exact(&mut vec![0; length]).unwrap();
        let answer = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        stream.write_all(answer.as_bytes()).unwrap();
        request
    });
    let (stdout, stderr) = exited(&cli.run(&["check", "signing"]), EXIT_ERROR);
    let request = broker.join().unwrap();
    assert!(
        request.starts_with("POST /v1/permissions/check "),
        "{request}"
    );
    assert_eq!(stdout, "");
    assert!(stderr.contains("too old to check permissions"), "{stderr}");
}
