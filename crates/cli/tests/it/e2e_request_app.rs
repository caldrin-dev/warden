//! End to end: `warden request app` from the real binary against an in-process broker, with a key
//! and a proof that `ssh-keygen` made.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use serde_json::json;
use warden_broker::testkit::{CapturingNotifier, TestBroker};
use warden_broker_proto::{AppRole, ENROLMENT_NAMESPACE, Window, enrolment_message};

use crate::common::{Cli, broker_and_cli as setup, exited, scripted_broker};

const EXIT_ERROR: i32 = 1;
const EXIT_USAGE: i32 = 64;

fn ssh_keygen(args: &[&str]) -> Output {
    let out = Command::new("ssh-keygen")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    exited(&out, 0);
    out
}

/// The path of a new private key of `kind` in the CLI's directory; its public half is beside it.
fn new_key(cli: &Cli, kind: &str) -> PathBuf {
    let path = cli.root.path().join(format!("app_{kind}"));
    let file = path.to_str().unwrap();
    ssh_keygen(&["-q", "-t", kind, "-N", "", "-C", "desk", "-f", file]);
    path
}

fn public(key: &std::path::Path) -> String {
    key.with_extension("pub").to_str().unwrap().to_owned()
}

/// `warden request app desk-app` as `role`, with the public half of `key` and `more`.
fn request(cli: &Cli, role: &str, key: &std::path::Path, more: &[&str]) -> Command {
    let mut command = cli.command();
    command
        .args(["request", "app", "desk-app", "--role", role])
        .args(["--public-key", &public(key)])
        .args(more);
    command
}

#[tokio::test(flavor = "multi_thread")]
async fn request_app_prints_the_exact_message() {
    let (broker, cli) = setup().await;
    let app = "desk-app".parse().unwrap();
    for kind in ["ed25519", "ecdsa"] {
        let key = new_key(&cli, kind);
        let listed = ssh_keygen(&["-l", "-E", "sha256", "-f", &public(&key)]);
        let listed = String::from_utf8(listed.stdout).unwrap();
        let fingerprint = listed.split(' ').nth(1).unwrap();
        for role in [AppRole::Launcher, AppRole::ApprovalScreen] {
            let print = &["--print-message"];
            let out = request(&cli, role.as_str(), &key, print).output().unwrap();
            exited(&out, 0);
            let expected = enrolment_message(&broker.state().audience, &app, role, fingerprint);
            assert_eq!(out.stdout, expected.as_bytes());
        }
    }
    assert_eq!(broker.capture.rung().len(), 0);
}

/// Ask with what `ssh-keygen` signed, and return what the command said once the owner approved.
async fn asked_with(broker: &TestBroker, cli: &Cli, key: &std::path::Path, proof: &str) -> String {
    let more = ["--proof", proof, "--for", "30d", "--goal", "Use my desk"];
    let asking = request(cli, "approval_screen", key, &more)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let token = CapturingNotifier::token(&broker.capture.next().await);
    let approved = broker.approve(&token, Window::D30).await;
    assert!(approved.status.is_success(), "{}", approved.body);
    let (stdout, stderr) = exited(&asking.wait_with_output().unwrap(), 0);
    format!("{stdout}{stderr}")
}

#[tokio::test(flavor = "multi_thread")]
async fn request_app_sends_a_proof_made_by_ssh_keygen() {
    let (broker, cli) = setup().await;
    let key = new_key(&cli, "ed25519");
    let printed = request(&cli, "approval_screen", &key, &["--print-message"])
        .output()
        .unwrap();
    let message = cli.root.path().join("message");
    fs::write(&message, &printed.stdout).unwrap();
    let message = message.to_str().unwrap();
    let file = key.to_str().unwrap();
    ssh_keygen(&[
        "-q",
        "-Y",
        "sign",
        "-n",
        ENROLMENT_NAMESPACE,
        "-f",
        file,
        message,
    ]);
    let armored = format!("{message}.sig");
    // As the page on trusted apps makes it: the lines between the first and the last, in one.
    let text = fs::read_to_string(&armored).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let blob = cli.root.path().join("blob");
    fs::write(&blob, lines[1..lines.len() - 1].concat()).unwrap();

    for proof in [armored.as_str(), blob.to_str().unwrap()] {
        let said = asked_with(&broker, &cli, &key, proof).await;
        let approved = "approved: trust desk-app as an approval screen, until ";
        assert!(said.contains(approved), "{said}");
        assert!(!said.contains("warden launch"), "{said}");
    }
    assert_eq!(broker.audit_events("trusted_app_enabled").await.len(), 2);

    // The same proof is not one for the other role, and the owner is not asked.
    let more = ["--proof", &armored, "--for", "30d", "--goal", "Use my desk"];
    let refused = request(&cli, "launcher", &key, &more).output().unwrap();
    let (_, stderr) = exited(&refused, EXIT_ERROR);
    assert!(stderr.contains("the proof is not a signature"), "{stderr}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_waiting_request_app_is_listed_by_status() {
    let (broker, cli) = setup().await;
    let app = warden_broker::testkit::TrustedAppKey::new(&broker, "desk-app");
    let asked = app.ask(AppRole::Launcher, Window::D30);
    broker.create_request("build-agent", asked).await;
    let (stdout, _) = exited(&cli.run(&["status"]), 0);
    let line = format!(
        "app desk-app --role launcher with key {} for 30d  request ",
        app.fingerprint()
    );
    assert!(stdout.contains(&line), "{stdout}");
}

#[test]
fn request_app_refuses_an_older_broker() {
    let info = json!({"protocols": ["warden-request-v1"],
        "audience": "40ad20029e94984d193159667b296d8a"});
    let asks: [&[&str]; 2] = [
        &["--print-message"],
        &["--proof", "proof", "--for", "1d", "--goal", "Use my desk"],
    ];
    for more in asks {
        let (cli, broker) = scripted_broker(vec![("200 OK", info.clone())]);
        let key = new_key(&cli, "ed25519");
        // Only the broker checks more of it than how it begins: `SSHSIG`.
        fs::write(cli.root.path().join("proof"), "U1NIU0lH").unwrap();
        let out = request(&cli, "launcher", &key, more).output().unwrap();
        let (stdout, stderr) = exited(&out, EXIT_ERROR);
        assert!(stderr.contains("this broker is too old"), "{stderr}");
        assert_eq!(stdout, "");
        assert_eq!(broker.join().unwrap(), ["GET /v1/info"]);
    }
}

#[test]
fn request_app_says_what_is_wrong_with_a_file_before_it_asks_anyone() {
    // It answers nothing, so a call to it would fail in another way.
    let (cli, broker) = scripted_broker(vec![]);
    let key = new_key(&cli, "ed25519");
    let cut = cli.root.path().join("cut");
    fs::write(&cut, "-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n").unwrap();
    fs::write(cli.root.path().join("empty"), "\n").unwrap();
    for proof in ["cut", "empty", "missing", "app_ed25519"] {
        let more = ["--proof", proof, "--for", "1d", "--goal", "Use my desk"];
        let out = request(&cli, "launcher", &key, &more).output().unwrap();
        let (_, stderr) = exited(&out, EXIT_ERROR);
        assert!(stderr.contains(proof), "{proof}: {stderr}");
        assert!(!stderr.contains("OPENSSH PRIVATE KEY"), "{stderr}");
    }
    let more = ["--proof", "missing", "--for", "1d", "--goal", "Use my desk"];
    let out = request(&cli, "launcher", &key, &more).output().unwrap();
    let (_, stderr) = exited(&out, EXIT_ERROR);
    assert!(stderr.contains("proof file missing"), "{stderr}");
    assert!(!stderr.contains("data file"), "{stderr}");
    // The private key in place of the public one.
    let out = cli
        .command()
        .args(["request", "app", "desk-app", "--role", "launcher"])
        .args(["--print-message", "--public-key", key.to_str().unwrap()])
        .output()
        .unwrap();
    let (_, stderr) = exited(&out, EXIT_ERROR);
    assert!(stderr.contains("holds a private key"), "{stderr}");

    // Printing asks nobody, so it takes nothing that only a request has.
    for more in [
        &["--print-message", "--proof", "cut"][..],
        &["--print-message", "--for", "1d"],
        &["--print-message", "--goal", "Use my desk"],
        &["--print-message", "--session", "desk"],
        &[
            "--print-message",
            "--link",
            "https://warden.example.ts.net/x",
        ],
        &["--proof", "cut"],
        &[],
    ] {
        let out = request(&cli, "launcher", &key, more).output().unwrap();
        exited(&out, EXIT_USAGE);
    }
    let out = request(&cli, "approver", &key, &["--print-message"])
        .output()
        .unwrap();
    let (_, stderr) = exited(&out, EXIT_USAGE);
    assert!(stderr.contains("approval_screen"), "{stderr}");
    assert_eq!(broker.join().unwrap(), [] as [String; 0]);
}
