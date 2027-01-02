//! The credential of a launch: real launcher, signing agent and sandboxed tool, with a scripted
//! broker.

use std::{path::Path, process::Stdio};

use serde_json::json;
use ssh_key::Algorithm;
use tokio::{
    io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader},
    process::Command,
};
use warden_broker::testkit::{
    HttpsUpstream,
    upstream::{Gate, Scripted},
    wait::within_hang,
};

use super::{
    CREDENTIAL, Scenario, SignedCli, approved, assert_caller, launch_command, now, script_result,
    setup, stream, wait_for_registration,
};

/// Have `broker` register the next launch once the gate opens.
pub(super) fn registers(broker: &HttpsUpstream, end: i64) -> Gate {
    let gate = Gate::new();
    let registered = json!({"origin":"https://cluster.invalid","end_before":end,
        "credential":CREDENTIAL.as_str()});
    broker.script_route(
        "/v1/launch/register",
        Scripted::with_body(200, registered.to_string()).held_by(&gate),
    );
    gate
}

#[tokio::test]
async fn a_launch_makes_calls_without_the_signing_agent() {
    let mut cli = SignedCli::new(&warden_broker::test_keys::random_key(Algorithm::Ed25519));
    let broker = HttpsUpstream::start().await;
    let checkout = setup(&cli, &broker);
    let end = now() + 300;
    let gate = registers(&broker, end);
    let launcher = launch_command(&cli, &checkout, Scenario::Sequential)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let registration = within_hang("the registration", wait_for_registration(&broker)).await;
    // It is signed already, and nothing else can be from now on.
    cli.agent.child.kill().unwrap();
    cli.agent.child.wait().unwrap();
    assert!(std::os::unix::net::UnixStream::connect(&cli.agent.socket).is_err());
    let asked: warden_broker_proto::launch::Register =
        serde_json::from_slice(&registration.body).unwrap();
    for _ in 0..2 {
        let operation = approved(asked.clone(), end, Scenario::Sequential);
        script_result(&broker, Scenario::Sequential, &operation);
    }
    broker.script_route("/v1/launch/close", Scripted::status(204));
    gate.open();
    let output = within_hang("the end", launcher.wait_with_output()).await;
    let output = output.unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"[][]");

    let calls = broker.received();
    assert_eq!(calls.len(), 6);
    for call in &calls {
        assert_caller(&call.path_and_query, &call.headers, false);
    }
}

/// The arguments and environment of a process of this user.
async fn shown_by_ps(pid: u32) -> String {
    let output = Command::new("/bin/ps")
        .args(["-Eww", "-o", "command=", "-p", &pid.to_string()])
        .output();
    let output = output.await.unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The tool. It prints what it was given, makes one call and prints the answer.
async fn tool() {
    for (name, value) in std::env::vars_os() {
        println!("given {name:?} {value:?}");
    }
    println!("given {:?}", std::env::args_os().collect::<Vec<_>>());
    let (mut connection, address) = stream::connect(false).await;
    let call = format!("GET /v1/jobs HTTP/1.1\r\nHost: {address}\r\nAccept: */*\r\n\r\n");
    connection.write_all(call.as_bytes()).await.unwrap();
    connection.flush().await.unwrap();
    println!("\nasked by {}", std::process::id());
    let mut answer = String::new();
    // The launcher can close the connection without the end of the TLS stream.
    let _ = connection.read_to_string(&mut answer).await;
    println!("\n{answer}");
}

fn tool_command(cli: &SignedCli, checkout: &Path) -> Command {
    let tools = cli.config_path().with_file_name("launch.toml");
    let this = std::env::current_exe().unwrap().canonicalize().unwrap();
    let enrolled = std::fs::read_to_string(&tools).unwrap();
    std::fs::write(tools, format!("{enrolled}tool = '{}'\n", this.display())).unwrap();
    let mut command = Command::from(cli.command());
    command
        .current_dir(checkout)
        .env("RUST_BACKTRACE", "1")
        .env("RUST_LOG", "trace")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .args(["launch", "--goal", "list jobs", "--", "tool"])
        .args(["the_credential_is_in_no_environment_argument_or_log"])
        .args(["--nocapture", "show-fixture"]);
    command
}

#[tokio::test]
async fn the_credential_is_in_no_environment_argument_or_log() {
    if std::env::args().any(|arg| arg == "show-fixture") {
        tool().await;
        return;
    }
    // Also when the launch ends in errors, which say what the broker refused.
    for is_refused in [false, true] {
        let cli = SignedCli::new(&warden_broker::test_keys::random_key(Algorithm::Ed25519));
        let broker = HttpsUpstream::start().await;
        let checkout = setup(&cli, &broker);
        let end = now() + 300;
        let gate = registers(&broker, end);
        let mut launcher = tool_command(&cli, &checkout).spawn().unwrap();
        let registration = within_hang("the registration", wait_for_registration(&broker)).await;
        let asked = serde_json::from_slice(&registration.body).unwrap();
        let created = json!({"operation_b64":approved(asked, end, Scenario::OnDemand),
            "status":"approved"});
        let created = Scripted::with_body(200, created.to_string());
        broker.script_route("/v1/launch/create", created);
        let (answer, close) = if is_refused {
            (Scripted::status(403), 401)
        } else {
            let reply = r#"{"status":200,"headers":[],"body_b64":"W10="}"#;
            (Scripted::with_body(200, reply), 204)
        };
        let under_way = Gate::new();
        broker.script_route("/v1/launch/use", answer.held_by(&under_way));
        broker.script_route("/v1/launch/close", Scripted::status(close));
        gate.open();

        // While the launcher holds the credential and the tool runs.
        let mut stdout = BufReader::new(launcher.stdout.take().unwrap());
        let mut said = String::new();
        let mark = "asked by ";
        within_hang("the call", async {
            while !said.contains(mark) {
                assert_ne!(stdout.read_line(&mut said).await.unwrap(), 0, "{said}");
            }
            while broker.received().len() < 3 {
                tokio::task::yield_now().await;
            }
        })
        .await;
        let (_, pid) = said.trim_end().rsplit_once(mark).unwrap();
        let of_tool = shown_by_ps(pid.parse().unwrap()).await;
        let of_launcher = shown_by_ps(launcher.id().unwrap()).await;
        // Both are seen whole, so that what they lack is not there.
        assert!(of_tool.contains("NOMAD_ADDR=") && of_tool.contains("show-fixture"));
        assert!(of_launcher.contains("RUST_BACKTRACE=") && of_launcher.contains("list jobs"));
        assert!(said.contains("given \"NOMAD_ADDR\""));
        let is_written = cli.wrote(&CREDENTIAL);

        under_way.open();
        within_hang("the end of the tool", stdout.read_to_string(&mut said))
            .await
            .unwrap();
        let output = within_hang("the end", launcher.wait_with_output()).await;
        let output = output.unwrap();
        let errors = String::from_utf8_lossy(&output.stderr);
        for (what, text) in [
            ("the tool", &*of_tool),
            ("the launcher", &*of_launcher),
            ("the output", &*said),
            ("the errors", &*errors),
        ] {
            assert!(!text.contains(&**CREDENTIAL), "{what} has the credential");
        }
        assert!(!is_written && !cli.wrote(&CREDENTIAL), "a file has it");
        assert_eq!(output.status.success(), !is_refused, "{errors}");
        assert_eq!(errors.contains("403"), is_refused, "{errors}");
        // The launcher had it all the time.
        let calls = broker.received();
        let shown = format!("WardenLaunch {}", *CREDENTIAL);
        assert!(calls[2].headers["authorization"] == shown.as_str());
    }
}
