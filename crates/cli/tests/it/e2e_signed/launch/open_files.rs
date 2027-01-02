//! The limit on open files of a tool: real launcher and sandboxed tool, with a scripted broker.

use std::process::Stdio;

use rustix::process::{Resource, getrlimit};
use serde_json::json;
use ssh_key::Algorithm;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    process::Command,
};
use warden_broker::testkit::{HttpsUpstream, upstream::Scripted, wait::within_hang};

use super::{
    Scenario, SignedCli, approved, credential::registers, now, script_result, setup, stream,
    wait_for_registration,
};
use crate::common::all_at_once;

const STAND_IN: &str = "limit-fixture";

/// The tool: says what it was given, and makes one call so that its launch ends well.
async fn tool() {
    let limit = getrlimit(Resource::Nofile);
    let given: Vec<_> = std::env::args().skip_while(|arg| arg != "--").collect();
    let said = json!({"soft": limit.current, "hard": limit.maximum, "args": given,
        "env": std::env::vars().collect::<Vec<_>>()});
    println!("\nsaid {said}");
    let (mut connection, address) = stream::connect(false).await;
    let call = format!("GET /v1/jobs HTTP/1.1\r\nHost: {address}\r\nAccept: */*\r\n\r\n");
    connection.write_all(call.as_bytes()).await.unwrap();
    connection.flush().await.unwrap();
    // The launcher can close the connection without the end of the TLS stream.
    let _ = connection.read_to_string(&mut String::new()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tool_has_the_limit_on_open_files_that_its_launcher_was_started_with() {
    if std::env::args().any(|arg| arg == STAND_IN) {
        return tool().await;
    }
    let Some(hard) = getrlimit(Resource::Nofile).maximum else {
        return check([Some(256), Some(5003), None], None).await;
    };
    check([Some(256), Some(5003), Some(hard)], Some(hard)).await;
}

/// Launch the tool from a launcher with each of the soft limits `soft`. `None` is no limit.
async fn check(soft: [Option<u64>; 3], hard: Option<u64>) {
    all_at_once(soft, |soft| async move {
        let cli = SignedCli::new(&warden_broker::test_keys::random_key(Algorithm::Ed25519));
        let broker = HttpsUpstream::start().await;
        let checkout = setup(&cli, &broker);
        let end = now() + 300;
        let gate = registers(&broker, end);
        let limit = soft.map_or_else(|| "unlimited".to_owned(), |limit| limit.to_string());
        let launcher = launcher(&cli, &checkout, &limit);
        let asked = within_hang("the registration", wait_for_registration(&broker)).await;
        let asked = serde_json::from_slice(&asked.body).unwrap();
        let operation = approved(asked, end, Scenario::OnDemand);
        script_result(&broker, Scenario::OnDemand, &operation);
        broker.script_route("/v1/launch/close", Scripted::status(204));
        gate.open();
        let output = within_hang("the end", launcher.wait_with_output()).await;
        let output = output.unwrap();
        assert!(output.status.success(), "{output:?}");
        let output = String::from_utf8(output.stdout).unwrap();
        let said = output.lines().find_map(|line| line.strip_prefix("said "));
        let said: serde_json::Value = serde_json::from_str(said.unwrap()).unwrap();
        assert_eq!(said["soft"], json!(soft));
        assert_eq!(said["hard"], json!(hard));
        // The launcher hands the limit to its own first step only.
        assert_eq!(said["args"], json!(["--", STAND_IN]));
        let env = said["env"].as_array().unwrap();
        assert!(env.iter().any(|pair| pair[0] == "NOMAD_ADDR"), "{env:?}");
        assert!(env.iter().all(|pair| pair[1] != limit), "{env:?}");
    })
    .await;
}

fn launcher(cli: &SignedCli, checkout: &std::path::Path, limit: &str) -> tokio::process::Child {
    let enrolled = cli.config_path().with_file_name("launch.toml");
    let this = std::env::current_exe().unwrap().canonicalize().unwrap();
    let test = concat!(
        "e2e_signed::launch::open_files::",
        "a_tool_has_the_limit_on_open_files_that_its_launcher_was_started_with"
    );
    let args = ["--exact", "--nocapture", test, "--", STAND_IN];
    let tool = format!(
        "tool = {{ path = '{}', args = {args:?} }}\n",
        this.display()
    );
    let tools = std::fs::read_to_string(&enrolled).unwrap() + &tool;
    std::fs::write(enrolled, tools).unwrap();
    let warden = cli.command();
    let mut command = Command::new("/bin/sh");
    for (name, value) in warden.get_envs() {
        match value {
            Some(value) => command.env(name, value),
            None => command.env_remove(name),
        };
    }
    command
        .args(["-c", r#"ulimit -S -n "$1" && shift && exec "$@""#, "sh"])
        .arg(limit)
        .arg(warden.get_program())
        .args(warden.get_args())
        .args(["launch", "--goal", "list jobs", "--", "tool"])
        .current_dir(checkout)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap()
}
