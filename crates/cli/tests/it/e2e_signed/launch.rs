//! Real launcher, signer, sandboxed client and TLS, with a scripted broker.

use super::{HANG, HttpsUpstream, SignedCli, now};
use crate::common::all_at_once;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::json;
use ssh_key::Algorithm;
use std::{fs, path::PathBuf, process::Command, sync::LazyLock};
use warden_broker::testkit::upstream::{Gate, Scripted};
use warden_broker_proto::{
    launch::Register,
    operation::{self, Operation, Scope},
};

mod agent;
mod asked_ahead;
mod aws;
mod caller;
mod cloudflare;
mod controller;
mod credential;
mod deploy;
mod open_files;
mod rehearsal;
mod relay;
mod stream;
mod tailscale;
mod words;

/// What the scripted brokers give a launch when it registers.
static CREDENTIAL: LazyLock<String> =
    LazyLock::new(|| format!("wdl_{}", warden_broker_proto::Id::random()));

/// The call to `path` with `headers` is made as it must be: the registration by the agent's key or
/// device, and every later call by the credential of the launch alone.
fn assert_caller(path: &str, headers: &hyper::HeaderMap, is_device: bool) {
    let shown: Vec<_> = headers.get_all("authorization").iter().collect();
    let mut names = headers.keys();
    let has_signature = names.any(|name| name.as_str().starts_with("warden-"));
    if path != "/v1/launch/register" {
        let launch = format!("WardenLaunch {}", *CREDENTIAL);
        assert!(shown == [launch.as_str()], "{path}");
        assert!(!has_signature, "{path}");
    } else if is_device {
        assert_eq!(shown, ["WardenDevice build-agent"]);
        assert!(!has_signature);
    } else {
        assert!(!headers.contains_key("authorization"));
        assert!(headers.contains_key("warden-signature"));
    }
}

fn setup(cli: &SignedCli, broker: &HttpsUpstream) -> PathBuf {
    profile(cli, broker.origin().as_str(), broker.ca_pem().as_bytes())
}

/// A new repository at `dir` with the remote `origin`, as git leaves one in all that matters to
/// the launcher, which reads it with the real git.
fn make_repository(dir: &std::path::Path, origin: &str) {
    for sub in ["objects", "refs"] {
        fs::create_dir_all(dir.join(".git").join(sub)).unwrap();
    }
    fs::write(dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let config = format!(
        "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\
         [remote \"origin\"]\n\turl = {origin}\n\
         \tfetch = +refs/heads/*:refs/remotes/origin/*\n"
    );
    fs::write(dir.join(".git/config"), config).unwrap();
}

fn profile(cli: &SignedCli, origin: &str, certificate: &[u8]) -> PathBuf {
    let checkout = cli.root.path().join("checkout");
    make_repository(&checkout, "https://github.com/example/service");
    let profile = cli.config_path().parent().unwrap().to_owned();
    fs::create_dir_all(&profile).unwrap();
    let ca = profile.join("ca.pem");
    fs::write(&ca, certificate).unwrap();
    let public = fs::read_to_string(&cli.public_key).unwrap();
    let (public, _) = public.rsplit_once(' ').unwrap();
    fs::write(cli.config_path(),format!("server = '{origin}'\nagent = 'build-agent'\n[ssh_key]\npublic_key = '{public}'\naudience = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'\n")).unwrap();
    fs::write(profile.join("launch.toml"),format!("checkout = '{}'\nproject = '33333333333333333333333333333333'\nrepository = 'example/service'\ntarget = 'cluster'\nbroker_ca = '{}'\n[tools]\ncurl = '/usr/bin/curl'\n",checkout.canonicalize().unwrap().display(),ca.display())).unwrap();
    checkout
}

fn approved(registration: Register, end: i64, scenario: Scenario) -> String {
    approval(
        registration,
        end,
        scenario,
        "/v1/jobs",
        operation::Transport::Http,
    )
}

fn approval(
    registration: Register,
    end: i64,
    scenario: Scenario,
    path: &str,
    transport: operation::Transport,
) -> String {
    let scope = scope(registration, end);
    bind_ordinary(&scope, scenario, path, transport)
}

fn scope(registration: Register, end: i64) -> Scope {
    let mut scope: Scope = serde_json::from_value(
        serde_json::from_str::<serde_json::Value>(include_str!(
            "../../../../../fuzz/seeds/proxy_operation/nomad"
        ))
        .unwrap()["scope"]
            .clone(),
    )
    .unwrap();
    scope.session = registration.session;
    scope.generation = registration.generation;
    scope.issued = now() - 1;
    scope.dispatch_before = end;
    scope.end_before = end;
    scope.operation = warden_broker_proto::Id::random();
    scope.nonce = warden_broker_proto::Id::random();
    scope
}

fn bind_ordinary(
    scope: &Scope,
    scenario: Scenario,
    path: &str,
    transport: operation::Transport,
) -> String {
    let a = hyper::header::HeaderName::from_static("a");
    let b = hyper::header::HeaderName::from_static("b");
    let one = hyper::header::HeaderValue::from_static("1");
    let two = hyper::header::HeaderValue::from_static("2");
    let three = hyper::header::HeaderValue::from_static("3");
    let accept = hyper::header::ACCEPT;
    let value = hyper::header::HeaderValue::from_static(if scenario == Scenario::Sequential {
        "application/json"
    } else {
        "*/*"
    });
    let repeated = [(&a, &one), (&a, &three), (&accept, &value), (&b, &two)];
    let default_headers = [(&accept, &value)];
    let req = operation::Request {
        method: &hyper::Method::GET,
        transport,
        host: None,
        path_and_query: &path.parse().unwrap(),
        headers: if scenario == Scenario::RepeatedHeaders {
            &repeated
        } else {
            &default_headers
        },
        body: b"",
    };
    STANDARD.encode(Operation::bind(scope, req, now()).unwrap().encode())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scenario {
    OnDemand,
    Changed,
    Refused,
    UnsafeResponse,
    RepeatedHeaders,
    SecondUse,
    Sequential,
}

#[tokio::test]
async fn launch_rejects_unregistered_tools_inputs_and_checkouts_before_registering() {
    let cli = SignedCli::new(&warden_broker::test_keys::random_key(Algorithm::Ed25519));
    let broker = HttpsUpstream::start().await;
    let checkout = setup(&cli, &broker);
    let outside = cli.config_path();
    let checkout_link = checkout.join("outside");
    std::os::unix::fs::symlink(outside, &checkout_link).unwrap();
    for (dir, extra, tool) in [
        (cli.root.path(), vec![], "curl"),
        (checkout.as_path(), vec![], "unknown"),
        (checkout.as_path(), vec!["--input", "outside"], "curl"),
    ] {
        let output = tokio::process::Command::from(cli.command())
            .current_dir(dir)
            .args(["launch", "--goal", "verify launch boundary"])
            .args(extra)
            .args(["--", tool])
            .output()
            .await
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(broker.received().is_empty());
    }
}

#[tokio::test]
async fn ambiguous_or_bearer_profiles_cannot_register_a_launch() {
    let cli = SignedCli::new(&warden_broker::test_keys::random_key(Algorithm::Ed25519));
    let broker = HttpsUpstream::start().await;
    let checkout = setup(&cli, &broker);
    let signed = fs::read_to_string(cli.config_path()).unwrap();
    for config in [
        format!("device = true\n{signed}"),
        format!("server = '{}'\nagent = 'build-agent'\n", broker.origin()),
    ] {
        fs::write(cli.config_path(), config).unwrap();
        let output = tokio::process::Command::from(cli.command())
            .current_dir(&checkout)
            .env("WARDEN_AGENT_KEY", format!("wdn_{}", "a".repeat(43)))
            .args(["launch", "--goal", "verify signed launcher", "--", "curl"])
            .output()
            .await
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(broker.received().is_empty());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn device_launch_uses_serve_and_checks_the_audience_before_dispatch() {
    all_at_once([
        ("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", true),
        ("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", false),
    ], |(audience, matches)| async move {
        let cli = SignedCli::new(&warden_broker::test_keys::random_key(Algorithm::Ed25519));
        let broker = HttpsUpstream::start().await;
        let checkout = setup(&cli, &broker);
        fs::write(
            cli.config_path(),
            format!(
                "server = '{}'\nagent = 'build-agent'\ndevice = true\n",
                broker.origin()
            ),
        )
        .unwrap();
        broker.script_route(
            "/v1/info",
            Scripted::with_body(200, json!({"protocols":[],"audience":audience}).to_string()),
        );
        let gate = Gate::new();
        let end = now() + 300;
        broker.script_route(
            "/v1/launch/register",
            Scripted::with_body(
                200,
                json!({"origin":"https://cluster.invalid","end_before":end,"credential":CREDENTIAL.as_str()}).to_string(),
            )
            .held_by(&gate),
        );
        let mut command = launch_command(&cli, &checkout, Scenario::RepeatedHeaders);
        command.env_remove("SSH_AUTH_SOCK");
        let output = command.output();
        tokio::pin!(output);
        let registered = tokio::select! {
            result = &mut output => panic!("registration failed: {:?}",result.unwrap()),
            req = tokio::time::timeout(HANG,wait_for_registration(&broker))=>req.unwrap(),
        };
        let operation = approved(
            serde_json::from_slice(&registered.body).unwrap(),
            end,
            Scenario::RepeatedHeaders,
        );
        script_result(&broker, Scenario::RepeatedHeaders, &operation);
        broker.script_route("/v1/launch/close", Scripted::status(204));
        gate.open();
        let result = tokio::time::timeout(HANG, output).await.unwrap().unwrap();
        assert_eq!(result.status.success(), matches, "{result:?}");
        let calls = broker.received();
        assert_eq!(calls[0].path_and_query, "/v1/info");
        assert!(!calls[0].headers.contains_key("authorization"));
        let mut routes = vec!["/v1/launch/register", "/v1/launch/create"];
        if matches {
            routes.extend(["/v1/launch/status", "/v1/launch/use"]);
            assert_eq!(result.stdout, b"[]");
        }
        routes.push("/v1/launch/close");
        assert_eq!(calls.len(), 1 + routes.len());
        for (call, path) in calls[1..].iter().zip(routes) {
            assert_eq!(call.path_and_query, path);
            assert_caller(path, &call.headers, true);
        }
    })
    .await;
}

fn script_result(broker: &HttpsUpstream, scenario: Scenario, operation: &str) {
    let status = if matches!(scenario, Scenario::Refused | Scenario::RepeatedHeaders) {
        "pending"
    } else {
        "approved"
    };
    broker.script_route(
        "/v1/launch/create",
        Scripted::with_body(
            200,
            json!({"operation_b64":operation,"status":status}).to_string(),
        ),
    );
    if status == "pending" {
        let decision = if scenario == Scenario::Refused {
            "denied"
        } else {
            "approved"
        };
        broker.script_route(
            "/v1/launch/status",
            Scripted::with_body(
                200,
                json!({"operation_b64": operation,"status":decision}).to_string(),
            ),
        );
    }
    if !matches!(scenario, Scenario::Changed | Scenario::Refused) {
        let headers = if scenario == Scenario::UnsafeResponse {
            json!([["set-cookie", "YQ=="]])
        } else {
            json!([])
        };
        broker.script_route(
            "/v1/launch/use",
            Scripted::with_body(
                200,
                json!({"status":200,"headers":headers,"body_b64":"W10="}).to_string(),
            ),
        );
    }
}

async fn exercise(scenario: Scenario) -> (std::process::Output, Vec<String>) {
    let cli = SignedCli::new(&warden_broker::test_keys::random_key(Algorithm::Ed25519));
    let broker = HttpsUpstream::start().await;
    let checkout = setup(&cli, &broker);
    let gate = Gate::new();
    let end = now() + 300;
    broker.script_route(
        "/v1/launch/register",
        Scripted::with_body(
            200,
            json!({"origin":"https://cluster.invalid","end_before":end,"credential":CREDENTIAL.as_str()}).to_string(),
        )
        .held_by(&gate),
    );
    let mut command = launch_command(&cli, &checkout, scenario);
    if scenario == Scenario::OnDemand {
        command.args(["-H", "Accept-Encoding: gzip"]);
    }
    let output = command.output();
    tokio::pin!(output);
    let received = tokio::select! {
        result = &mut output => panic!("registration failed: {:?}",result.unwrap()),
        req = tokio::time::timeout(HANG,wait_for_registration(&broker))=>req.unwrap(),
    };
    assert_eq!(received.path_and_query, "/v1/launch/register");
    let registration: Register = serde_json::from_slice(&received.body).unwrap();
    let operation = approved(registration.clone(), end, scenario);
    script_result(&broker, scenario, &operation);
    if scenario == Scenario::Sequential {
        script_result(
            &broker,
            scenario,
            &approved(registration.clone(), end, scenario),
        );
    }
    broker.script_route("/v1/launch/close", Scripted::status(204));
    gate.open();
    let output = tokio::time::timeout(HANG, output).await.unwrap().unwrap();
    let calls = broker.received();
    for call in &calls {
        assert_caller(&call.path_and_query, &call.headers, false);
    }
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&calls.last().unwrap().body).unwrap()["generation"],
        registration.generation.as_str()
    );
    (
        output,
        calls.into_iter().map(|c| c.path_and_query).collect(),
    )
}

async fn wait_for_registration(broker: &HttpsUpstream) -> warden_broker::testkit::Received {
    let mut poll = tokio::time::interval(std::time::Duration::from_millis(5));
    loop {
        if let Some(first) = broker
            .received()
            .iter()
            .find(|r| r.path_and_query != "/v1/info")
        {
            return first.clone();
        }
        poll.tick().await;
    }
}

fn launch_command(
    cli: &SignedCli,
    checkout: &std::path::Path,
    scenario: Scenario,
) -> tokio::process::Command {
    let mut command = tokio::process::Command::from(cli.command());
    let upfront = !matches!(scenario, Scenario::OnDemand | Scenario::Sequential);
    if upfront {
        let headers = if scenario == Scenario::RepeatedHeaders {
            json!([["a", "MQ=="], ["b", "Mg=="], ["a", "Mw=="]])
        } else {
            json!([])
        };
        fs::write(checkout.join("request.json"), json!({"transport":"http","method":"GET","path_and_query":"/v1/jobs","headers":headers,"body_b64":""}).to_string()).unwrap();
        command.arg("request");
    }
    command
        .current_dir(checkout)
        .kill_on_drop(true)
        .args(["launch", "--goal", "list jobs"]);
    if upfront {
        command.args(["--operation", "request.json"]);
    }
    command.args([
        "--",
        "curl",
        "-q",
        "-fsS",
        "-H",
        if scenario == Scenario::Sequential {
            "Accept: application/json"
        } else {
            "Accept:"
        },
        "-H",
        "User-Agent:",
        if scenario == Scenario::Changed {
            "https://cluster.invalid/v1/jobs?namespace=other"
        } else {
            "https://cluster.invalid/v1/jobs"
        },
    ]);
    if scenario == Scenario::RepeatedHeaders {
        command.args(["-H", "A: 1", "-H", "B: 2", "-H", "A: 3"]);
    }
    if matches!(scenario, Scenario::SecondUse | Scenario::Sequential) {
        command.arg("https://cluster.invalid/v1/jobs");
    }
    command
}

#[tokio::test]
async fn pending_approval_keeps_interleaved_header_values_in_order() {
    let (output, calls) = exercise(Scenario::RepeatedHeaders).await;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"[]");
    assert_eq!(
        calls,
        [
            "/v1/launch/register",
            "/v1/launch/create",
            "/v1/launch/status",
            "/v1/launch/use",
            "/v1/launch/close"
        ]
    );
}

#[tokio::test]
async fn second_upfront_use_fails_without_a_second_dispatch() {
    let (output, calls) = exercise(Scenario::SecondUse).await;
    assert!(!output.status.success());
    assert_eq!(
        calls,
        [
            "/v1/launch/register",
            "/v1/launch/create",
            "/v1/launch/use",
            "/v1/launch/close"
        ]
    );
}

#[tokio::test]
async fn sequential_requests_need_separate_approvals() {
    let (output, calls) = exercise(Scenario::Sequential).await;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"[][]");
    assert_eq!(
        calls,
        [
            "/v1/launch/register",
            "/v1/launch/create",
            "/v1/launch/use",
            "/v1/launch/create",
            "/v1/launch/use",
            "/v1/launch/close"
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_preflight_never_contacts_the_broker() {
    all_at_once([
        ("x-nomad-token", "http", 0, 4),
        ("authorization", "http", 0, 4),
        ("user-agent", "web_socket", 0, 4),
        ("user-agent", "http", 1_048_577, 4),
        ("user-agent", "http", 0, 33),
        ("user-agent", "http", 1_048_576, 32),
    ], |(name, transport, bytes, method_len)| async move {
    let cli = SignedCli::new(&warden_broker::test_keys::random_key(Algorithm::Ed25519));
    let broker = HttpsUpstream::start().await;
    let checkout = setup(&cli, &broker);
        let mut command = launch_command(&cli, &checkout, Scenario::Changed);
        let descriptor = json!({"transport":transport,"method":"X".repeat(method_len),"path_and_query":"/v1/jobs","headers":[[name,"YQ=="]],"body_b64":STANDARD.encode(vec![0;bytes])});
        fs::write(checkout.join("request.json"), descriptor.to_string()).unwrap();
        let output = command.output().await.unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        if bytes == 1_048_576 {
            // The fixture has no scripted approval. Reaching registration
            // proves the inclusive limit while avoiding a large upload.
            assert_eq!(broker.received()[0].path_and_query, "/v1/launch/register");
        } else {
            assert!(broker.received().is_empty());
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn termination_closes_the_generation_and_preserves_the_primary_error() {
    all_at_once([false, true], |during_use| async move {
        terminate_held_request(during_use).await;
    })
    .await;
}

async fn terminate_held_request(during_use: bool) {
    use rustix::process::{Pid, Signal, kill_process};
    use std::process::Stdio;
    let cli = SignedCli::new(&warden_broker::test_keys::random_key(Algorithm::Ed25519));
    let broker = HttpsUpstream::start().await;
    let checkout = setup(&cli, &broker);
    let gate = Gate::new();
    let end = now() + 300;
    broker.script_route(
        "/v1/launch/register",
        Scripted::with_body(
            200,
            json!({"origin":"https://cluster.invalid","end_before":end,"credential":CREDENTIAL.as_str()}).to_string(),
        )
        .held_by(&gate),
    );
    let child = launch_command(&cli, &checkout, Scenario::OnDemand)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = Pid::from_raw(child.id().unwrap().try_into().unwrap()).unwrap();
    let registration = tokio::time::timeout(HANG, wait_for_registration(&broker))
        .await
        .unwrap();
    let mut expected = vec!["/v1/launch/register"];
    let pending = Gate::new();
    if during_use {
        // warden-wnic.21: cancellation must interrupt an outstanding use.
        let op = approved(
            serde_json::from_slice(&registration.body).unwrap(),
            end,
            Scenario::OnDemand,
        );
        broker.script_route(
            "/v1/launch/create",
            Scripted::with_body(
                200,
                json!({"operation_b64":op,"status":"approved"}).to_string(),
            ),
        );
        broker.script_route("/v1/launch/use", Scripted::status(200).held_by(&pending));
        expected.extend(["/v1/launch/create", "/v1/launch/use"]);
        gate.open();
        tokio::time::timeout(HANG, async {
            let mut poll = tokio::time::interval(std::time::Duration::from_millis(5));
            while broker.received().len() < expected.len() {
                poll.tick().await;
            }
        })
        .await
        .unwrap();
    }
    broker.script_route("/v1/launch/close", Scripted::status(503));
    expected.push("/v1/launch/close");
    kill_process(pid, Signal::TERM).unwrap();
    let output = tokio::time::timeout(HANG, child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    let error = String::from_utf8(output.stderr).unwrap();
    assert_eq!(error.contains("uncertain"), during_use, "{error}");
    let named = error.contains("the outcome is unknown for GET /v1/jobs (only reads)");
    assert_eq!(named, during_use, "{error}");
    assert!(
        error.contains("terminated") && error.contains("unconfirmed"),
        "{error}"
    );
    assert_eq!(
        broker
            .received()
            .iter()
            .map(|r| r.path_and_query.as_str())
            .collect::<Vec<_>>(),
        expected
    );
}

#[tokio::test]
async fn subdirectories_and_multiple_origins_are_not_checkout_identities() {
    let cli = SignedCli::new(&warden_broker::test_keys::random_key(Algorithm::Ed25519));
    let broker = HttpsUpstream::start().await;
    let checkout = setup(&cli, &broker);
    let nested = checkout.join("subdir");
    fs::create_dir(&nested).unwrap();
    let path = cli.config_path().with_file_name("launch.toml");
    let original = fs::read_to_string(&path).unwrap();
    fs::write(&path, original.replace("checkout'", "checkout/subdir'")).unwrap();
    assert!(
        !launch_command(&cli, &nested, Scenario::OnDemand)
            .output()
            .await
            .unwrap()
            .status
            .success()
    );
    fs::write(path, original).unwrap();
    assert!(
        Command::new("/usr/bin/git")
            .env_clear()
            .current_dir(&checkout)
            .args([
                "config",
                "--local",
                "--add",
                "remote.origin.url",
                "https://github.com/example/service"
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        !launch_command(&cli, &checkout, Scenario::OnDemand)
            .output()
            .await
            .unwrap()
            .status
            .success()
    );
    assert!(broker.received().is_empty());
}

#[tokio::test]
async fn unsupported_compression_never_requests_approval() {
    let cli = SignedCli::new(&warden_broker::test_keys::random_key(Algorithm::Ed25519));
    let broker = HttpsUpstream::start().await;
    let checkout = setup(&cli, &broker);
    for header in ["Accept-Encoding: gzip, identity;q=0", "Accept-Encoding: br"] {
        broker.script_route(
            "/v1/launch/register",
            Scripted::with_body(
                200,
                json!({"origin":"https://cluster.invalid","end_before":now()+300,"credential":CREDENTIAL.as_str()}).to_string(),
            ),
        );
        broker.script_route("/v1/launch/close", Scripted::status(204));
        let mut command = launch_command(&cli, &checkout, Scenario::OnDemand);
        let output = command.args(["-H", header]).output().await.unwrap();
        assert!(!output.status.success());
        let requests = broker.received();
        assert_eq!(requests.last().unwrap().path_and_query, "/v1/launch/close");
        assert!(
            !requests
                .iter()
                .any(|req| req.path_and_query == "/v1/launch/create")
        );
    }
}

#[tokio::test]
async fn ordinary_curl_delivers_only_the_approved_reply_and_closes_the_generation() {
    let (output, calls) = exercise(Scenario::OnDemand).await;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"[]");
    assert_eq!(
        calls,
        [
            "/v1/launch/register",
            "/v1/launch/create",
            "/v1/launch/use",
            "/v1/launch/close"
        ]
    );
}

#[tokio::test]
async fn changed_query_cannot_spend_an_upfront_approval() {
    let (output, calls) = exercise(Scenario::Changed).await;
    assert!(!output.status.success() && output.stdout.is_empty());
    assert_eq!(
        calls,
        [
            "/v1/launch/register",
            "/v1/launch/create",
            "/v1/launch/close"
        ]
    );
}

#[tokio::test]
async fn denied_approval_cannot_reach_dispatch() {
    let (output, calls) = exercise(Scenario::Refused).await;
    assert!(!output.status.success() && output.stdout.is_empty());
    assert_eq!(
        calls,
        [
            "/v1/launch/register",
            "/v1/launch/create",
            "/v1/launch/status",
            "/v1/launch/close"
        ]
    );
}

#[tokio::test]
async fn an_unapproved_response_header_withholds_the_body_without_repeating_dispatch() {
    let (output, calls) = exercise(Scenario::UnsafeResponse).await;
    assert!(!output.status.success() && output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("uncertain"));
    assert_eq!(
        calls,
        [
            "/v1/launch/register",
            "/v1/launch/create",
            "/v1/launch/use",
            "/v1/launch/close"
        ]
    );
}
