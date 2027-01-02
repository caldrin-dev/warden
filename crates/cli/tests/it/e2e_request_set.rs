//! End to end: `warden request --file` from the real binary against an in-process broker. The
//! owner decides each request of the set from the pending screen.

use std::fs;
use std::io::{BufRead as _, BufReader};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::ChildStderr;
use std::sync::Arc;
use std::time::Duration;

use rustix::process::{Pid, Signal, WaitOptions, kill_process, waitpid};
use serde_json::{Value, json};
use warden_broker::audit::AuditEvent;
use warden_broker::requests::HistoryEntry;
use warden_broker::test_wait::within_hang;
use warden_broker::testkit::TestBroker;
use warden_broker_proto::{GrantView, Id, RequestStatus};

use crate::common::{
    Cli, KillOnDrop, STATE_DIR, all_at_once, another_cli, approve, broker_and_cli, exited, now,
    scripted_broker, write_private,
};

mod page;

const EXIT_ERROR: i32 = 1;
const EXIT_NO_GRANT: i32 = 5;
const EXIT_USAGE: i32 = 64;
const EXIT_INTERRUPTED: i32 = 130;

fn ssh() -> Value {
    json!({"access": {"kind": "ssh", "target": "pi", "user": "alice"}, "secs": 900})
}

fn api() -> Value {
    json!({"access": {"kind": "api", "secret": "github", "methods": ["GET"]}, "secs": 900})
}

fn signing() -> Value {
    json!({"access": {"kind": "commit_signing"}, "secs": 900})
}

/// Write the list `needs` where the CLI can read it, and return its path.
fn list(cli: &Cli, needs: &Value) -> String {
    let file = cli.root.path().join("needs.json");
    write_private(&file, &needs.to_string());
    file.to_str().unwrap().to_owned()
}

/// `warden request --file`, waiting for the owner.
struct Asking {
    child: KillOnDrop,
    stderr: BufReader<ChildStderr>,
    /// What it said until it waited.
    said: String,
}

impl Asking {
    /// Start it, and read what it says until the set is made.
    async fn start(cli: &Cli, file: &str) -> Self {
        let mut child = KillOnDrop::spawn(
            cli.command()
                .args(["request", "--json", "--file", file])
                .args(["--goal", "run the e2e test"]),
        );
        let mut stderr = child.stderr();
        let reading = tokio::task::spawn_blocking(move || {
            let mut said = String::new();
            while !said.contains("\nset ") {
                assert_ne!(stderr.read_line(&mut said).unwrap(), 0, "{said}");
            }
            (stderr, said)
        });
        let (stderr, said) = within_hang("the set", reading).await.unwrap();
        Self {
            child,
            stderr,
            said,
        }
    }

    /// The ID after `before` in what it said.
    fn id_after(&self, before: &str) -> String {
        let (_, rest) = self.said.split_once(before).expect(before);
        rest.chars().take(32).collect()
    }

    /// The request for `what`.
    fn request(&self, what: &str) -> String {
        self.id_after(&format!("waiting for approval: {what} (request "))
    }

    fn signal(&mut self, signal: Signal) {
        kill_process(Pid::from_child(self.child.child()), signal).unwrap();
    }

    /// Stop it where it is, until it gets [`Signal::CONT`].
    fn pause(&mut self) {
        self.signal(Signal::STOP);
        let pid = Pid::from_child(self.child.child());
        let paused = waitpid(Some(pid), WaitOptions::UNTRACED).unwrap();
        assert!(paused.unwrap().1.stopped(), "it ended");
    }

    /// Wait for it to end with `code`. Returns its results and the rest of what it said.
    async fn end(self, code: i32) -> (Value, String) {
        let out = self.child.output(self.stderr).await;
        let (stdout, stderr) = exited(&out, code);
        let report = serde_json::from_str::<Value>(&stdout).unwrap_or_default();
        (report["results"].clone(), stderr)
    }
}

/// The link of request `id`, opened alone with the button that the pending screen has for it.
async fn token(broker: &TestBroker, id: &str) -> String {
    let pending = broker.get("/pending").await;
    let button = format!("data-open=\"{id}\"");
    assert!(pending.body.contains(&button), "{}", pending.body);
    let opened = broker
        .post_json(&format!("/pending/{id}/open"), &json!({}))
        .await;
    assert!(opened.status.is_success(), "{}", opened.body);
    let link = opened.json()["link"].as_str().unwrap().to_owned();
    link.rsplit('/').next().unwrap().to_owned()
}

async fn approve_id(broker: &TestBroker, id: &str) {
    approve(broker, &token(broker, id).await).await;
}

/// Wait until `warden check` finds the SSH grant on this machine. The broker answers the check
/// on this runtime, so no worker may block on it.
async fn ssh_is_set_up(cli: &Cli) {
    within_hang("the SSH grant to be set up", async {
        loop {
            let mut check = cli.command();
            check.args(["check", "ssh", "pi", "--user", "alice"]);
            let out = tokio::process::Command::from(check).output().await;
            if out.unwrap().status.success() {
                return;
            }
        }
    })
    .await;
}

fn state(cli: &Cli) -> PathBuf {
    cli.root.path().join(STATE_DIR).join("warden")
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// The status of each request the broker has had, sorted.
async fn statuses(broker: &TestBroker) -> Vec<String> {
    statuses_of(broker, |_| true).await
}

/// The status of each request the broker has had that `is_meant`, sorted.
async fn statuses_of(broker: &TestBroker, is_meant: impl Fn(&HistoryEntry) -> bool) -> Vec<String> {
    let mut history = broker.state().requests.history(10).await.unwrap();
    history.retain(is_meant);
    let mut all: Vec<String> = history.into_iter().map(|e| e.status).collect();
    all.sort();
    all
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_missing_is_asked_for_at_once_and_is_then_allowed() {
    let (broker, cli) = broker_and_cli().await;
    let file = list(&cli, &json!([ssh(), api(), signing()]));
    exited(&cli.run(&["check", "--file", &file]), EXIT_NO_GRANT);

    let asking = Asking::start(&cli, &file).await;
    for what in ["ssh alice@pi", "api github GET", "commit signing"] {
        approve_id(&broker, &asking.request(what)).await;
    }
    let (results, _) = asking.end(0).await;
    for result in results.as_array().unwrap() {
        assert_eq!(result["result"], "approved", "{results}");
        assert_eq!(result["covers_request"], true, "{results}");
    }
    assert_eq!(broker.capture.rung().len(), 1);
    exited(&cli.run(&["check", "--file", &file]), 0);

    // Each grant is set up as one that was asked for alone.
    let grant = |at: usize| results[at]["grant"].as_str().unwrap().to_owned();
    let installed = state(&cli).join("grants").join(grant(0));
    assert_eq!(mode(&installed), 0o700);
    assert_eq!(mode(&installed.join("grant.json")), 0o600);
    let record = state(&cli).join(format!("api-grants/{}.json", grant(1)));
    assert_eq!(mode(&record), 0o600);
    assert_eq!(cli.files_containing("PRIVATE KEY"), Vec::<PathBuf>::new());

    // Asked again, all of it is allowed, by the SSH key held here too.
    let again = ["request", "--file", &file, "--goal", "again"];
    let (stdout, _) = exited(&cli.run(&again), 0);
    assert_eq!(stdout.matches("allowed already").count(), 3, "{stdout}");
    assert_eq!(broker.capture.rung().len(), 1);

    let raw = fs::read_to_string(installed.join("grant.json")).unwrap();
    let socket: Value = serde_json::from_str(&raw).unwrap();
    let socket = PathBuf::from(socket["socket"].as_str().unwrap());
    assert!(socket.exists());
    exited(&cli.run(&["revoke", &grant(0)]), 0);
    assert!(!installed.exists() && !socket.exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_denied_or_impossible_costs_the_others_nothing() {
    let (broker, cli) = broker_and_cli().await;
    let mut unknown = ssh();
    unknown["access"]["target"] = json!("missing");
    let file = list(&cli, &json!([signing(), unknown, api()]));
    let asking = Asking::start(&cli, &file).await;
    let denied = token(&broker, &asking.request("commit signing")).await;
    assert!(broker.deny(&denied).await.status.is_success());
    approve_id(&broker, &asking.request("api github GET")).await;

    let (results, _) = asking.end(EXIT_NO_GRANT).await;
    assert_eq!(results[0]["result"], "not_granted", "{results}");
    assert_eq!(results[0]["status"], "denied", "{results}");
    assert_eq!(results[1]["result"], "impossible", "{results}");
    assert_eq!(results[2]["result"], "approved", "{results}");
    exited(&cli.run(&["check", "api", "github", "--methods", "GET"]), 0);
}

/// The owner chose 15 minutes.
#[tokio::test(flavor = "multi_thread")]
async fn an_approval_of_less_than_was_asked_is_no_success() {
    let (broker, cli) = broker_and_cli().await;
    let mut long = signing();
    long["secs"] = json!(3600);
    let file = list(&cli, &json!([long]));
    let asking = Asking::start(&cli, &file).await;
    approve_id(&broker, &asking.request("commit signing")).await;
    let (results, _) = asking.end(EXIT_NO_GRANT).await;
    assert_eq!(results[0]["result"], "approved", "{results}");
    assert_eq!(results[0]["covers_request"], false, "{results}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_grant_that_cannot_be_set_up_costs_the_others_nothing() {
    let (broker, cli) = broker_and_cli().await;
    let file = list(&cli, &json!([api(), ssh()]));
    let asking = Asking::start(&cli, &file).await;
    let records = state(&cli).join("api-grants");
    fs::remove_dir(&records).unwrap();
    fs::write(&records, "").unwrap();
    for what in ["api github GET", "ssh alice@pi"] {
        approve_id(&broker, &asking.request(what)).await;
    }
    let (results, _) = asking.end(EXIT_ERROR).await;
    assert_eq!(results[0]["result"], "failed", "{results}");
    let reason = results[0]["reason"].as_str().unwrap();
    assert!(reason.contains("warden request collect"), "{reason}");
    assert_eq!(results[1]["result"], "approved", "{results}");
    exited(&cli.run(&["check", "ssh", "pi", "--user", "alice"]), 0);
}

/// Its grant would be for the key of the command that asked first.
#[tokio::test(flavor = "multi_thread")]
async fn an_ssh_request_of_another_command_is_left_to_it() {
    let (broker, cli) = broker_and_cli().await;
    let first = Asking::start(&cli, &list(&cli, &json!([ssh()]))).await;
    let file = cli.root.path().join("more.json");
    write_private(&file, &json!([ssh(), signing()]).to_string());
    let second = Asking::start(&cli, file.to_str().unwrap()).await;
    approve_id(&broker, &second.request("commit signing")).await;
    let (results, _) = second.end(EXIT_ERROR).await;
    assert_eq!(results[0]["result"], "failed", "{results}");
    assert_eq!(results[1]["result"], "approved", "{results}");

    approve_id(&broker, &first.request("ssh alice@pi")).await;
    let (results, _) = first.end(0).await;
    assert_eq!(results[0]["result"], "approved", "{results}");
}

/// What is set up stays. An approval that this command had not seen yet is revoked, as nobody
/// will use it.
#[tokio::test(flavor = "multi_thread")]
async fn an_interruption_withdraws_what_waits() {
    let (broker, cli) = broker_and_cli().await;
    let other = another_cli(&broker, &cli, "other-agent").await;
    let broker = &Arc::new(broker);
    let cases = [
        (Signal::INT, "build-agent", cli),
        (Signal::TERM, "other-agent", other),
    ];
    let check = |(signal, agent, cli): (Signal, &'static str, Cli)| {
        let broker = Arc::clone(broker);
        async move {
            let file = list(&cli, &json!([ssh(), api(), signing()]));
            let mut asking = Asking::start(&cli, &file).await;
            approve_id(&broker, &asking.request("ssh alice@pi")).await;
            let grants = state(&cli).join("grants");
            ssh_is_set_up(&cli).await;
            // It finds the signal when it goes on, before it can look at what was approved.
            asking.pause();
            asking.signal(signal);
            approve_id(&broker, &asking.request("commit signing")).await;
            asking.signal(Signal::CONT);
            let (_, said) = asking.end(EXIT_INTERRUPTED).await;
            assert!(said.contains("withdrawn"), "{said}");
            let kept = "ssh alice@pi was approved before and is set up; if it is not wanted: `warden revoke ";
            assert!(said.contains(kept), "{said}");
            let own = statuses_of(&broker, |asked| asked.agent.as_str() == agent).await;
            assert_eq!(own, ["approved", "cancelled", "revoked"]);
            assert_eq!(fs::read_dir(grants).unwrap().count(), 1);
        }
    };
    all_at_once(cases, check).await;
    assert_eq!(statuses(broker).await.len(), 6);
}

/// The owner approves the last of the set alone. It can be used while the others wait.
#[tokio::test(flavor = "multi_thread")]
async fn one_approved_alone_is_set_up_while_the_others_wait() {
    let (broker, cli) = broker_and_cli().await;
    let file = list(&cli, &json!([api(), signing(), ssh()]));
    let asking = Asking::start(&cli, &file).await;
    approve_id(&broker, &asking.request("ssh alice@pi")).await;
    ssh_is_set_up(&cli).await;
    let still = ["approved", "pending", "pending"];
    assert_eq!(statuses(&broker).await, still);
    for what in ["commit signing", "api github GET"] {
        approve_id(&broker, &asking.request(what)).await;
    }
    asking.end(0).await;
}

/// The broker is still making the requests, so the command does not know their IDs yet.
#[tokio::test(flavor = "multi_thread")]
async fn an_interruption_while_the_requests_are_made_withdraws_them() {
    let (broker, cli) = broker_and_cli().await;
    let file = list(&cli, &json!([ssh(), signing()]));
    let state = broker.state();
    let stall = state
        .audit
        .stall_appends(|event| matches!(event, AuditEvent::RequestCreated { .. }));
    let mut child = KillOnDrop::spawn(cli.command().args([
        "request",
        "--file",
        &file,
        "--goal",
        "run the e2e test",
    ]));
    within_hang("the requests to be stored", stall.until_holding(1)).await;
    kill_process(Pid::from_child(child.child()), Signal::INT).unwrap();
    let mut stderr = child.stderr();
    let reading = tokio::task::spawn_blocking(move || {
        let mut said = String::new();
        while !said.contains("withdrawing the requests") {
            assert_ne!(stderr.read_line(&mut said).unwrap(), 0, "{said}");
        }
        stderr
    });
    let stderr = within_hang("the interruption", reading).await.unwrap();
    drop(stall);
    let (_, said) = exited(&child.output(stderr).await, EXIT_INTERRUPTED);
    assert!(said.contains("withdrawn"), "{said}");
    assert_eq!(statuses(&broker).await, ["cancelled"; 2]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_killed_command_ends_all_of_its_set() {
    let (broker, cli) = broker_and_cli().await;
    let file = list(&cli, &json!([ssh(), api(), signing()]));
    let asking = Asking::start(&cli, &file).await;
    broker.wait_until_listened().await;
    let requests = broker.state().requests.clone();
    let requests = requests.with_unheard_after(Duration::ZERO);
    assert_eq!(requests.cancel_unheard().await.unwrap(), 0, "still waited");

    drop(asking);
    within_hang("the requests to end", async {
        while requests.cancel_unheard().await.unwrap() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert_eq!(statuses(&broker).await, ["caller_timeout"; 3]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_set_is_withdrawn_by_its_id() {
    let (broker, cli) = broker_and_cli().await;
    let file = list(&cli, &json!([ssh(), signing()]));
    let asking = Asking::start(&cli, &file).await;
    let set = asking.id_after("\nset ");
    let (stdout, _) = exited(&cli.run(&["request", "cancel", &set]), 0);
    assert_eq!(stdout, format!("cancelled: {set}\n"));
    let (results, _) = asking.end(EXIT_NO_GRANT).await;
    for at in [0, 1] {
        assert_eq!(results[at]["status"], "cancelled", "{results}");
    }
    assert_eq!(statuses(&broker).await, ["cancelled"; 2]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_list_that_cannot_be_asked_for_asks_for_nothing() {
    let (broker, cli) = broker_and_cli().await;
    let mut own_key = ssh();
    own_key["access"]["public_key"] = json!("ssh-ed25519 AAAA");
    let file = list(&cli, &json!([signing(), own_key]));
    let file = file.as_str();
    for args in [
        &["request"][..],
        &["request", "--file", file],
        &["request", "--file", file, "--goal", "Sign"],
        &["request", "--file", file, "--goal", "Sign", "signing"],
        &["request", "--goal", "Sign", "signing"],
    ] {
        let (stdout, _) = exited(&cli.run(args), EXIT_USAGE);
        assert_eq!(stdout, "", "{args:?}");
    }
    assert_eq!(statuses(&broker).await, [] as [&str; 0]);
}

/// The broker is not even asked: it would refuse, whoever sends this.
#[test]
fn a_call_of_a_trusted_app_is_not_asked_for() {
    let (cli, broker) = scripted_broker(Vec::new());
    let call = json!({"access": {"kind": "call", "app": "1".repeat(32),
        "project": "2".repeat(32), "project_label": "service", "repository": "example/service",
        "session": "3".repeat(32), "generation": "4".repeat(32), "digest": "5".repeat(64),
        "action": {"kind": "github", "method": "POST", "path": "/repos/example/service/issues",
                   "right": "issues:write"}}, "secs": 900});
    let file = list(&cli, &json!([signing(), call]));
    let asked = cli.run(&["request", "--file", &file, "--goal", "Sign"]);
    let (stdout, stderr) = exited(&asked, EXIT_USAGE);
    assert_eq!(stdout, "");
    let refusal = "permission 2 is one call that only a trusted app can ask for";
    assert!(stderr.contains(refusal), "{stderr}");
    assert_eq!(broker.join().unwrap(), [] as [&str; 0]);
}

#[test]
fn an_older_broker_is_asked_for_nothing() {
    let (cli, broker) = scripted_broker(vec![("404 Not Found", Value::Null)]);
    let file = list(&cli, &json!([signing()]));
    let asked = cli.run(&["request", "--file", &file, "--goal", "Sign"]);
    let (stdout, stderr) = exited(&asked, EXIT_ERROR);
    assert_eq!(broker.join().unwrap(), ["POST /v1/permissions/check"]);
    assert_eq!(stdout, "");
    assert!(stderr.contains("nothing was requested"), "{stderr}");
}

/// The rule ends before the asked time does, so the broker still makes a request.
#[test]
fn a_request_that_a_rule_approves_is_set_up_without_a_wait() {
    let id = "a".repeat(32);
    let access = json!({
        "kind": "commit_signing", "key_fingerprint": "SHA256:abcd", "digest": "",
    });
    let grant = RequestStatus::Approved(GrantView {
        grant_id: Id::random(),
        not_before: now() - 60,
        not_after: now() + 900,
        withheld: None,
        access: serde_json::from_value(access).unwrap(),
    });
    let (cli, broker) = scripted_broker(vec![
        ("200 OK", json!({"answers": [{"answer": "needs_approval"}]})),
        (
            "200 OK",
            json!({"results": [{"result": "approved", "id": id}]}),
        ),
        ("200 OK", serde_json::to_value(&grant).unwrap()),
        ("200 OK", json!({"answers": [{"answer": "allowed"}]})),
    ]);
    let file = list(&cli, &json!([signing()]));
    let asked = cli.run(&["request", "--file", &file, "--goal", "Sign"]);
    let (stdout, stderr) = exited(&asked, 0);
    assert!(stderr.contains("approved by a rule"), "{stderr}");
    assert!(
        stdout.starts_with("commit signing: approved: grant "),
        "{stdout}"
    );
    let calls = broker.join().unwrap();
    assert_eq!(calls[1], "POST /v1/permissions/request?partial=1");
    assert_eq!(calls.len(), 4, "{calls:?}");
}
