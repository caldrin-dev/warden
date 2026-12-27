//! A stock `nomad job run` with its monitoring: under saved rules, and stopped before the owner
//! answers.

use std::{fs, process::Stdio};

use rustix::process::{Pid, Signal, kill_process};
use serde_json::{Value, json};
use tokio::process::{Child, Command};
use warden_broker::testkit::{TestBroker, wait::within_hang};

use super::{JOBS, Launch, digest, fixture_job};

/// What Nomad says last about a job that it placed.
const DONE: &str = "finished with status \"complete\"";

impl Launch {
    /// Write a specification of job `id` that prints `text`, and return the arguments of a launch
    /// that runs it.
    fn job(&self, id: &str, text: &str) -> Vec<String> {
        let mut spec = fixture_job();
        spec["Job"]["ID"] = json!(id);
        spec["Job"]["Name"] = json!(id);
        spec["Job"]["TaskGroups"][0]["Tasks"][0]["Config"]["args"] = json!([text]);
        let file = format!("{id}.json");
        let path = self.checkout.canonicalize().unwrap().join(&file);
        fs::write(&path, spec.to_string()).unwrap();
        let path = path.to_str().unwrap();
        ["--input", &file, "--", "nomad", "job", "run", "-json", path]
            .map(str::to_owned)
            .to_vec()
    }

    fn start(&self, args: &[String]) -> Child {
        self.command()
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    /// Launch `args`, whose calls ask the owner as `expected` says, and return what the tool
    /// printed. With `deny` the owner denies them.
    async fn run(&mut self, args: &[String], expected: &[&str], deny: bool) -> (String, String) {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let output = self.check(&args, expected, deny).await;
        (
            String::from_utf8(output.stdout).unwrap(),
            String::from_utf8(output.stderr).unwrap(),
        )
    }

    /// Approve the call that rang with `url`, and its type from now on, as the page of the rule
    /// does. Returns that page.
    async fn always(&mut self, url: &str) -> String {
        let page = self.broker.get(url).await.body;
        assert!(page.contains("Always approve…"), "{page}");
        let review = self.broker.get(&format!("{url}/automatic")).await.body;
        let input = attribute(&review, "data-input").replace("&quot;", "\"");
        let input: Value = serde_json::from_str(&input).unwrap();
        let begin = json!({"input":input,"digest":attribute(&review, "data-digest")});
        let started = self.broker.post_json("/automatic/begin", &begin).await;
        assert_eq!(started.status, 200, "{}", started.body);
        let (ceremony, credential) = TestBroker::sign(&mut self.auth, &started);
        let finish = json!({"input":input,"ceremony":ceremony,"credential":credential});
        let saved = self.broker.post_json("/automatic/finish", &finish).await;
        assert_eq!(saved.status, 200, "{}", saved.body);
        review
    }

    /// The approvals so far, oldest first.
    async fn approvals(&self) -> Vec<Value> {
        let mut events = self.broker.audit_events("proxy_operation").await;
        events.retain(|event| event["outcome"] == "approved");
        events
    }
}

fn attribute<'a>(page: &'a str, name: &str) -> &'a str {
    let (_, rest) = page.split_once(&format!("{name}=\"")).unwrap();
    rest.split_once('"').unwrap().0
}

/// One run makes three calls: it registers the job, then reads its evaluation and the allocations
/// of that. An agent can make ten new requests in ten minutes, and those that a rule approves do
/// not count: the runs under the rules make more than that.
pub(super) async fn under_rules(mut session: Launch, origin: &str) {
    let first = session.job("demo", "one");
    let run = session.start(&first).wait_with_output();
    tokio::pin!(run);
    let mut reviews = Vec::new();
    let output = loop {
        tokio::select! {
            output = &mut run => break output.unwrap(),
            bell = session.broker.capture.next() => {
                reviews.push(session.always(bell.url.path()).await);
            }
        }
    };
    assert!(output.status.success(), "{output:?}");
    // The second read is of the same type as the first.
    let says = [
        "can deploy any version of job <bdi>demo</bdi> in namespace <bdi>default</bdi>",
        "can read any evaluation of any namespace",
    ];
    assert_eq!(reviews.len(), says.len());
    for (review, says) in reviews.iter().zip(says) {
        assert!(review.contains(says), "{says}: {review}");
    }

    let before = session.approvals().await.len();
    let mut changed = Vec::new();
    for text in ["two", "three", "four", "five"] {
        changed = session.job("demo", text);
        let (stdout, stderr) = session.run(&changed, &[], false).await;
        assert!(stdout.contains(DONE), "{stdout}");
        assert!(stdout.contains("Allocation"), "{stdout}");
        // Nobody is waited for, so nothing is said.
        assert_eq!(stderr, "");
    }
    let approvals = session.approvals().await.split_off(before);
    assert!(approvals.len() > 10, "{approvals:?}");
    for approval in &approvals {
        assert!(approval["rule_id"].is_string(), "{approval}");
        assert!(approval["passkey_id"].is_null(), "{approval}");
    }

    let other = session.job("other", "one");
    let asks = ["Deploy a version of job <bdi>other</bdi>"];
    let (_, stderr) = session.run(&other, &asks, true).await;
    assert!(stderr.contains("the owner denied"), "{stderr}");

    let rules = session.broker.audit_events("automatic_rule_enabled").await;
    let deploys = rules[0]["rule_id"].as_str().unwrap();
    let removed = session
        .broker
        .post_json(&format!("/automatic/{deploys}/delete"), &json!({}))
        .await;
    assert_eq!(removed.status, 200, "{}", removed.body);
    let asks = ["Deploy a version of job <bdi>demo</bdi>"];
    let (_, stderr) = session.run(&changed, &asks, true).await;
    assert!(stderr.contains("the owner denied"), "{stderr}");

    // The fixture checks that this leaves no job, so the denied one never reached Nomad.
    let job = format!("{origin}/v1/job/demo?purge=true");
    let delete = ["--", "curl", "-q", "-fsS", "-X", "DELETE", &job];
    session
        .check(&delete, &["DELETE /v1/job/demo?purge=true"], false)
        .await;
}

/// The Nomad that `launcher` runs.
async fn tool(launcher: &Child) -> Pid {
    let parent = launcher.id().unwrap().to_string();
    let found = Command::new("/usr/bin/pgrep")
        .args(["-P", &parent, "-x", "nomad"])
        .output()
        .await
        .unwrap();
    let found = String::from_utf8(found.stdout).unwrap();
    Pid::from_raw(found.trim().parse().unwrap()).unwrap()
}

/// Something stops the command itself, such as the time limit of the agent that runs it.
pub(super) async fn left_by_its_command(mut session: Launch, origin: &str) {
    let demo = session.job("demo", "one");
    let launcher = session.start(&demo);
    let bell = session.broker.capture.next().await;
    let url = bell.url.path();
    let page = session.broker.get(url).await;
    let begin = json!({"window":"15m","target":digest(&page.body)});
    let started = session
        .broker
        .post_json(&format!("{url}/begin"), &begin)
        .await;
    assert_eq!(started.status, 200, "{}", started.body);

    kill_process(tool(&launcher).await, Signal::TERM).unwrap();
    let output = within_hang("the end of the launch", launcher.wait_with_output())
        .await
        .unwrap();
    let said = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(1), "{said}");
    assert_eq!(output.stdout, b"");
    for part in [
        "SIGTERM",
        "waits for the owner's approval, for up to 30 minutes",
        "the command stopped waiting before its call was sent, so nothing was sent",
        "can no longer be approved",
    ] {
        assert!(said.contains(part), "{said}");
    }

    let ended = session.broker.audit_events("request_ended").await;
    assert_eq!(ended.len(), 1, "{ended:?}");
    assert_eq!(ended[0]["by"], "caller timeout");
    let history = session.broker.get("/history").await.body;
    assert!(history.contains("Caller timeout"), "{history}");

    // The passkey was asked for before the command left, or only now.
    let (ceremony, credential) = TestBroker::sign(&mut session.auth, &started);
    let finish = json!({"ceremony":ceremony,"credential":credential});
    let late = session
        .broker
        .post_json(&format!("{url}/finish"), &finish)
        .await;
    assert_eq!(late.status, 409, "{}", late.body);
    let again = session
        .broker
        .post_json(&format!("{url}/begin"), &begin)
        .await;
    assert!(again.status.is_client_error(), "{}", again.body);

    let operations = session.broker.audit_events("proxy_operation").await;
    assert_eq!(operations, [] as [Value; 0]);
    let jobs = session.get(&format!("{origin}/v1/jobs"), JOBS).await;
    assert_eq!(jobs, json!([]));
}
