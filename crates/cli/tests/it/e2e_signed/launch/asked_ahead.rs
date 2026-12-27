//! `warden check nomad` and `warden request nomad` before a launch: real CLI, launcher and
//! sandboxed curl, a real broker, and a local HTTPS service in place of Nomad.

use std::{
    collections::HashMap,
    fs,
    path::PathBuf,
    process::{Output, Stdio},
};

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustix::process::{Pid, Signal, kill_process};
use serde_json::{Value, json};
use tokio::process::Child;
use url::Url;
use warden_broker::testkit::{
    CapturingNotifier, HttpsUpstream, TestBroker, github_app::RSA2048_PKCS8, upstream::Scripted,
    wait::within_hang,
};
use warden_broker_proto::Window;

use super::{
    SignedCli, now,
    relay::{self, Forward},
};
use crate::common::write_private;

const EXIT_NO_GRANT: i32 = 5;
const EXIT_USAGE: i32 = 64;
const EXIT_INTERRUPTED: i32 = 130;

/// An agent enrolled for launches to `nomad`, in its checkout.
struct Agent {
    broker: TestBroker,
    nomad: HttpsUpstream,
    cli: SignedCli,
    checkout: PathBuf,
    /// The broker as the launcher reaches it, and its agent API without TLS.
    relay: Forward,
    api: Url,
    /// `nomad` by a name, as the launcher takes no address.
    named: Forward,
}

/// A service that takes the broker's login, its name, and what the broker knows of it.
async fn nomad() -> (
    HttpsUpstream,
    Forward,
    HashMap<String, zeroize::Zeroizing<String>>,
) {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate().unwrap();
    let ca = params.self_signed(&key).unwrap();
    let nomad = HttpsUpstream::with_client_ca(ca.der().clone()).await;
    let address = nomad.origin().split_off("https://".len());
    let named = Forward::start(address.parse().unwrap(), None).await;
    let issuer = Issuer::new(params, key);
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["broker.example".to_owned()]).unwrap();
    let cert = cert.signed_by(&key, &issuer).unwrap();
    let fields = [
        ("origin", named.origin.clone()),
        ("ca_pem", nomad.ca_pem().to_owned()),
        (
            "identity_pem",
            format!("{}{}", cert.pem(), key.serialize_pem()),
        ),
        ("auth_method", "native".to_owned()),
        ("mode", "management".to_owned()),
        ("audience", "scheduler".to_owned()),
        (
            "jwt_key",
            String::from_utf8(RSA2048_PKCS8.to_vec()).unwrap(),
        ),
    ];
    let fields = fields.map(|(label, value)| (label.to_owned(), zeroize::Zeroizing::new(value)));
    (nomad, named, HashMap::from(fields))
}

impl Agent {
    async fn new() -> Self {
        let (nomad, named, fields) = nomad().await;
        let broker = TestBroker::new().await;
        broker.clock.follow_system();
        let cli = SignedCli::new(&broker.enroll_nomad_launcher(fields).await);
        let (checkout, relay, api) = relay::serve(&broker, &cli, None).await;
        Self {
            broker,
            nomad,
            cli,
            checkout,
            relay,
            api,
            named,
        }
    }

    async fn end(self) {
        self.relay.end().await;
        self.named.end().await;
    }

    /// Have the CLI reach the broker with or without TLS: the launcher requires it and has the
    /// broker's own certificate, while other commands take only one that the system trusts.
    fn reach(&self, with_tls: bool) {
        let api = self.api.as_str();
        let [from, to] = if with_tls {
            [api, &self.relay.origin]
        } else {
            [&*self.relay.origin, api]
        };
        let config = self.cli.config().replace(from, to);
        fs::write(self.cli.config_path(), config).unwrap();
    }

    fn start(&self, args: &[&str]) -> Child {
        self.reach(args[0] == "launch");
        relay::command(&self.cli, &self.checkout)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    /// What `args` printed, which exits with `code`.
    async fn run(&self, args: &[&str], code: i32) -> (String, String) {
        ended(self.start(args), code).await
    }

    /// The token of the request that rang last.
    async fn rung(&self) -> String {
        CapturingNotifier::token(&self.broker.capture.next().await)
    }

    async fn approve(&self, token: &str, window: Window) {
        let approved = self.broker.approve(token, window).await;
        assert!(approved.status.is_success(), "{}", approved.body);
    }

    /// Start a launch that lists the jobs. The service answers it once.
    fn list_jobs(&self) -> Child {
        let time = |unix| jiff::Timestamp::from_second(unix).unwrap().to_string();
        let login = json!({"Type":"management","Global":false,
            "SecretID":"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            "CreateTime":time(now()),"ExpirationTime":time(now() + 120)});
        self.nomad
            .script_route("/v1/acl/login", Scripted::with_body(200, login.to_string()));
        self.nomad
            .script_route("/v1/jobs", Scripted::with_body(200, "[]"));
        let url = format!("{}/v1/jobs", self.named.origin);
        let curl = ["--", "curl", "-q", "-fsS", &url];
        self.start(&[&["launch", "--goal", "List the jobs"], &curl[..]].concat())
    }
}

async fn ended(child: Child, code: i32) -> (String, String) {
    let ended = within_hang("the command to end", child.wait_with_output()).await;
    let Output {
        status,
        stdout,
        stderr,
    } = ended.unwrap();
    let [stdout, stderr] = [stdout, stderr].map(|text| String::from_utf8(text).unwrap());
    assert_eq!(status.code(), Some(code), "{stdout}{stderr}");
    (stdout, stderr)
}

const CHECK: [&str; 3] = ["check", "nomad", "list_jobs"];
const ASK: [&str; 7] = [
    "request",
    "nomad",
    "list_jobs",
    "--for",
    "1h",
    "--goal",
    "Watch the jobs at night",
];

#[tokio::test(flavor = "multi_thread")]
async fn a_launch_does_not_ask_for_what_was_approved_ahead() {
    let agent = Agent::new().await;
    let call = "nomad list_jobs on cluster, namespace default, region global\n";
    let check = [&CHECK[..], &["--for", "1h"]].concat();
    let (said, _) = agent.run(&check, EXIT_NO_GRANT).await;
    assert_eq!(said, format!("needs the owner's approval: {call}"));

    let asking = agent.start(&ASK);
    let token = agent.rung().await;
    let (said, _) = agent.run(&["status"], 0).await;
    let again = "nomad list_jobs --target cluster --project 33333333333333333333333333333333 \
                 --repository example/service --namespace default --region global for 1h";
    assert!(said.contains(again), "{said}");
    agent.approve(&token, Window::H1).await;
    let (said, _) = ended(asking, 0).await;
    assert!(said.starts_with("approved: nomad list_jobs"), "{said}");
    assert!(said.contains(", until "), "{said}");

    let (said, _) = agent.run(&check, 0).await;
    assert!(said.starts_with("allowed until "), "{said}");
    let (said, _) = agent.run(&ASK, 0).await;
    assert!(said.starts_with("allowed already: "), "{said}");
    let (listed, _) = ended(agent.list_jobs(), 0).await;
    assert_eq!(listed, "[]");
    assert_eq!(agent.broker.capture.rung().len(), 1);

    let approved = agent.broker.audit_events("permission_approved").await;
    let rule = approved[0]["rule_id"].as_str().unwrap();
    let end = format!("/automatic/{rule}/delete");
    let removed = agent.broker.post_json(&end, &json!({})).await;
    assert!(removed.status.is_success(), "{}", removed.body);
    agent.run(&check, EXIT_NO_GRANT).await;
    let asking = agent.list_jobs();
    agent.approve(&agent.rung().await, Window::M15).await;
    let (listed, said) = ended(asking, 0).await;
    assert_eq!(listed, "[]");
    assert!(said.contains("waits for the owner's approval"), "{said}");
    agent.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_names_calls_beside_other_permissions() {
    let agent = Agent::new().await;
    let file = agent.cli.root.path().join("needs.json");
    let calls = json!({"kind": "permission", "action": {"nomad": "deploy_job"}, "resource": "web"});
    let needs = json!([
        {"access": calls, "secs": 3600},
        {"access": {"kind": "commit_signing"}, "secs": 3600},
    ]);
    write_private(&file, &needs.to_string());
    let file = file.to_str().unwrap();
    let ask = ["request", "--json", "--file", file, "--goal", "Deploy web"];
    let asking = agent.start(&ask);
    let link = agent.rung().await;
    let approve = json!({"approve": {"window": "1h"}});
    let mut passkey = agent.broker.enroll_soft_passkey().await;
    let decided = agent
        .broker
        .decide_set(&mut passkey, &link, &[approve.clone(), approve])
        .await;
    assert!(decided.status.is_success(), "{}", decided.body);

    let (report, _) = ended(asking, 0).await;
    let report: Value = serde_json::from_str(&report).unwrap();
    let results = &report["results"];
    for at in [0, 1] {
        assert_eq!(results[at]["result"], "approved", "{report}");
        assert_eq!(results[at]["covers_request"], true, "{report}");
        assert!(results[at]["until"].is_i64(), "{report}");
    }
    assert_eq!(results[0].get("grant"), None, "{report}");
    let (said, _) = agent.run(&["check", "--file", file], 0).await;
    assert!(said.contains(": nomad deploy_job web on"), "{said}");
    agent.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_action_is_answered_with_the_right_ones() {
    let agent = Agent::new().await;
    let (said, _) = agent
        .run(&["check", "nomad", "deploy"], EXIT_NO_GRANT)
        .await;
    assert!(
        said.contains("list_jobs, search_jobs, read_job JOB, "),
        "{said}"
    );
    let ask = ["request", "nomad", "deploy", "--goal", "Deploy web"];
    let (_, refused) = agent.run(&ask, 1).await;
    assert!(refused.contains("deploy_job JOB"), "{refused}");
    let ask = ["check", "nomad", "deploy_job"];
    let (said, _) = agent.run(&ask, EXIT_NO_GRANT).await;
    assert!(said.contains("name the job"), "{said}");

    // Outside the checkout, nothing says where the calls go.
    let mut elsewhere = relay::command(&agent.cli, agent.cli.root.path());
    let elsewhere = elsewhere
        .args(CHECK)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let (_, refused) = ended(elsewhere.unwrap(), EXIT_USAGE).await;
    assert!(refused.contains("not a checkout enrolled"), "{refused}");
    assert_eq!(agent.broker.capture.rung().len(), 0);
    agent.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_withdraws_the_request() {
    let agent = Agent::new().await;
    let asking = agent.start(&ASK);
    agent.rung().await;
    let pid = i32::try_from(asking.id().unwrap()).unwrap();
    kill_process(Pid::from_raw(pid).unwrap(), Signal::INT).unwrap();
    let (_, said) = ended(asking, EXIT_INTERRUPTED).await;
    assert!(said.contains("cancelled"), "{said}");
    let (said, _) = agent.run(&CHECK, EXIT_NO_GRANT).await;
    assert!(said.starts_with("needs the owner"), "{said}");
    agent.end().await;
}
