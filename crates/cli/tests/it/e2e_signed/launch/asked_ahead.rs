//! `warden check nomad` and `warden request nomad` before a launch: real CLI, launcher and
//! sandboxed curl, a real broker, and a local HTTPS service in place of Nomad.

use std::{collections::HashMap, process::Stdio};

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustix::process::{Pid, Signal, kill_process};
use serde_json::{Value, json};
use tokio::process::Child;
use warden_broker::testkit::{
    HttpsUpstream, TestBroker, github_app::RSA2048_PKCS8, upstream::Scripted,
};
use warden_broker_proto::Window;

use super::{
    agent::{Agent, EXIT_NO_GRANT, EXIT_USAGE, ended},
    now,
    relay::{self, Forward},
};
use crate::common::write_private;

const EXIT_INTERRUPTED: i32 = 130;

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

/// An agent enrolled for launches to a service in place of Nomad.
async fn enrolled() -> (Agent, HttpsUpstream) {
    let (nomad, named, fields) = nomad().await;
    let broker = TestBroker::new().await;
    broker.clock.follow_system();
    let key = broker.enroll_nomad_launcher(fields).await;
    (Agent::new(broker, &key, named).await, nomad)
}

/// Start a launch of `agent` that lists the jobs. `nomad` answers it once.
fn list_jobs(agent: &Agent, nomad: &HttpsUpstream) -> Child {
    let time = |unix| jiff::Timestamp::from_second(unix).unwrap().to_string();
    let login = json!({"Type":"management","Global":false,
        "SecretID":"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
        "CreateTime":time(now()),"ExpirationTime":time(now() + 120)});
    nomad.script_route("/v1/acl/login", Scripted::with_body(200, login.to_string()));
    nomad.script_route("/v1/jobs", Scripted::with_body(200, "[]"));
    let url = format!("{}/v1/jobs", agent.named.origin);
    let curl = ["--", "curl", "-q", "-fsS", &url];
    agent.start(&[&["launch", "--goal", "List the jobs"], &curl[..]].concat())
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
    let (agent, nomad) = enrolled().await;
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

    let ((checked, _), (asked, _)) = tokio::join!(agent.run(&check, 0), agent.run(&ASK, 0));
    assert!(checked.starts_with("allowed until "), "{checked}");
    assert!(asked.starts_with("allowed already: "), "{asked}");
    let (listed, _) = ended(list_jobs(&agent, &nomad), 0).await;
    assert_eq!(listed, "[]");
    assert_eq!(agent.broker.capture.rung().len(), 1);

    let approved = agent.broker.audit_events("permission_approved").await;
    let rule = approved[0]["rule_id"].as_str().unwrap();
    let end = format!("/automatic/{rule}/delete");
    let removed = agent.broker.post_json(&end, &json!({})).await;
    assert!(removed.status.is_success(), "{}", removed.body);
    agent.run(&check, EXIT_NO_GRANT).await;
    let asking = list_jobs(&agent, &nomad);
    agent.approve(&agent.rung().await, Window::M15).await;
    let (listed, said) = ended(asking, 0).await;
    assert_eq!(listed, "[]");
    assert!(said.contains("waits for the owner's approval"), "{said}");
    agent.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_names_calls_beside_other_permissions() {
    let (agent, _nomad) = enrolled().await;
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
    let (agent, _nomad) = enrolled().await;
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
    let (agent, _nomad) = enrolled().await;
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
