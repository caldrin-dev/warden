//! A call through `warden launch` that waits for the owner is found and withdrawn with the
//! same commands as any other request.

use std::collections::HashMap;

use rcgen::{CertificateParams, KeyPair};
use serde_json::{Value, json};
use warden_broker::testkit::github_app::RSA2048_PKCS8;
use warden_broker_proto::Id;
use zeroize::Zeroizing;

use super::*;

/// The launcher of `enroll_nomad_launcher`.
const LAUNCHER: &str = "build-agent";

/// The fields of a Nomad management target at `upstream`.
fn nomad(upstream: &HttpsUpstream) -> HashMap<String, Zeroizing<String>> {
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["broker.example".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    [
        ("origin", upstream.origin()),
        ("ca_pem", upstream.ca_pem().to_owned()),
        (
            "identity_pem",
            format!("{}{}", cert.pem(), key.serialize_pem()),
        ),
        ("auth_method", "native".to_owned()),
        ("mode", "management".to_owned()),
        ("audience", "scheduler".to_owned()),
        ("jwt_key", text(RSA2048_PKCS8)),
    ]
    .into_iter()
    .map(|(label, value)| (label.to_owned(), Zeroizing::new(value)))
    .collect()
}

/// Call the launcher route `action`, as `warden launch` does.
async fn launch(broker: &TestBroker, key: &PrivateKey, action: &str, body: &Value) -> Value {
    let path = format!("/v1/launch/{action}");
    let body = body.to_string();
    let answer = broker
        .api_signed(key, LAUNCHER, "POST", &path, body.as_bytes())
        .await;
    assert!(answer.status.is_success(), "{action}: {}", answer.body);
    answer.json()
}

/// The lines of `warden status` about pending requests, which it prints last.
fn pending(cli: &SignedCli) -> Vec<String> {
    let status = cli.run(&["status"]);
    assert_eq!(status.status.code(), Some(0), "{}", text(&status.stderr));
    let listed = text(&status.stdout);
    let (_, pending) = listed.split_once("pending requests:\n").unwrap();
    pending.lines().map(str::to_owned).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_a_waiting_operation_is_listed_and_withdrawn() {
    let broker = TestBroker::without_relay().await;
    broker.clock.set(now());
    let upstream = HttpsUpstream::start().await;
    let key = broker.enroll_nomad_launcher(nomad(&upstream)).await;
    let cli = SignedCli::new(&key);
    let api = broker.spawn().await.api;
    let public_key = cli.public_key.to_str().unwrap();
    let login = ["login", "--server", api.as_str(), "--agent", LAUNCHER];
    let login = cli.run(&[&login[..], &["--ssh-key", public_key]].concat());
    assert_eq!(login.status.code(), Some(0), "{}", text(&login.stderr));

    let generation = Id::random();
    let registration = json!({"session":Id::random(),"generation":generation,
        "project":"3".repeat(32),"repository":"example/service","target":"cluster",
        "goal":"check the jobs"});
    launch(&broker, &key, "register", &registration).await;
    let call = json!({"generation":generation,"request":{"transport":"http","method":"GET",
        "path_and_query":"/v1/jobs?prefix=demo","headers":[["accept","Ki8q"]],"body_b64":""}});
    let created = launch(&broker, &key, "create", &call).await;
    assert_eq!(created["status"], "pending");

    let listed = pending(&cli);
    assert_eq!(listed.len(), 1, "{listed:?}");
    for part in [
        "Nomad call on cluster: GET /v1/jobs",
        "goal: check the jobs",
    ] {
        assert!(listed[0].contains(part), "{listed:?}");
    }
    // Its window has no meaning.
    assert!(!listed[0].contains(" for 15m"), "{listed:?}");
    let (_, rest) = listed[0].split_once("request ").unwrap();
    let id = rest.split_whitespace().next().unwrap();

    let cancelled = cli.run(&["request", "cancel", id]);
    let said = text(&cancelled.stderr);
    assert_eq!(cancelled.status.code(), Some(0), "{said}");
    assert_eq!(pending(&cli), [] as [&str; 0]);
    let reference = json!({"operation_b64":created["operation_b64"]});
    let ended = launch(&broker, &key, "status", &reference).await;
    assert_eq!(ended["status"], "cancelled");
}
