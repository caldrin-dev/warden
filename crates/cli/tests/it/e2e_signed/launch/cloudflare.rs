//! Real enrolled checkout and signed launcher. The only remote service is a TLS fixture.
use super::{
    agent::{Agent, ended},
    relay::Forward,
};
use std::sync::Arc;

use serde_json::json;
use warden_broker::testkit::{
    TestBroker,
    upstream::{HttpsUpstream, Scripted},
};
use warden_broker_proto::Window;

use crate::common::all_at_once;

const ACCOUNT: &str = "11111111111111111111111111111111";
const ZONE: &str = "22222222222222222222222222222222";

async fn setup() -> (Agent, HttpsUpstream) {
    enrolled("build-agent", "cloud", &started().await).await
}

async fn started() -> Arc<TestBroker> {
    let broker = TestBroker::with_sessions(2, TestBroker::new()).await;
    broker.clock.follow_system();
    Arc::new(broker)
}

/// The agent `name` of `broker`, enrolled for `target`. Each has a Cloudflare of its own.
async fn enrolled(name: &str, target: &str, broker: &Arc<TestBroker>) -> (Agent, HttpsUpstream) {
    let api = HttpsUpstream::start().await;
    let named = Forward::start(
        api.origin()
            .strip_prefix("https://")
            .unwrap()
            .parse()
            .unwrap(),
        None,
    )
    .await;
    broker.backend.set_cloudflare(
        target,
        &api,
        ACCOUNT,
        ZONE,
        "cfat_example_issuer_for_local_test_only",
    );
    let key = broker.enroll_cloudflare_launcher(name, target).await;
    let agent = Agent::called(name, broker.clone(), &key, named).await;
    let file = agent.cli.config_path().with_file_name("launch.toml");
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(
        file,
        text.replace("[tools]", &format!("targets = ['{target}']\n[tools]")),
    )
    .unwrap();
    (agent, api)
}

// warden-iqus: the local server must report the size of the object, even
// when the response has no body or only the last few bytes.
#[tokio::test(flavor = "multi_thread")]
async fn cloudflare_r2_metadata_reaches_curl() {
    let broker = started().await;
    let calls = [
        (
            "head",
            vec!["--head"],
            Scripted::status(200).header("content-length", "6291473"),
            "content-length: 6291473",
        ),
        (
            "range",
            vec!["-i", "--range", "6291470-"],
            Scripted::with_body(206, "end")
                .header("content-range", "bytes 6291470-6291472/6291473"),
            "content-range: bytes 6291470-6291472/6291473",
        ),
    ];
    all_at_once(calls, |(name, args, answer, expected)| {
        let broker = broker.clone();
        async move {
        let tokens = format!("/client/v4/accounts/{ACCOUNT}/tokens");
        let (agent, api) = enrolled(name, name, &broker).await;
        let group = json!({"name":"Workers R2 Storage Bucket Item Read","id":"66666666666666666666666666666666"});
        api.script_route(
            &format!("{tokens}/permission_groups"),
            Scripted::with_body(200, json!({"success":true,"result":[group]}).to_string()),
        );
        api.script_route("/bucket/test", answer);
        api.script_route(
            &format!("{tokens}/44444444444444444444444444444444"),
            Scripted::with_body(
                200,
                json!({"success":true,"result":{"id":"44444444444444444444444444444444"}})
                    .to_string(),
            ),
        );
        let mut command = vec![
            "launch",
            "--target",
            name,
            "--goal",
            "read R2 metadata",
            "--",
            "curl",
            "-q",
            "-fsS",
        ];
        command.extend(args);
        command.push("https://api.cloudflare.com/r2-s3/bucket/test");
        let mut child = agent.start(&command);
        let token = tokio::select! {
            token=agent.rung()=>token,
            status=child.wait()=>panic!("R2 request exited before approval: {status:?} {:?}",child.wait_with_output().await)
        };
        agent.approve(&token, Window::M15).await;
        let (out, _) = ended(child, 0).await;
        assert!(
            out.lines().any(|line| line.eq_ignore_ascii_case(expected)),
            "{out}"
        );
        agent.end().await;
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sandboxed_curl_uses_the_approved_cloudflare_route() {
    let (agent, api) = setup().await;
    let tokens = format!("/client/v4/accounts/{ACCOUNT}/tokens");
    let path = format!("/client/v4/zones/{ZONE}/dns_records");
    api.script_route(&format!("{tokens}/permission_groups"),Scripted::with_body(200,json!({"success":true,"result":[{"name":"DNS Read","id":"33333333333333333333333333333333"}]}).to_string()));
    api.script_route(&path, Scripted::with_body(200, "verified records"));
    api.script_route(
        &format!("{tokens}/44444444444444444444444444444444"),
        Scripted::with_body(
            200,
            json!({"success":true,"result":{"id":"44444444444444444444444444444444"}}).to_string(),
        ),
    );
    let mut child = agent.start(&[
        "launch",
        "--target",
        "cloud",
        "--goal",
        "inspect DNS",
        "--",
        "curl",
        "-q",
        "-fsS",
        &format!("https://api.cloudflare.com{path}"),
    ]);
    let token = tokio::select! {
        token=agent.rung()=>token,
        status=child.wait()=>panic!("launcher exited before approval: {status:?} {:?}",child.wait_with_output().await)
    };
    agent.approve(&token, Window::M15).await;
    let (out, _) = ended(child, 0).await;
    assert_eq!(out, "verified records");
    assert_eq!(api.received().last().unwrap().method, "DELETE");
    let need = [
        "cloudflare",
        "GET",
        &path,
        "--account",
        ACCOUNT,
        "--group",
        "DNS Read",
        "--target",
        "cloud",
    ];
    let check = [&["check"][..], &need, &["--for", "30m"]].concat();
    let (said, _) = agent.run(&check, super::agent::EXIT_NO_GRANT).await;
    assert!(said.contains(&path) && said.contains("DNS Read"), "{said}");
    let ask = [
        &["request"][..],
        &need,
        &["--for", "1h", "--goal", "monitor DNS"],
    ]
    .concat();
    let asking = agent.start(&ask);
    let token = agent.rung().await;
    agent.approve(&token, Window::H1).await;
    ended(asking, 0).await;
    agent.run(&check, 0).await;
    assert_eq!(api.received().len(), 4);
    agent.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_worker_is_uploaded_as_it_was_approved() {
    // The second is sent in more than one part.
    let uploads = [
        ("whole", 5 * 1024 * 1024),
        ("in-parts", 6 * 1024 * 1024 + 17),
    ];
    let broker = started().await;
    all_at_once(uploads, |(name, size)| {
        worker_upload(name, size, broker.clone())
    })
    .await;
}

async fn worker_upload(name: &str, size: usize, broker: Arc<TestBroker>) {
    let (agent, api) = enrolled(name, name, &broker).await;
    let tokens = format!("/client/v4/accounts/{ACCOUNT}/tokens");
    let before = api.received().len();
    let path = format!("/client/v4/accounts/{ACCOUNT}/workers/scripts/example-{size}");
    api.script_route(&format!("{tokens}/permission_groups"),Scripted::with_body(200,json!({"success":true,"result":[{"name":"Workers Scripts Write","id":"55555555555555555555555555555555"}]}).to_string()));
    api.script_route(&path, Scripted::with_body(200, "uploaded"));
    api.script_route(
        &format!("{tokens}/44444444444444444444444444444444"),
        Scripted::with_body(
            200,
            json!({"success":true,"result":{"id":"44444444444444444444444444444444"}}).to_string(),
        ),
    );
    let file = agent.checkout.canonicalize().unwrap().join("upload.bin");
    let bytes = vec![0xff; size];
    std::fs::write(&file, &bytes).unwrap();
    let input = file.to_str().unwrap();
    let mut child = agent.start(&[
        "launch",
        "--target",
        name,
        "--goal",
        "upload Worker",
        "--input",
        input,
        "--",
        "curl",
        "-q",
        "-fsS",
        "-H",
        if size > 5 * 1024 * 1024 {
            "Transfer-Encoding: chunked"
        } else {
            "Expect:"
        },
        "--upload-file",
        input,
        &format!("https://api.cloudflare.com{path}"),
    ]);
    let token = tokio::select! {
        token=agent.rung()=>token,
        status=child.wait()=>panic!("upload ended before approval: {status:?} {:?}",child.wait_with_output().await)
    };
    assert_eq!(api.received().len(), before);
    std::fs::write(&file, b"changed after approval was requested").unwrap();
    agent.approve(&token, Window::M15).await;
    let (out, _) = ended(child, 0).await;
    assert_eq!(out, "uploaded");
    let sent = api.received();
    assert!(
        sent.iter()
            .any(|call| call.method == "PUT" && call.body == bytes)
    );
    assert_eq!(sent.last().unwrap().method, "DELETE");
    agent.end().await;
}
