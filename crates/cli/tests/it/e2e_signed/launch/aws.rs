//! Launches to AWS: real CLI, launcher and broker, and a fake of AWS. The tool is a sandboxed curl
//! that sends what the AWS CLI was recorded to send.

use std::{
    convert::Infallible,
    fs,
    sync::{Arc, Mutex},
};

use futures_util::future::join_all;
use http_body_util::Full;
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
};
use rustix::process::{Pid, Signal, kill_process};
use serde_json::json;
use tokio::io::{AsyncBufReadExt as _, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use warden_broker::policy::PolicyError;
use warden_broker::testkit::{
    TestBroker,
    aws::{FakeAws, ROLE, Seen},
    tailscale::issuer,
    wait::within_hang,
};
use warden_broker_proto::Window;

use super::{
    CREDENTIAL,
    agent::{Agent, EXIT_NO_GRANT, EXIT_USAGE, ended},
    now,
    relay::Forward,
    stream,
};
use crate::common::all_at_once;

const EC2: &str = "https://ec2.eu-west-1.amazonaws.com/";
const OBJECT: &str = "https://s3.eu-west-1.amazonaws.com/bucket/key";
const DESCRIBE: &str = "Action=DescribeInstances&Version=2016-11-15";

/// The headers with which the CLI signs a call to `service`.
fn signed(service: &str) -> Vec<String> {
    [
        "Accept-Encoding: identity".to_owned(),
        "X-Amz-Date: 20261230T000000Z".to_owned(),
        format!(
            "Authorization: AWS4-HMAC-SHA256 \
             Credential=warden-placeholder/20261230/eu-west-1/{service}/aws4_request, \
             SignedHeaders=host;x-amz-date, Signature=848a25f160dd6b1beb35de0d75064d4d"
        ),
        "amz-sdk-invocation-id: 11111111-1111-4111-8111-111111111111".to_owned(),
        "amz-sdk-request: attempt=1; max=1".to_owned(),
    ]
    .into_iter()
    .flat_map(|header| ["-H".to_owned(), header])
    .collect()
}

/// An agent whose checkout is enrolled for a cluster, which is not there, and for the role `build`.
/// Its `aws` is a curl that is always quiet and sends the headers of `service`.
async fn enrolled(service: &str) -> (Agent, FakeAws) {
    enrolled_as("build-agent", "build", &started().await, service).await
}

async fn started() -> Arc<TestBroker> {
    let broker = TestBroker::with_sessions(2, TestBroker::new()).await;
    broker.clock.follow_system();
    Arc::new(broker)
}

/// [`enrolled`], for the agent `name` of `broker` and the role `target`. Each has an AWS of its own.
async fn enrolled_as(
    name: &str,
    target: &str,
    broker: &Arc<TestBroker>,
    service: &str,
) -> (Agent, FakeAws) {
    let fake = FakeAws::start_at(&issuer().jwks(None).unwrap(), broker.clock.clone()).await;
    fake.role(ROLE, &format!("warden:aws:{target}"));
    let key = broker
        .enroll_aws_launcher(name, target, fake.target(target))
        .await;
    // Nothing is reached by a name of its own here.
    let nowhere = Forward::start(([127, 0, 0, 1], 9).into(), None).await;
    let agent = Agent::called(name, broker.clone(), &key, nowhere).await;
    let profile = agent.cli.config_path().with_file_name("launch.toml");
    let fixed = [vec!["-q".to_owned(), "-sS".to_owned()], signed(service)].concat();
    let text = fs::read_to_string(&profile).unwrap();
    let text = text.replace("[tools]\n", &format!("targets = ['{target}']\n[tools]\n"));
    let tool = format!("aws = {{ path = '/usr/bin/curl', args = {fixed:?} }}\n");
    fs::write(profile, text + &tool).unwrap();
    (agent, fake)
}

fn launch(agent: &Agent, args: &[&str]) -> Child {
    agent.start(&[&["launch", "--goal", "Look", "--", "aws"], args].concat())
}

/// The calls that reached `host` of the fake.
fn sent(fake: &FakeAws, host: &str) -> Vec<Seen> {
    let mut calls = fake.calls();
    calls.retain(|call| call.host.starts_with(host));
    calls
}

/// The whole way of a session that types plain `aws`.
#[tokio::test(flavor = "multi_thread")]
async fn plain_aws_makes_its_call_after_approval() {
    let (agent, fake) = enrolled("ec2").await;
    let links = agent.cli.root.path().join("links");
    fs::create_dir(&links).unwrap();
    let setup = ["setup", "launch-links", links.to_str().unwrap()];
    let (made, _) = agent.run(&setup, 0).await;
    assert!(made.contains("links/aws") && made.contains("links/curl"));

    let (goal, args) = (("WARDEN_GOAL", "Look"), ["-d", DESCRIBE, EC2]);
    let link = links.join("aws");
    let (_, said) = ended(agent.start_as(&link, &args, &[]), EXIT_USAGE).await;
    assert!(said.contains("WARDEN_GOAL"), "{said}");
    let other = [goal, ("AWS_PROFILE", "other")];
    let (_, said) = ended(agent.start_as(&link, &args, &other), EXIT_USAGE).await;
    assert!(said.contains("build"), "{said}");

    fake.answer_with(
        200,
        &[("x-amzn-requestid", "1"), ("content-type", "text/xml")],
        "<Instances/>",
    );
    let session = [goal, ("AWS_PROFILE", "build")];
    // curl says what it knows of the variable, which is the launcher's.
    let known = ["--variable", "%AWS_PROFILE=no", "--expand-write-out"];
    let args = [&args[..], &known, &["[{{AWS_PROFILE}}]"]].concat();
    let asking = agent.start_as(&link, &args, &session);
    let token = agent.rung().await;
    assert_eq!(sent(&fake, "ec2").len(), 0);
    agent.approve(&token, Window::M15).await;
    let (answer, said) = ended(asking, 0).await;
    assert_eq!(answer, "<Instances/>[no]");
    assert!(said.contains("DescribeInstances at AWS"), "{said}");
    let ahead = "`warden request aws build ec2:DescribeInstances --region eu-west-1`";
    assert!(said.contains(ahead), "{said}");
    let calls = sent(&fake, "ec2");
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].body, DESCRIBE.as_bytes());
    let headers = &calls[0].headers;
    let signature = headers["authorization"].to_str().unwrap();
    assert!(!signature.contains("placeholder"), "{signature}");
    for name in ["x-warden-aws-region", "x-warden-aws-service"] {
        assert!(!headers.contains_key(name), "{name}");
    }
    agent.end().await;
}

/// The owner hides the target from the list, not from the agent that is enrolled for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_hidden_target_is_named_like_any_other() {
    let (agent, fake) = enrolled("ec2").await;
    let hidden = fake.target_with("build", &[("list", "hidden")]);
    agent.broker.backend.set_aws("build", Some(hidden));
    let (said, _) = agent.run(&["list"], 0).await;
    assert!(!said.contains("AWS"), "{said}");

    let wrong = launch(&agent, &["--profile", "other", "-d", DESCRIBE, EC2]);
    let (_, said) = ended(wrong, EXIT_USAGE).await;
    assert!(said.contains("It has: build"), "{said}");

    let ask = ["request", "aws", "build", "ec2:DescribeInstances"];
    let asking = agent.start(&[&ask[..], &["--goal", "Look", "--for", "1h"]].concat());
    agent.approve(&agent.rung().await, Window::H1).await;
    ended(asking, 0).await;
    fake.answer_next(200, "<Instances/>");
    let named = launch(&agent, &["--profile", "build", "-d", DESCRIBE, EC2]);
    assert_eq!(ended(named, 0).await.0, "<Instances/>");
    agent.end().await;
}

/// The name that the tool is enrolled as is the owner's choice, and the same tool calls R2.
#[tokio::test(flavor = "multi_thread")]
async fn the_target_decides_whether_a_launch_is_of_aws() {
    let named = async {
        let (agent, fake) = enrolled("ec2").await;
        let profile = agent.cli.config_path().with_file_name("launch.toml");
        let text = fs::read_to_string(&profile).unwrap();
        fs::write(&profile, text.replace("\naws = ", "\ncloud = ")).unwrap();
        let cloud = [
            "launch", "--goal", "Look", "--target", "build", "--", "cloud",
        ];
        let args = ["--profile", "build", "-d", DESCRIBE, EC2];
        fake.answer_next(200, "<Instances/>");
        let asking = agent.start(&[&cloud[..], &args].concat());
        agent.approve(&agent.rung().await, Window::M15).await;
        assert_eq!(ended(asking, 0).await.0, "<Instances/>");
        let args = ["--profile", "other", "-d", DESCRIBE, EC2];
        let (_, said) = ended(agent.start(&[&cloud[..], &args].concat()), EXIT_USAGE).await;
        assert!(said.contains("not the target build"), "{said}");
        agent.end().await;
    };
    let unread = async {
        // A broker that has read them keeps them for a minute, so this is another.
        let (agent, _fake) = enrolled("ec2").await;
        let down = PolicyError::Unavailable("down".to_owned());
        agent.broker.backend.set_aws_fault(down);
        let at = |target| {
            [
                "launch", "--goal", "Look", "--target", target, "--", "aws", EC2,
            ]
        };
        for (target, is_said) in [("build", true), ("cluster", false)] {
            let (_, said) = ended(agent.start(&at(target)), 1).await;
            assert_eq!(said.contains("cannot read"), is_said, "{target}: {said}");
        }
        agent.end().await;
    };
    // Each on a task of its own, as starting a broker and its agent takes the processor.
    let named = tokio::spawn(named);
    unread.await;
    named.await.unwrap();
}

/// The broker fails to say which targets are of AWS, once. Nothing else tells that the command does
/// not mean the target of a launch that names none, which would get its calls.
#[tokio::test(flavor = "multi_thread")]
async fn a_launch_whose_target_is_not_known_does_not_start() {
    all_at_once(
        [
            ("aws", &[][..], false),
            ("aws", &[("AWS_PROFILE", "other")], false),
            // It names one that the checkout is enrolled for.
            ("aws", &[("AWS_PROFILE", "build")], true),
            // Under another name it can be a tool of anything, until the broker says where it goes.
            ("cloud", &[("AWS_PROFILE", "other")], false),
        ],
        |(tool, profile, is_started)| async move {
            let calls = Arc::new(Mutex::new(Vec::new()));
            let seen = calls.clone();
            let (serve, cli, dir) = stream::server(move |req: Request<Incoming>| {
                let mut seen = seen.lock().unwrap();
                let path = req.uri().path().to_owned();
                let is_first = !seen.contains(&path);
                let (status, told) = match path.as_str() {
                    "/v1/offers" if is_first => (503, json!({"error":"down"})),
                    "/v1/offers" => (200, json!({"aws_launches":["build", "cluster"]})),
                    "/v1/launch/register" => (
                        200,
                        json!({"origin":"https://amazonaws.com","end_before":now() + 300,
                        "credential":CREDENTIAL.as_str()}),
                    ),
                    "/v1/launch/close" => (204, json!(null)),
                    _ => (404, json!({"error":"not found"})),
                };
                seen.push(path);
                let body = if status == 204 {
                    String::new()
                } else {
                    told.to_string()
                };
                let answer = Response::builder().status(status);
                let answer = answer.body(Full::new(Bytes::from(body))).unwrap();
                async { Ok::<_, Infallible>(answer) }
            })
            .await;
            let config = cli.config_path().with_file_name("launch.toml");
            let text = fs::read_to_string(&config).unwrap();
            let text = text.replace("[tools]\n", "targets = ['build']\n[tools]\n");
            fs::write(&config, format!("{text}{tool} = '/usr/bin/curl'\n")).unwrap();
            let output = Command::from(cli.command())
                .current_dir(dir)
                .kill_on_drop(true)
                .env_remove("AWS_PROFILE")
                .envs(profile.iter().copied())
                .args(["launch", "--goal", "Look", "--", tool, "--version"])
                .output();
            let output = within_hang("the launch", output).await.unwrap();
            serve.abort();
            let said = String::from_utf8(output.stderr).unwrap();
            assert_eq!(output.status.code(), Some(1), "{said}");
            let is_told = said.contains("did not say which targets are of AWS");
            assert_eq!(is_told, !is_started, "{tool} {profile:?}: {said}");
            let calls = calls.lock().unwrap();
            // The other tool has to register to learn where it goes, and then makes no call.
            let has_registered = calls.iter().any(|path| path == "/v1/launch/register");
            assert_eq!(has_registered, is_started || tool == "cloud", "{calls:?}");
        },
    )
    .await;
}

/// The tool may read all of its folder, so one beside the checkout is not started.
#[tokio::test(flavor = "multi_thread")]
async fn a_tool_beside_the_checkout_is_not_started() {
    let (agent, fake) = enrolled("ec2").await;
    let beside = agent.checkout.parent().unwrap().join("aws");
    fs::write(&beside, "").unwrap();
    let profile = agent.cli.config_path().with_file_name("launch.toml");
    let text = fs::read_to_string(&profile).unwrap();
    let text = text.replace(
        "aws = { path = '/usr/bin/curl'",
        &format!("aws = {{ path = '{}'", beside.display()),
    );
    fs::write(profile, text).unwrap();
    let (_, said) = ended(launch(&agent, &["-d", DESCRIBE, EC2]), 1).await;
    assert!(said.contains("in a folder of its own"), "{said}");
    assert!(fake.calls().is_empty());
    agent.end().await;
}

/// curl joins what each `-d` gives it, in order.
#[tokio::test(flavor = "multi_thread")]
async fn fixed_arguments_come_first() {
    let (agent, fake) = enrolled("ec2").await;
    let profile = agent.cli.config_path().with_file_name("launch.toml");
    let text = fs::read_to_string(&profile).unwrap();
    let (action, version) = DESCRIBE.split_once('&').unwrap();
    let text = text.replace("\"-sS\"", &format!("\"-sS\", \"-d\", {action:?}"));
    fs::write(profile, text).unwrap();
    fake.answer_next(200, "");
    let asking = launch(&agent, &["-d", version, EC2]);
    agent.approve(&agent.rung().await, Window::M15).await;
    ended(asking, 0).await;
    assert_eq!(sent(&fake, "ec2")[0].body, DESCRIBE.as_bytes());
    agent.end().await;
}

/// The owner is asked once, before the launch, which then does not wait.
#[tokio::test(flavor = "multi_thread")]
async fn a_launch_makes_the_calls_that_were_approved_ahead() {
    let (agent, fake) = enrolled("ec2").await;
    let calls = ["aws", "build", "ec2:DescribeInstances"];
    let time = ["--region", "eu-west-1", "--for", "1h"];
    let check = [&["check"][..], &calls, &time].concat();
    let ask = [
        &["request"][..],
        &calls,
        &time,
        &["--goal", "Look at night"],
    ]
    .concat();
    let what = "aws ec2:DescribeInstances on build, region eu-west-1";
    let (said, _) = agent.run(&check, EXIT_NO_GRANT).await;
    assert_eq!(said, format!("needs the owner's approval: {what}\n"));

    let asking = agent.start(&ask);
    agent.approve(&agent.rung().await, Window::H1).await;
    let (said, _) = ended(asking, 0).await;
    assert!(said.starts_with(&format!("approved: {what}")), "{said}");
    let (said, _) = agent.run(&check, 0).await;
    assert!(said.starts_with("allowed until "), "{said}");
    fake.answer_next(200, "<Instances/>");
    let (answer, _) = ended(launch(&agent, &["-d", DESCRIBE, EC2]), 0).await;
    assert_eq!(answer, "<Instances/>");
    assert_eq!(agent.broker.capture.rung().len(), 1);
    agent.end().await;
}

/// The broker says why, and asks nobody.
#[tokio::test(flavor = "multi_thread")]
async fn calls_that_cannot_be_asked_for_ahead_exit_64_saying_why() {
    let (agent, _fake) = enrolled("ec2").await;
    let calls = [
        (
            "ec2:DescribeInstances",
            ["--region", "us-west-2"],
            "its regions are eu-west-1",
        ),
        (
            "lambda:MakeCoffee",
            ["--region", "eu-west-1"],
            "does not know the operation",
        ),
        (
            "ses:TagResource",
            ["--region", "eu-west-1"],
            "--endpoint: email, mail-manager",
        ),
        (
            "cognito-idp:InitiateAuth",
            ["--region", "eu-west-1"],
            "no rule can cover it",
        ),
        (
            "s3:CreateSession",
            ["--region", "eu-west-1"],
            "does not call CreateSession",
        ),
        (
            "ec2:describe-instances",
            ["--region", "eu-west-1"],
            "Did you mean ec2:DescribeInstances?",
        ),
    ];
    join_all(calls.map(async |(call, flags, named)| {
        let check = [&["check", "aws", "build", call][..], &flags].concat();
        let (said, why) = agent.run(&check, EXIT_USAGE).await;
        assert!(said.contains(named), "{said}");
        assert!(why.contains("do what the answer says"), "{why}");
        let ask = [
            &["request", "aws", "build", call][..],
            &flags,
            &["--goal", "x"],
        ]
        .concat();
        let (_, said) = agent.run(&ask, EXIT_USAGE).await;
        assert!(said.contains(named), "{said}");
    }))
    .await;
    let other = ["check", "aws", "other", "ec2:RunInstances"];
    let (said, _) = agent.run(&other, EXIT_NO_GRANT).await;
    assert!(said.contains("not possible"), "{said}");

    let unknown = ["check", "aws", "build", "lambda:PUT /2015-03-31/new?acl&b"];
    let (said, _) = agent.run(&unknown, EXIT_NO_GRANT).await;
    assert!(said.contains("with the whole role warden-build"), "{said}");
    assert_eq!(agent.broker.capture.rung().len(), 0);
    agent.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_size_of_an_object_is_the_one_of_aws() {
    let (agent, fake) = enrolled("s3").await;
    let headers = [("content-length", "5000"), ("x-amz-meta-owner", "ci")];
    fake.answer_with(200, &headers, "");
    let asking = launch(&agent, &["--profile", "build", "-I", OBJECT]);
    agent.approve(&agent.rung().await, Window::M15).await;
    let (head, _) = ended(asking, 0).await;
    let head = head.to_ascii_lowercase();
    for line in ["content-length: 5000\r\n", "x-amz-meta-owner: ci\r\n"] {
        assert!(head.contains(line), "{head}");
    }
    agent.end().await;
}

/// The owner approves the upload when it is made, and the download ahead.
#[tokio::test(flavor = "multi_thread")]
async fn an_object_is_uploaded_and_downloaded() {
    let (agent, fake) = enrolled("s3").await;
    fake.answer_next(200, "");
    let uploading = launch(&agent, &["-X", "PUT", "--data-binary", "hello", OBJECT]);
    agent.approve(&agent.rung().await, Window::M15).await;
    // The download is asked for while the upload, which has read its configuration, goes on.
    let ask = ["request", "aws", "build", "s3:GetObject", "--goal", "Look"];
    let asking = agent.start(&[&ask[..], &["--for", "1h"]].concat());
    agent.approve(&agent.rung().await, Window::H1).await;
    let (_, said) = ended(uploading, 0).await;
    assert!(said.contains("PUT /bucket/key at AWS"));
    ended(asking, 0).await;
    fake.answer_next(200, "hello");
    let (answer, _) = ended(launch(&agent, &[OBJECT]), 0).await;
    assert_eq!(answer, "hello");
    assert_eq!(agent.broker.capture.rung().len(), 2);

    let calls = sent(&fake, "s3");
    let [put, get] = calls.as_slice() else {
        panic!("{} calls", calls.len());
    };
    assert_eq!(
        (put.method.as_str(), put.body.as_slice()),
        ("PUT", &b"hello"[..])
    );
    assert_eq!(
        (get.method.as_str(), get.body.as_slice()),
        ("GET", &b""[..])
    );
    for (call, allowed, other) in [
        (put, "\"s3:PutObject\"", "\"s3:GetObject\""),
        (get, "\"s3:GetObject\"", "\"s3:PutObject\""),
    ] {
        assert_eq!(call.path, "/bucket/key");
        let policy = call.policy.as_deref().unwrap();
        assert!(
            policy.contains(allowed) && !policy.contains(other),
            "{allowed}"
        );
    }
    agent.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upload_arrives_without_its_frames() {
    const FRAMED: &str = "5\r\nhello\r\n0\r\nx-amz-checksum-crc32:NhCmhg==\r\n\r\n";
    let (agent, fake) = enrolled("s3").await;
    fake.answer_next(200, "");
    let tags = format!("{OBJECT}?tagging");
    let mut args = vec!["-X", "PUT", "--data-binary", FRAMED, &tags];
    for header in [
        "Content-Type: application/octet-stream",
        "Content-Encoding: aws-chunked",
        "Transfer-Encoding: chunked",
        "Expect: 100-continue",
        "X-Amz-Content-SHA256: STREAMING-UNSIGNED-PAYLOAD-TRAILER",
        "X-Amz-Decoded-Content-Length: 5",
        "X-Amz-Trailer: x-amz-checksum-crc32",
    ] {
        args.extend(["-H", header]);
    }
    let asking = launch(&agent, &args);
    agent.approve(&agent.rung().await, Window::M15).await;
    ended(asking, 0).await;
    let calls = sent(&fake, "s3");
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].body, b"hello");
    assert_eq!(calls[0].headers["x-amz-checksum-crc32"], "NhCmhg==");
    assert!(!calls[0].headers.contains_key("content-encoding"));
    agent.end().await;
}

/// What the stand-in for an AWS CLI that gives up is started with.
const GIVES_UP: &str = "gives-up-fixture";

/// The stand-in: makes a call, says so, and once it is told to leaves without an answer, as if that
/// was fine.
async fn give_up() {
    use tokio::io::AsyncWriteExt as _;
    use tokio::signal::unix::{SignalKind, signal};
    let mut leave = signal(SignalKind::user_defined1()).unwrap();
    let proxy = std::env::var("HTTPS_PROXY").unwrap();
    let proxy = TcpStream::connect(proxy.strip_prefix("http://").unwrap());
    let mut tunnel = BufReader::new(proxy.await.unwrap());
    let host = EC2.strip_prefix("https://").unwrap().trim_end_matches('/');
    let connect = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
    tunnel.write_all(connect.as_bytes()).await.unwrap();
    let mut answer = String::new();
    while !answer.ends_with("\r\n\r\n") {
        assert_ne!(tunnel.read_line(&mut answer).await.unwrap(), 0, "{answer}");
    }
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    let mut connection = stream::encrypted(tunnel.into_inner(), host, "AWS_CA_BUNDLE").await;
    let headers: Vec<_> = signed("ec2")
        .into_iter()
        .filter(|arg| arg != "-H")
        .collect();
    let call = format!(
        "POST / HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\n\
         Content-Type: application/x-www-form-urlencoded\r\n{}\r\n\r\n{DESCRIBE}",
        DESCRIBE.len(),
        headers.join("\r\n")
    );
    connection.write_all(call.as_bytes()).await.unwrap();
    connection.flush().await.unwrap();
    println!("\nasked by {}", std::process::id());
    leave.recv().await;
}

/// The AWS CLI itself ends with 0 for some of these.
#[tokio::test(flavor = "multi_thread")]
async fn a_caller_timeout_fails_the_launch_even_when_the_tool_exits_zero() {
    if std::env::args().any(|arg| arg == GIVES_UP) {
        return give_up().await;
    }
    let (agent, fake) = enrolled("ec2").await;
    let profile = agent.cli.config_path().with_file_name("launch.toml");
    let text = fs::read_to_string(&profile).unwrap();
    let (others, _) = text.split_once("aws = ").unwrap();
    let this = std::env::current_exe().unwrap().canonicalize().unwrap();
    let itself = concat!(
        "e2e_signed::launch::aws::",
        "a_caller_timeout_fails_the_launch_even_when_the_tool_exits_zero"
    );
    let args = ["--exact", "--nocapture", itself, "--", GIVES_UP];
    let tool = format!("aws = {{ path = '{}', args = {args:?} }}\n", this.display());
    fs::write(&profile, format!("{others}{tool}")).unwrap();

    let mut launched = launch(&agent, &[]);
    let mut said = BufReader::new(launched.stdout.take().unwrap()).lines();
    let tool = within_hang("the call of the tool", async {
        loop {
            let line = said.next_line().await.unwrap().expect("the tool ended");
            if let Some(pid) = line.strip_prefix("asked by ") {
                return Pid::from_raw(pid.parse().unwrap()).unwrap();
            }
        }
    })
    .await;
    // The call is under way, and nobody decides.
    agent.rung().await;
    kill_process(tool, Signal::USR1).unwrap();
    let (_, said) = ended(launched, 1).await;
    assert!(!said.contains("tool failed"), "{said}");
    let unanswered = "tool ended without an answer to one of its calls";
    assert!(said.contains(unanswered), "{said}");
    assert_eq!(fake.calls().len(), 0);
    agent.end().await;
}

/// Once each: neither the tool nor the launcher sends a call again.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_that_was_not_answered_is_not_repeated_and_names_aws() {
    let args = ["--retry", "2", "-d", DESCRIBE, EC2];
    let too_large = "a".repeat(1024 * 1024 + 1);
    let broker = started().await;
    let unanswered = [
        (
            "lost",
            true,
            ["its outcome is unknown", "connection was lost"],
        ),
        (
            "large",
            false,
            ["withheld: the answer is larger than 1 MiB", "smaller page"],
        ),
    ];
    let on = broker.clone();
    let unanswered = all_at_once(unanswered, move |(name, is_lost, causes)| {
        let (broker, too_large) = (on.clone(), too_large.clone());
        async move {
            let (agent, fake) = enrolled_as(name, name, &broker, "ec2").await;
            if is_lost {
                fake.cut_next();
            } else {
                fake.answer_next(200, &too_large);
            }
            let asking = launch(&agent, &args);
            agent.approve(&agent.rung().await, Window::M15).await;
            let (_, said) = ended(asking, 1).await;
            for part in [
                "The call was sent to AWS",
                "check the state before you repeat it",
                "the outcome is unknown for DescribeInstances at AWS",
            ]
            .iter()
            .chain(&causes)
            {
                assert!(said.contains(part), "{part}: {said}");
            }
            // Warden does not know it better than the page of the call.
            for part in ["launch state unavailable", "only reads)"] {
                assert!(!said.contains(part), "{part}: {said}");
            }
            assert_eq!(sent(&fake, "ec2").len(), 1);
            agent.end().await;
        }
    });

    let refused = async {
        let (agent, fake) = enrolled_as("refused", "refused", &broker, "ec2").await;
        fake.refuse_login(403);
        let asking = launch(&agent, &args);
        agent.approve(&agent.rung().await, Window::M15).await;
        let (_, said) = ended(asking, 1).await;
        let refused = "Not sent: AWS refused warden's own login (403)";
        assert!(said.contains(refused), "{said}");
        assert_eq!(sent(&fake, "ec2").len(), 0);
        agent.end().await;
    };
    tokio::join!(unanswered, refused);
}
