//! Launches to AWS: real CLI, launcher and broker, and a fake of AWS. The tool is a sandboxed curl
//! that sends what the AWS CLI was recorded to send.

use std::fs;

use tokio::process::Child;
use warden_broker::testkit::{
    TestBroker,
    aws::{FakeAws, ROLE, Seen},
    tailscale::issuer,
};
use warden_broker_proto::Window;

use super::{
    agent::{Agent, EXIT_NO_GRANT, EXIT_USAGE, ended},
    relay::Forward,
};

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
    let broker = TestBroker::new().await;
    broker.clock.follow_system();
    let fake = FakeAws::start_at(&issuer().jwks(None).unwrap(), broker.clock.clone()).await;
    fake.role(ROLE, "warden:aws:build");
    let key = broker.enroll_aws_launcher(fake.target("build")).await;
    // Nothing is reached by a name of its own here.
    let nowhere = Forward::start(([127, 0, 0, 1], 9).into(), None).await;
    let agent = Agent::new(broker, &key, nowhere).await;
    let profile = agent.cli.config_path().with_file_name("launch.toml");
    let fixed = [vec!["-q".to_owned(), "-sS".to_owned()], signed(service)].concat();
    let text = fs::read_to_string(&profile).unwrap();
    let text = text.replace("[tools]\n", "targets = ['build']\n[tools]\n");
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
    let asking = agent.start_as(&link, &args, &session);
    let token = agent.rung().await;
    assert_eq!(sent(&fake, "ec2").len(), 0);
    agent.approve(&token, Window::M15).await;
    let (answer, said) = ended(asking, 0).await;
    assert_eq!(answer, "<Instances/>");
    assert!(said.contains("DescribeInstances at AWS"), "{said}");
    let ahead = "`warden request aws build <service>:<Operation> --region eu-west-1`";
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
    let what = "aws ec2:DescribeInstances on build, AWS account 123456789012, role warden-build, \
                region eu-west-1";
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
    for (call, flags, named) in [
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
            "without a credential",
        ),
    ] {
        let check = [&["check", "aws", "build", call][..], &flags].concat();
        let (said, _) = agent.run(&check, EXIT_USAGE).await;
        assert!(said.contains(named), "{said}");
        let ask = [
            &["request", "aws", "build", call][..],
            &flags,
            &["--goal", "x"],
        ]
        .concat();
        let (_, said) = agent.run(&ask, EXIT_USAGE).await;
        assert!(said.contains(named), "{said}");
    }
    let (_, said) = agent
        .run(&["check", "aws", "other", "ec2:RunInstances"], EXIT_USAGE)
        .await;
    assert!(said.contains("It offers: build"), "{said}");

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

/// The AWS CLI itself ends with 0 for some of these.
#[tokio::test(flavor = "multi_thread")]
async fn a_caller_timeout_fails_the_launch_even_when_the_tool_exits_zero() {
    let (agent, fake) = enrolled("ec2").await;
    // Nobody decides. What curl does next ends well, and so does curl.
    let args = [
        "--max-time",
        "0.5",
        "-d",
        DESCRIBE,
        EC2,
        "--next",
        "file:///dev/null",
    ];
    let (_, said) = ended(launch(&agent, &args), 1).await;
    assert!(!said.contains("tool failed"), "{said}");
    assert_eq!(fake.calls().len(), 0);
    agent.end().await;
}

/// Once each: neither the tool nor the launcher sends a call again.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_that_was_not_answered_is_not_repeated_and_names_aws() {
    let (agent, fake) = enrolled("ec2").await;
    let args = ["--retry", "2", "-d", DESCRIBE, EC2];
    fake.cut_next();
    let asking = launch(&agent, &args);
    agent.approve(&agent.rung().await, Window::M15).await;
    let (_, said) = ended(asking, 1).await;
    let unknown = "the outcome is unknown for DescribeInstances at AWS";
    assert!(said.contains(unknown), "{said}");
    assert_eq!(sent(&fake, "ec2").len(), 1);

    fake.refuse_login(403);
    let asking = launch(&agent, &args);
    agent.approve(&agent.rung().await, Window::M15).await;
    let (_, said) = ended(asking, 1).await;
    let refused = "Not sent: AWS refused warden's own login (403)";
    assert!(said.contains(refused), "{said}");
    assert_eq!(sent(&fake, "ec2").len(), 1);
    agent.end().await;
}
