use super::{
    Broker, Config, Duration, Execute, HeaderValue, LAUNCH_PROTOCOL, Operation, Reference, Refused,
    Register, Request, STANDARD, Transport, operation, unix_now,
};
use crate::{config::SshKeyConfig, sign::testing::TestAgent};
use base64::Engine as _;
use warden_broker::testkit::{
    HttpsUpstream,
    upstream::{Gate, Scripted},
};
use warden_broker_proto::{Id, signing::Audience};

/// The client of a launch at `server`, with the agent that holds its key.
async fn client(server: &HttpsUpstream) -> (Broker, TestAgent) {
    let agent = TestAgent::start();
    let key = warden_broker::test_keys::random_key(ssh_key::Algorithm::Ed25519);
    agent.add(&key);
    let config = Config {
        server: server.origin().parse().unwrap(),
        agent: "build-agent".parse().unwrap(),
        device: false,
        ssh_key: Some(SshKeyConfig {
            public_key: key.public_key().to_openssh().unwrap(),
            agent_socket: Some(agent.socket.clone()),
            audience: Audience::random(),
        }),
        hook: None,
    };
    let registration = Register {
        protocol: Some(LAUNCH_PROTOCOL),
        session: Id::random(),
        generation: Id::random(),
        project: Id::random(),
        repository: "example/service".parse().unwrap(),
        target: "cluster".parse().unwrap(),
        goal: "monitor a job".to_owned().try_into().unwrap(),
    };
    let broker = Broker::new(
        &config,
        registration,
        Some(server.ca_pem().as_bytes()),
        None,
    )
    .await
    .unwrap();
    (broker, agent)
}

#[tokio::test]
async fn a_broker_that_is_too_old_is_to_be_upgraded_first() {
    // One of 0.36.0 does not say which protocol it speaks.
    for (protocol, too_old) in [(None, true), (Some(1), true), (Some(2), false)] {
        let server = HttpsUpstream::start().await;
        let (broker, _agent) = client(&server).await;
        let mut info = serde_json::json!({"protocols":[],"audience":Audience::random()});
        if let Some(protocol) = protocol {
            info["launch_protocol"] = protocol.into();
        }
        server.script_route("/v1/launch/register", Scripted::status(403));
        server.script_route("/v1/info", Scripted::with_body(200, info.to_string()));
        let refused = format!("{:#}", broker.register().await.err().unwrap());
        assert_eq!(refused.contains("upgrade the broker"), too_old, "{refused}");
        assert!(refused.contains("403"), "{refused}");
    }
}

#[tokio::test]
async fn a_refusal_keeps_the_brokers_reason_within_bounds() {
    let error = |text: &str| serde_json::json!({ "error": text }).to_string();
    let long = "a".repeat(5000);
    let status = "(429 Too Many Requests)";
    for (body, header, said) in [
        // The broker's reason has the time to wait, which is not said twice.
        (
            error("too many: try again in 7 s"),
            Some("7"),
            format!("{status}: too many: try again in 7 s"),
        ),
        (error("a\u{1b}[2Jb\nc"), None, format!("{status}: a?[2Jb?c")),
        (
            error(&long),
            None,
            format!("{status}: {}…", "a".repeat(600)),
        ),
        // A gateway in between has no reason that can be read.
        (
            "<html>".to_owned(),
            Some("7"),
            format!("{status}: try again in 7 s"),
        ),
        (error(&"a".repeat(20_000)), None, status.to_owned()),
        (String::new(), Some("soon"), status.to_owned()),
    ] {
        let server = HttpsUpstream::start().await;
        let (broker, _agent) = client(&server).await;
        let mut refusal = Scripted::with_body(429, body);
        if let Some(seconds) = header {
            refusal = refusal.header("retry-after", seconds);
        }
        server.script_route("/v1/launch/register", refusal);
        let refused = broker.renew().await.err().unwrap().to_string();
        assert_eq!(
            refused,
            format!("broker refused the launch operation {said}")
        );
    }
}

/// What the launcher makes of a broker that answers its status polls with `polls`, in turn,
/// and how many it sent.
async fn polled(polls: Vec<Scripted>) -> (Result<(), String>, usize) {
    let server = HttpsUpstream::start().await;
    let (mut broker, _agent) = client(&server).await;
    broker.poll = Duration::from_millis(1);
    let created = serde_json::json!({"operation_b64":proposed(&broker),"status":"pending"});
    server.script_route(
        "/v1/launch/create",
        Scripted::with_body(200, created.to_string()),
    );
    for mut poll in polls {
        // One that answers with a status answers about this operation.
        if let Ok(status) = String::from_utf8(poll.body.clone())
            && poll.status == 200
            && poll.breaks.is_none()
        {
            let mut entry = created.clone();
            // What follows a bar is what ended it, and why.
            let mut parts = status.split('|');
            entry["status"] = parts.next().unwrap().into();
            if let (Some(by), Some(reason)) = (parts.next(), parts.next()) {
                entry["ended"] = serde_json::json!({"by":by,"reason":reason});
            }
            poll.body = entry.to_string().into_bytes();
        }
        server.script_route("/v1/launch/status", poll);
    }
    let decided = broker.approve(&jobs(), None).await;
    let sent = server.received().len() - 1;
    (decided.map(|_| ()).map_err(|e| format!("{e:#}")), sent)
}

/// `GET /v1/jobs`.
fn jobs() -> Request {
    Request {
        transport: Transport::Http,
        method: "GET".into(),
        host: None,
        path_and_query: "/v1/jobs".into(),
        headers: vec![("accept".into(), STANDARD.encode("*/*"))],
        body_b64: String::new(),
    }
}

/// The operation that a broker makes of `GET /v1/jobs` for the launch of `broker`.
fn proposed(broker: &Broker) -> String {
    let seed = include_str!("../../../../../fuzz/seeds/proxy_operation/nomad");
    let seed: serde_json::Value = serde_json::from_str(seed).unwrap();
    let mut scope: operation::Scope = serde_json::from_value(seed["scope"].clone()).unwrap();
    let launch = &broker.registration;
    scope.audience = broker.login.audience().clone();
    scope.session = launch.session.clone();
    scope.generation = launch.generation.clone();
    scope.project = launch.project.clone();
    scope.issued = unix_now() - 1;
    scope.dispatch_before = unix_now() + 2100;
    scope.end_before = scope.dispatch_before;
    let accept = (&hyper::header::ACCEPT, &HeaderValue::from_static("*/*"));
    let request = operation::Request {
        transport: operation::Transport::Http,
        method: &hyper::Method::GET,
        host: None,
        path_and_query: &"/v1/jobs".parse().unwrap(),
        headers: &[accept],
        body: b"",
    };
    let op = Operation::bind(&scope, request, unix_now()).unwrap();
    STANDARD.encode(op.encode())
}

/// The owner is shown what the operation says, so it must be for where the tool's calls go.
#[tokio::test]
async fn an_operation_for_another_provider_is_refused() {
    let server = HttpsUpstream::start().await;
    let (broker, _agent) = client(&server).await;
    let end = unix_now() + 900;
    let registered = serde_json::json!({"origin":"https://api.example","end_before":end,
        "tailnet":"example.ts.net"});
    server.script_route(
        "/v1/launch/register",
        Scripted::with_body(200, registered.to_string()),
    );
    broker.register().await.unwrap();
    assert_eq!(broker.tailnet(), Some("example.ts.net"));

    let created = serde_json::json!({"operation_b64":proposed(&broker),"status":"approved"});
    server.script_route(
        "/v1/launch/create",
        Scripted::with_body(200, created.to_string()),
    );
    let refused = broker.propose(&jobs(), None).await.err().unwrap();
    assert!(refused.to_string().contains("different launch"));
}

/// A broker of the version before calls had a host refuses the body, for a reason that it does
/// not give.
#[tokio::test]
async fn an_older_peer_is_told_to_upgrade() {
    let words =
        "this broker is older than this launcher and cannot take AWS calls: upgrade the broker";
    let aws = Request {
        host: Some("iam.amazonaws.com".to_owned()),
        ..jobs()
    };
    for (request, hosts, is_told) in [
        (&aws, None, true),
        (&aws, Some(["amazonaws.com"]), false),
        (&jobs(), None, false),
    ] {
        let server = HttpsUpstream::start().await;
        let (broker, _agent) = client(&server).await;
        let mut info = serde_json::json!({"protocols":[],"audience":Audience::random()});
        if let Some(hosts) = hosts {
            info["launch_hosts"] = serde_json::json!(hosts);
        }
        server.script_route(
            "/v1/launch/create",
            Scripted::with_body(403, r#"{"error":"launch refused"}"#),
        );
        server.script_route("/v1/info", Scripted::with_body(200, info.to_string()));
        let refused = broker.propose(request, None).await.err().unwrap();
        // The tool is told the reason of this type alone.
        let refused = refused.downcast_ref::<Refused>().unwrap().to_string();
        assert_eq!(refused.contains(words), is_told, "{refused}");
        assert!(refused.contains("403"), "{refused}");
    }
}

#[tokio::test]
async fn a_poll_that_got_no_answer_is_repeated_and_a_refused_one_is_not() {
    let (decided, sent) = polled(vec![
        Scripted::status(503),
        Scripted::status(429),
        Scripted::with_body(200, "{").cut(),
        Scripted::with_body(200, "approved"),
    ])
    .await;
    assert_eq!((decided, sent), (Ok(()), 4));

    let (decided, sent) = polled(vec![
        Scripted::status(403),
        Scripted::with_body(200, "approved"),
    ])
    .await;
    assert!(decided.unwrap_err().contains("403"));
    assert_eq!(sent, 1);
}

#[tokio::test]
async fn an_operation_that_ended_says_why_and_what_to_do_next() {
    // An older broker does not say what ended it: then the causes are listed.
    for (status, cause, next) in [
        ("denied", "", "Ask the owner"),
        ("expired", "five minutes", "when the owner is there"),
        ("cancelled", "withdrawn", "Run the command again"),
        ("revoked", "broker restarted", "Run the command again"),
        ("uncertain", "", "Find out what it did"),
    ] {
        let (decided, _) = polled(vec![Scripted::with_body(200, status)]).await;
        let said = decided.unwrap_err();
        assert!(said.contains(next), "{status}: {said}");
        assert!(said.contains(cause), "{status}: {said}");
        if cause.is_empty() {
            continue;
        }
        let told = format!("{status}|cause|this\u{1b}happened");
        let (decided, _) = polled(vec![Scripted::with_body(200, told)]).await;
        let said = decided.unwrap_err();
        assert!(said.contains(next), "{status}: {said}");
        assert!(said.contains("this?happened"), "{status}: {said}");
        assert!(!said.contains(cause), "{status}: {said}");
    }
    let told = "revoked|owner|the owner revoked it";
    let (decided, _) = polled(vec![Scripted::with_body(200, told)]).await;
    let said = decided.unwrap_err();
    assert!(said.contains("Ask the owner"), "{said}");
}

/// The command must not hang on a broker that is gone, and an older one has no such route.
#[tokio::test]
async fn an_abandon_that_is_not_confirmed_ends() {
    let server = HttpsUpstream::start().await;
    let (broker, _agent) = client(&server).await;
    let reference = Reference {
        operation_b64: proposed(&broker),
    };
    server.script_route("/v1/launch/abandon", Scripted::status(404));
    assert!(broker.abandon(&reference).await.is_err());

    let never = Gate::new();
    server.script_route("/v1/launch/abandon", Scripted::status(200).held_by(&never));
    let abandon = broker.abandon(&reference);
    tokio::pin!(abandon);
    tokio::select! {
        ended = &mut abandon => panic!("ended before the broker had it: {ended:?}"),
        () = async {
            while server.received().len() < 2 {
                tokio::task::yield_now().await;
            }
        } => {}
    }
    tokio::time::pause();
    tokio::time::advance(super::ABANDON).await;
    let error = abandon.await.unwrap_err();
    assert!(error.is::<tokio::time::error::Elapsed>(), "{error:#}");
}

// warden-wnic.21: a blocking use can outlive an ordinary broker POST.
#[tokio::test]
async fn signed_use_waits_for_one_delayed_reply() {
    let server = HttpsUpstream::start().await;
    let (broker, _agent) = client(&server).await;
    let request = Execute {
        operation_b64: "AQ==".into(),
        request: Request {
            transport: Transport::Http,
            method: "GET".into(),
            host: None,
            path_and_query: "/v1/jobs?index=2&wait=60000ms".into(),
            headers: vec![],
            body_b64: String::new(),
        },
    };
    for (index, (path, seconds, delivered)) in [
        ("/v1/launch/register", 31, false),
        ("/v1/launch/use", 60, true),
        ("/v1/launch/use", 311, false),
    ]
    .into_iter()
    .enumerate()
    {
        let gate = Gate::new();
        let reply = if path == "/v1/launch/register" {
            r#"{"origin":"https://cluster.invalid","end_before":300}"#
        } else {
            r#"{"status":200,"headers":[],"body_b64":"W10="}"#
        };
        server.script_route(path, Scripted::with_body(200, reply).held_by(&gate));
        let response = async {
            if path == "/v1/launch/register" {
                broker.register().await.map(|_| ())
            } else {
                let signed = broker.sign_use(&request).await.unwrap();
                broker.execute(signed).await.map(|_| ())
            }
        };
        tokio::pin!(response);
        tokio::select! {
            result = &mut response => panic!("exchange ended before dispatch: {result:?}"),
            () = async {
                while server.received().len() <= index {
                    tokio::task::yield_now().await;
                }
            } => {}
        }
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(seconds)).await;
        tokio::time::resume();
        gate.open();
        let result = response.await;
        if delivered {
            result.unwrap();
        } else {
            assert!(
                result
                    .unwrap_err()
                    .downcast_ref::<reqwest::Error>()
                    .is_some_and(reqwest::Error::is_timeout)
            );
        }
        assert_eq!(server.received().len(), index + 1);
    }
}
