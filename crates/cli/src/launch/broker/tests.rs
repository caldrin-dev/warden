use super::{
    Broker, Config, Duration, Execute, HeaderValue, LAUNCH_PROTOCOL, Operation, Reference, Refused,
    Register, Request, STANDARD, Transport, operation, unix_now,
};
use crate::{config::SshKeyConfig, sign::testing::TestAgent};
use base64::Engine as _;
use warden_broker::testkit::{
    HttpsUpstream, Keyed, KeyedServer, Received,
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
        server_key: None,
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
    for (protocol, too_old) in [
        (None, true),
        (Some(1), true),
        (Some(2), true),
        (Some(3), false),
    ] {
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

/// A credential as a broker gives it to a launch, new each time.
fn new_credential() -> String {
    format!("wdl_{}", Id::random())
}

/// As [`client`], with the credential of a launch that was registered before.
async fn launched(server: &HttpsUpstream) -> (Broker, TestAgent) {
    let (broker, agent) = client(server).await;
    broker.credential.set(new_credential().into()).unwrap();
    (broker, agent)
}

/// Have `server` register the next launch for 15 minutes. Returns the credential.
fn registers(server: &HttpsUpstream) -> String {
    let credential = new_credential();
    let registered = serde_json::json!({"origin":"https://cluster.invalid",
        "end_before":unix_now() + 900,"credential":credential});
    server.script_route(
        "/v1/launch/register",
        Scripted::with_body(200, registered.to_string()),
    );
    credential
}

/// Whether `call` shows `credential` and nothing else that says who calls.
fn is_only_by(call: &Received, credential: &str) -> bool {
    let shown: Vec<_> = call.headers.get_all("authorization").iter().collect();
    shown == [format!("WardenLaunch {credential}").as_str()]
        && !call
            .headers
            .keys()
            .any(|name| name.as_str().starts_with("warden-"))
}

#[tokio::test]
async fn the_launcher_renews_with_its_credential() {
    let server = HttpsUpstream::start().await;
    let (broker, _agent) = client(&server).await;
    let credential = registers(&server);
    broker.register().await.unwrap();
    let end = unix_now() + 900;
    let renewed = serde_json::json!({ "end_before": end });
    server.script_route(
        "/v1/launch/renew",
        Scripted::with_body(200, renewed.to_string()),
    );
    assert_eq!(broker.renew().await.unwrap().end_before, end);

    // A launch that is over is refused, and never registered again.
    server.script_route("/v1/launch/renew", Scripted::status(403));
    let refused = broker.renew().await.err().unwrap();
    assert!(refused.to_string().contains("403"), "{refused}");
    let calls = server.received();
    let paths: Vec<_> = calls.iter().map(|call| &*call.path_and_query).collect();
    let renew = "/v1/launch/renew";
    assert_eq!(paths, ["/v1/launch/register", renew, renew]);
    assert!(calls[0].headers.contains_key("warden-signature"));
    for call in &calls[1..] {
        assert!(is_only_by(call, &credential));
        assert_eq!(call.body, b"{}");
    }
}

#[tokio::test]
async fn a_broker_of_protocol_2_is_too_old() {
    // It refuses the registration, or takes it and gives no credential.
    let without = serde_json::json!({"origin":"https://cluster.invalid",
        "end_before":unix_now() + 900});
    for registered in [
        Scripted::status(403),
        Scripted::with_body(200, without.to_string()),
    ] {
        let server = HttpsUpstream::start().await;
        let (broker, _agent) = client(&server).await;
        let is_refused = registered.status == 403;
        server.script_route("/v1/launch/register", registered);
        if is_refused {
            let info = serde_json::json!({"protocols":[],"audience":Audience::random(),
                "launch_protocol":2});
            server.script_route("/v1/info", Scripted::with_body(200, info.to_string()));
        }
        let said = format!("{:#}", broker.register().await.err().unwrap());
        assert!(said.contains("upgrade the broker first"), "{said}");

        // No call is signed in its place, but the launch may be registered, so it is closed.
        assert!(broker.renew().await.is_err());
        assert!(broker.propose(&jobs(), None).await.is_err());
        server.script_route("/v1/launch/close", Scripted::status(204));
        broker.close().await.unwrap();
        let calls = server.received();
        let is_other = |call: &&Received| call.path_and_query != "/v1/info";
        let calls: Vec<_> = calls.iter().filter(is_other).collect();
        let paths: Vec<_> = calls.iter().map(|call| &*call.path_and_query).collect();
        assert_eq!(paths, ["/v1/launch/register", "/v1/launch/close"]);
        for call in calls {
            assert!(call.headers.contains_key("warden-signature"));
            assert!(!call.headers.contains_key("authorization"));
        }
    }
}

#[tokio::test]
async fn a_launch_makes_calls_without_the_signing_agent() {
    let server = HttpsUpstream::start().await;
    let (broker, agent) = client(&server).await;
    let credential = registers(&server);
    broker.register().await.unwrap();
    let socket = agent.socket.clone();
    drop(agent);
    assert!(std::os::unix::net::UnixStream::connect(socket).is_err());

    let renewed = serde_json::json!({ "end_before": unix_now() + 900 });
    let created = serde_json::json!({"operation_b64":proposed(&broker),"status":"approved"});
    let reply = r#"{"status":200,"headers":[],"body_b64":"W10="}"#;
    for (path, answer) in [
        ("/v1/launch/renew", renewed.to_string()),
        ("/v1/launch/create", created.to_string()),
        ("/v1/launch/use", reply.to_owned()),
    ] {
        server.script_route(path, Scripted::with_body(200, answer));
    }
    server.script_route("/v1/launch/close", Scripted::status(204));
    broker.renew().await.unwrap();
    let reference = broker.approve(&jobs(), None).await.unwrap();
    let call = Broker::prepare(reference, jobs()).unwrap();
    let reply = broker.execute(broker.ready_use(&call).unwrap()).await;
    assert_eq!(reply.unwrap().status, 200);
    broker.close().await.unwrap();
    let calls = server.received();
    assert_eq!(calls.len(), 5);
    assert!(calls[1..].iter().all(|call| is_only_by(call, &credential)));
}

/// Errors and debug output are what a log can get.
#[tokio::test]
async fn no_error_or_debug_output_has_the_credential() {
    let server = HttpsUpstream::start().await;
    let (broker, _agent) = client(&server).await;
    let credential = registers(&server);
    let registered = broker.register().await.unwrap();
    assert!(registered.credential.is_none());
    let call = Execute {
        operation_b64: "AQ==".into(),
        request: jobs(),
    };
    let ready = broker.ready_use(&call).unwrap();
    let mut said = format!("{:?} {:?}", ready.0, broker.credential);
    for answer in [
        Scripted::status(401),
        Scripted::status(403),
        Scripted::with_body(200, "{"),
        Scripted::unanswered(),
    ] {
        server.script_route("/v1/launch/renew", answer);
        let failed = broker.renew().await.err().unwrap();
        said = format!("{said} {failed:?} {failed:#}");
    }
    assert!(!said.contains(&credential), "a credential was printed");

    // One that no header can hold, or that is none, is not repeated either.
    for wrong in ["wdl_a\nb", "wdl_", "other"] {
        let (broker, _agent) = client(&server).await;
        let registered = serde_json::json!({"origin":"https://cluster.invalid",
            "end_before":unix_now() + 900,"credential":wrong});
        server.script_route(
            "/v1/launch/register",
            Scripted::with_body(200, registered.to_string()),
        );
        let failed = format!("{:?}", broker.register().await.err().unwrap());
        assert!(failed.contains("invalid broker response"), "{failed}");
        assert!(!failed.contains(wrong), "{failed}");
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
        let (broker, _agent) = launched(&server).await;
        let mut refusal = Scripted::with_body(429, body);
        if let Some(seconds) = header {
            refusal = refusal.header("retry-after", seconds);
        }
        server.script_route("/v1/launch/renew", refusal);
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
    let (mut broker, _agent) = launched(&server).await;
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
        "tailnet":"example.ts.net","credential":new_credential()});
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
        let (broker, _agent) = launched(&server).await;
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
    let statuses = [
        ("denied", "", "Ask the owner"),
        ("expired", "five minutes", "when the owner is there"),
        ("cancelled", "withdrawn", "Run the command again"),
        ("revoked", "broker restarted", "Run the command again"),
        ("uncertain", "", "Find out what it did"),
    ];
    // All at once: each has a server, a key and an agent of its own.
    let told = statuses.map(async |(status, cause, next)| {
        let (decided, _) = polled(vec![Scripted::with_body(200, status)]).await;
        let said = decided.unwrap_err();
        assert!(said.contains(next), "{status}: {said}");
        assert!(said.contains(cause), "{status}: {said}");
        if cause.is_empty() {
            return;
        }
        let told = format!("{status}|cause|this\u{1b}happened");
        let (decided, _) = polled(vec![Scripted::with_body(200, told)]).await;
        let said = decided.unwrap_err();
        assert!(said.contains(next), "{status}: {said}");
        assert!(said.contains("this?happened"), "{status}: {said}");
        assert!(!said.contains(cause), "{status}: {said}");
    });
    futures_util::future::join_all(told).await;
    let told = "revoked|owner|the owner revoked it";
    let (decided, _) = polled(vec![Scripted::with_body(200, told)]).await;
    let said = decided.unwrap_err();
    assert!(said.contains("Ask the owner"), "{said}");
}

/// The command must not hang on a broker that is gone, and an older one has no such route.
#[tokio::test]
async fn an_abandon_that_is_not_confirmed_ends() {
    let server = HttpsUpstream::start().await;
    let (broker, _agent) = launched(&server).await;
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
async fn a_use_waits_for_one_delayed_reply() {
    let server = HttpsUpstream::start().await;
    let (broker, _agent) = launched(&server).await;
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
                let ready = broker.ready_use(&request).unwrap();
                broker.execute(ready).await.map(|_| ())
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

/// The client of a launch asks the broker for its audience when it is made, with the pin of
/// the configuration.
async fn pinned_launch(
    server: &KeyedServer,
    pin: &str,
    ca: Option<&[u8]>,
) -> anyhow::Result<Broker> {
    let config = Config {
        server: server.url.clone(),
        agent: "build-agent".parse().unwrap(),
        device: true,
        ssh_key: None,
        server_key: Some(pin.parse().unwrap()),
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
    Broker::new(&config, registration, ca, None).await
}

#[tokio::test]
async fn a_launch_uses_the_pin_too() {
    let mut server = KeyedServer::start(Keyed::Honest).await;
    let pin = server.key.clone();

    assert!(pinned_launch(&server, &pin, None).await.is_ok());
    assert_eq!(server.request().await.unwrap(), "GET /v1/info HTTP/1.1");

    let Err(refused) = pinned_launch(&server, &"ab".repeat(32), None).await else {
        panic!("another key was accepted");
    };
    let refused = format!("{refused:#}");
    assert!(refused.contains("server_key"), "{refused}");
    assert_eq!(server.request().await, None);
}

/// Each of `broker_ca` and `server_key` says alone whom to trust.
#[tokio::test]
async fn a_launch_refuses_a_pin_beside_a_broker_ca() {
    let server = KeyedServer::start(Keyed::Honest).await;
    let upstream = HttpsUpstream::start().await;
    let pin = server.key.clone();

    let Err(refused) = pinned_launch(&server, &pin, Some(upstream.ca_pem().as_bytes())).await
    else {
        panic!("a pin beside a CA was accepted");
    };

    let refused = format!("{refused:#}");
    assert!(refused.contains("broker_ca"), "{refused}");
    assert!(refused.contains("server_key"), "{refused}");
}
