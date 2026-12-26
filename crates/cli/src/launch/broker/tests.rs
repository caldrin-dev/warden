use super::{Broker, Config, Duration, Execute, LAUNCH_PROTOCOL, Register, Request, Transport};
use crate::{config::SshKeyConfig, sign::testing::TestAgent};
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
                broker.execute(&request).await.map(|_| ())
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
