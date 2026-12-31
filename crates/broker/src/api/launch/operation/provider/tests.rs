//! Nothing sends a call to AWS yet, wherever the broker would be asked to.

use http::uri::PathAndQuery;
use http::{Method, StatusCode};
use warden_broker_proto::Id;
use warden_broker_proto::operation::{Operation, Principal, Provider, Request, Scope, Transport};

use super::{Failure, Launch, Policy, destination, send};
use crate::operation::{Error, Ledger};
use crate::testkit::{TEST_START, TestBroker};

fn request<'a>(method: &'a Method, path: &'a PathAndQuery) -> Request<'a> {
    Request {
        transport: Transport::Http,
        method,
        host: Some("iam.amazonaws.com"),
        path_and_query: path,
        headers: &[],
        body: b"Action=ListRoles",
    }
}

fn scope(broker: &TestBroker) -> Scope {
    Scope {
        audience: broker.state().audience.clone(),
        principal: Principal::Agent("worker".parse().unwrap()),
        session: Id::random(),
        generation: Id::random(),
        project: Id::random(),
        repository: "example/service".parse().unwrap(),
        target: Some("build".parse().unwrap()),
        provider: Some(Provider::Aws {
            account: "123456789012".to_owned(),
            role: "warden-build".to_owned(),
            region: "us-east-1".to_owned(),
        }),
        destination: "d".repeat(64).parse().unwrap(),
        authority: "e".repeat(64).parse().unwrap(),
        output: "f".repeat(64).parse().unwrap(),
        operation: Id::random(),
        nonce: Id::random(),
        issued: TEST_START,
        call: None,
        deployment: None,
        dispatch_before: TEST_START + 300,
        end_before: TEST_START + 900,
    }
}

#[tokio::test]
async fn a_call_to_aws_is_refused_at_each_step() {
    let broker = TestBroker::new().await;
    broker.add_agent("worker").await;
    let (method, path) = (Method::POST, PathAndQuery::from_static("/"));
    let request = request(&method, &path);
    let scope = scope(&broker);
    let op = Operation::bind(&scope, request, TEST_START).unwrap();
    let agent = "worker".parse().unwrap();
    let mut launch = Launch::fixture(&op, agent, "list the roles".parse().unwrap(), false);
    launch.origin = warden_broker_proto::aws::ORIGIN.to_owned();

    let Err(Failure::Client(status, why)) =
        Policy::proposed(broker.state(), &launch, request).await
    else {
        panic!("a call to AWS is proposed");
    };
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(why, "warden does not send calls to AWS yet");

    let (_, provider) = scope.on_target().unwrap();
    let Err(Failure::Client(status, why)) = destination(broker.state(), &launch, provider).await
    else {
        panic!("an approval can be bound to AWS");
    };
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(why, "launch refused");

    // Even one that was approved is not sent, and its record says so.
    broker.approve_call(&op).await.unwrap();
    let dispatch = Ledger::new(broker.state()).consume(&op, &scope, request);
    let sent = dispatch
        .await
        .unwrap()
        .run(
            || async { Some(scope.clone()) },
            async |guard| send(guard, request, None).await,
        )
        .await;
    assert!(matches!(sent, Err(Error::NeverSent(None))));
}
