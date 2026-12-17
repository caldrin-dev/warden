use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::json;
use ssh_key::{Algorithm, PrivateKey};
use warden_broker_proto::{AgentName, RequestStatus, Window};

use super::{Channel, Read};
use crate::testkit::{HttpsUpstream, TestBroker, TestResponse, wait::HANG};

struct Fixture {
    broker: TestBroker,
    upstream: HttpsUpstream,
    signer: PrivateKey,
    read: Arc<Read>,
}

impl Fixture {
    async fn new() -> Self {
        let broker = TestBroker::new().await;
        let upstream = HttpsUpstream::start().await;
        broker
            .backend
            .set_api_secret(upstream.policy("svc"), "synthetic-test-value");
        let signer = broker
            .add_signing_agent("launcher", Algorithm::Ed25519)
            .await;
        let req = TestBroker::api_request("svc", "read test data", Window::M30);
        let (created, token) = broker.create_request("launcher", req).await;
        assert_eq!(
            broker.approve(&token, Window::M30).await.status,
            StatusCode::OK
        );
        let agent = AgentName::try_from("launcher".to_owned()).unwrap();
        let RequestStatus::Approved(view) = broker
            .state()
            .requests
            .status(&agent, &created.id, Duration::ZERO)
            .await
            .unwrap()
        else {
            panic!("expected approved API grant")
        };
        let read = Arc::new(Read {
            agent,
            grant: view.grant_id,
            url: upstream.url("/held"),
        });
        assert!(broker.state().sessions.managed.set(read.clone()).is_ok());
        Self {
            broker,
            upstream,
            signer,
            read,
        }
    }

    async fn call(&self, channel: Option<&Channel>, method: &str, path: &str) -> TestResponse {
        self.send(
            channel,
            json!({"method":method,"url":self.upstream.url(path),"headers":[],"body_b64":null}),
        )
        .await
    }

    async fn send(&self, channel: Option<&Channel>, body: serde_json::Value) -> TestResponse {
        let mut req = self.broker.signed_request(
            &self.signer,
            "launcher",
            "POST",
            &format!("/v1/grants/{}/http", self.read.grant),
            serde_json::to_vec(&body).unwrap(),
        );
        if let Some(channel) = channel {
            req.extensions_mut().insert(channel.clone());
        }
        self.broker.api_send(req).await
    }
}

#[tokio::test]
async fn signed_launcher_needs_a_bound_channel_and_the_exact_read() {
    let f = Fixture::new().await;
    f.upstream.release_held();
    let (_owner, channel) = f.read.open();
    let foreign = Arc::new(Read {
        agent: f.read.agent.clone(),
        grant: f.read.grant.clone(),
        url: f.read.url.clone(),
    });
    let (_other, unbound) = foreign.open();
    for (binding, method, path) in [
        (None, "GET", "/held"),
        (Some(&unbound), "GET", "/held"),
        (Some(&channel), "POST", "/held"),
        (Some(&channel), "GET", "/held/other"),
        (Some(&channel), "GET", "/held?other=1"),
    ] {
        assert_eq!(
            f.call(binding, method, path).await.status,
            StatusCode::FORBIDDEN
        );
    }
    for (headers, body) in [
        (json!([["accept", "text/plain"]]), json!(null)),
        (json!([]), json!("")),
    ] {
        let request = json!({"method":"GET","url":f.read.url,"headers":headers,"body_b64":body});
        assert_eq!(
            f.send(Some(&channel), request).await.status,
            StatusCode::FORBIDDEN
        );
    }
    assert!(f.upstream.received().is_empty());
    assert_eq!(f.broker.audit_events("proxy_call").len(), 7);
}

#[tokio::test]
async fn closing_one_session_stops_only_its_pending_read_and_rejects_reuse() {
    let f = Fixture::new().await;
    let (owner, first) = f.read.open();
    let (_other, second) = f.read.open();
    let pending = async {
        let reads = async {
            while f.upstream.received().len() < 2 {
                tokio::task::yield_now().await;
            }
            drop(owner);
        };
        let stopped = async {
            let response = f.call(Some(&first), "GET", "/held").await;
            assert_eq!(response.status, StatusCode::CONFLICT);
            f.upstream.release_held();
        };
        let ((), (), sibling) = tokio::join!(reads, stopped, f.call(Some(&second), "GET", "/held"));
        assert_eq!(sibling.status, StatusCode::OK);
        assert_eq!(sibling.json()["body_b64"], STANDARD.encode("late answer"));
    };
    tokio::time::timeout(HANG, pending).await.unwrap();
    assert_eq!(
        f.call(Some(&first), "GET", "/held").await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        f.call(Some(&second), "GET", "/held").await.status,
        StatusCode::OK
    );
    assert_eq!(f.upstream.received().len(), 3);
    assert!(
        f.upstream
            .received()
            .iter()
            .all(|r| r.headers["authorization"] == "Bearer synthetic-test-value")
    );
}
