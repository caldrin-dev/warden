//! The `healthcheck` probe used by the container orchestrator: succeeds
//! against a live agent API and fails when nothing is listening.

use std::net::SocketAddr;

use warden_broker::health;
use warden_broker::testkit::{ClosedPort, TestBroker};

#[tokio::test]
async fn probe_succeeds_against_a_live_api() {
    let broker = TestBroker::new().await;
    let urls = broker.spawn().await;
    let addr: SocketAddr = format!(
        "{}:{}",
        urls.api.host_str().unwrap(),
        urls.api.port().unwrap()
    )
    .parse()
    .unwrap();
    health::probe(addr).await.unwrap();
}

#[tokio::test]
async fn probe_fails_when_nothing_listens() {
    let closed = ClosedPort::hold();
    let err = health::probe(closed.addr()).await.unwrap_err();
    assert!(
        format!("{err:#}").contains("requesting http://127.0.0.1:"),
        "{err:#}"
    );
}

#[test]
fn listen_address_defaults_and_validates() {
    assert_eq!(
        health::api_listen(|_| None).unwrap(),
        "127.0.0.1:8080".parse().unwrap()
    );
    assert_eq!(
        health::api_listen(|_| Some("0.0.0.0:9000".to_owned())).unwrap(),
        "0.0.0.0:9000".parse().unwrap()
    );
    let err = health::api_listen(|_| Some("nonsense".to_owned())).unwrap_err();
    assert!(
        err.to_string().contains("is not a socket address"),
        "{err:#}"
    );
}

#[test]
fn unspecified_listen_address_is_probed_over_loopback() {
    assert_eq!(
        health::probe_target("0.0.0.0:9000".parse().unwrap()),
        "127.0.0.1:9000".parse().unwrap()
    );
    assert_eq!(
        health::probe_target("[::]:9000".parse().unwrap()),
        "[::1]:9000".parse().unwrap()
    );
    assert_eq!(
        health::probe_target("10.1.2.3:9000".parse().unwrap()),
        "10.1.2.3:9000".parse().unwrap()
    );
}
