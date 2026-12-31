//! Exercise real local TLS handshakes and HTTP boundaries.
use std::sync::Arc;

use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use tokio_rustls::rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs};

use super::{Channel, Endpoint, Route};

fn endpoint() -> Endpoint {
    Endpoint::new(&"https://check.invalid/".parse().unwrap()).unwrap()
}

async fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    (client, listener.accept().await.unwrap().0)
}

#[tokio::test]
async fn only_the_selected_https_origin_can_open_a_tunnel() {
    let endpoint = endpoint();
    for (authority, headers) in [
        ("other.invalid:443", "Host: other.invalid:443"),
        ("check.invalid:444", "Host: check.invalid:444"),
        ("check.invalid:443", "Host: other.invalid:443"),
        (
            "check.invalid:443",
            "Host: check.invalid:443\r\nHost: other.invalid:443",
        ),
        (
            "check.invalid:443",
            "Host: check.invalid:443\r\nContent-Length: 1",
        ),
    ] {
        let (mut client, server) = pair().await;
        let request = format!("CONNECT {authority} HTTP/1.1\r\n{headers}\r\n\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let (result, ()) = tokio::join!(endpoint.open(server, Route::Tunnel), async {
            let mut bytes = [0; 12];
            client.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"HTTP/1.1 403");
            drop(client);
        });
        assert!(result.is_err());
    }
}

#[tokio::test]
async fn a_route_mismatch_is_rejected_before_the_handshake() {
    let launch = endpoint();
    for (route, prefix) in [(Route::Direct, b'C'), (Route::Tunnel, 22)] {
        let (mut client, server) = pair().await;
        client.write_all(&[prefix]).await.unwrap();
        client.shutdown().await.unwrap();
        let error = launch.open(server, route).await.err().unwrap();
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::InvalidData
        );
    }
}

fn connector(endpoint: &Endpoint) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(endpoint.certificate()).unwrap())
        .unwrap();
    let config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

/// Ask `endpoint` for a tunnel to `authority`, and call `name` through it as a tool that trusts the
/// launch. Gives both ends, or that of the listener alone if the tool got no further.
pub(in crate::launch) async fn tunnel(
    endpoint: &Endpoint,
    authority: &str,
    name: &'static str,
) -> (Result<Channel>, Option<TlsStream<TcpStream>>) {
    let (mut client, server) = pair().await;
    tokio::join!(endpoint.open(server, Route::Tunnel), async {
        let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        while !answer.ends_with(b"\r\n\r\n") {
            answer.push(client.read_u8().await.unwrap());
        }
        if !answer.starts_with(b"HTTP/1.1 200") {
            assert!(answer.starts_with(b"HTTP/1.1 403"), "{authority}");
            return None;
        }
        let name = ServerName::try_from(name).unwrap();
        connector(endpoint).connect(name, client).await.ok()
    })
}

pub(in crate::launch) fn aws() -> Endpoint {
    Endpoint::new(&warden_broker_proto::aws::ORIGIN.parse().unwrap()).unwrap()
}

#[tokio::test]
async fn a_connect_under_amazonaws_gets_a_certificate_for_that_name() {
    const EC2: &str = "ec2.eu-west-1.amazonaws.com";
    const IAM: &str = "iam.amazonaws.com";
    let endpoint = aws();
    let mut certificates = Vec::new();
    for name in [EC2, IAM, EC2] {
        let (channel, client) = tunnel(&endpoint, &format!("{name}:443"), name).await;
        let channel = channel.unwrap();
        assert_eq!(channel.host.as_deref(), Some(name));
        assert_eq!(channel.expected_host, name);
        let client = client.unwrap();
        let shown = client.get_ref().1.peer_certificates().unwrap();
        certificates.push(shown[0].clone().into_owned());
    }
    assert_eq!(certificates[0], certificates[2]);
    // It is for no other name, also not one that would have its own.
    for name in [IAM, "amazonaws.com", "127.0.0.1"] {
        let (channel, client) = tunnel(&endpoint, &format!("{EC2}:443"), name).await;
        assert!(channel.is_err() && client.is_none(), "{name}");
    }
}

#[tokio::test]
async fn a_connect_elsewhere_is_refused() {
    let endpoint = aws();
    let long = format!("{}.amazonaws.com:443", "a".repeat(240));
    for authority in [
        "amazonaws.com.example.org:443",
        "example.org:443",
        "192.0.2.1:443",
        "[2001:db8::1]:443",
        "amazonaws.com:443",
        "notamazonaws.com:443",
        "ec2.amazonaws.com:444",
        "EC2.amazonaws.com:443",
        "ec2.amazonaws.com.:443",
        "ec2..amazonaws.com:443",
        "user@ec2.amazonaws.com:443",
        &long,
    ] {
        let (channel, client) = tunnel(&endpoint, authority, "ec2.amazonaws.com").await;
        assert!(channel.is_err() && client.is_none(), "{authority}");
    }
    assert!(endpoint.leaves.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_launch_to_aws_has_no_direct_route() {
    let endpoint = aws();
    let (mut client, server) = pair().await;
    client.write_all(&[22]).await.unwrap();
    assert!(endpoint.open(server, Route::Direct).await.is_err());
}

/// The hosts called before go on being answered.
#[tokio::test]
async fn a_launch_calls_a_limited_number_of_hosts() {
    let endpoint = aws();
    for i in 0..super::MAX_HOSTS {
        endpoint.acceptor(&format!("s{i}.amazonaws.com")).unwrap();
    }
    for (authority, is_open) in [
        ("new.amazonaws.com:443", false),
        ("s0.amazonaws.com:443", true),
    ] {
        let (channel, client) = tunnel(&endpoint, authority, "s0.amazonaws.com").await;
        assert_eq!((channel.is_ok(), client.is_some()), (is_open, is_open));
    }
}

#[tokio::test]
async fn trust_is_local_to_each_launch_and_the_direct_route_rejects_dns_sni() {
    let launch = endpoint();
    let sibling = endpoint();
    for (trusted, host) in [(&sibling, "127.0.0.1"), (&launch, "check.invalid")] {
        let (client, server) = pair().await;
        let name = ServerName::try_from(host).unwrap();
        let tls = connector(trusted);
        let (result, connection) = tokio::join!(
            launch.open(server, Route::Direct),
            tls.connect(name, client)
        );
        assert!(result.is_err());
        assert_eq!(connection.is_ok(), host == "check.invalid");
    }
}

#[tokio::test]
async fn direct_route_rejects_a_replaced_http_host_even_with_valid_tls() {
    let launch = endpoint();
    let (client, server) = pair().await;
    let name = ServerName::try_from("127.0.0.1").unwrap();
    let tls = connector(&launch);
    let (channel, client) = tokio::join!(
        launch.open(server, Route::Direct),
        tls.connect(name, client)
    );
    let mut client = client.unwrap();
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: other.invalid\r\n\r\n")
        .await
        .unwrap();
    let mut status = [0; 12];
    let (result, read) = tokio::join!(channel.unwrap().check(), client.read_exact(&mut status));
    read.unwrap();
    assert_eq!(&status, b"HTTP/1.1 403");
    assert!(result.is_err());
}
