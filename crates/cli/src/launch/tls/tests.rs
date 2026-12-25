//! Exercise real local TLS handshakes and HTTP boundaries.
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use tokio_rustls::rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs};

use super::Endpoint;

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
        let (result, status) = tokio::join!(endpoint.open(server), async {
            let mut bytes = [0; 12];
            client.read_exact(&mut bytes).await.unwrap();
            bytes
        });
        assert_eq!(&status, b"HTTP/1.1 403");
        assert!(result.is_err());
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

#[tokio::test]
async fn trust_is_local_to_each_launch_and_the_direct_route_rejects_dns_sni() {
    let launch = endpoint();
    let sibling = endpoint();
    for (trusted, host) in [(&sibling, "127.0.0.1"), (&launch, "check.invalid")] {
        let (client, server) = pair().await;
        let name = ServerName::try_from(host).unwrap();
        let tls = connector(trusted);
        let (result, connection) = tokio::join!(launch.open(server), tls.connect(name, client));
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
    let (channel, client) = tokio::join!(launch.open(server), tls.connect(name, client));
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
