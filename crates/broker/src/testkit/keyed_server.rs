//! A TLS server on loopback with a key of its own, for the tests of a client that pins it.

use std::sync::Arc;

use rcgen::{CertificateParams, KeyPair, PublicKeyData as _};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::crypto::aws_lc_rs;
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::sign::{CertifiedKey, SingleCertAndKey};
use tokio_rustls::rustls::{self, ServerConfig, SupportedProtocolVersion};

use crate::test_wait::within_hang;

/// The audience that `GET /v1/info` answers.
pub const AUDIENCE: &str = "00112233445566778899aabbccddeeff";

/// How the server differs from one that a pin of its key accepts.
pub enum Keyed {
    /// A pin of the key that the server sends accepts it.
    Honest,
    /// Sends the certificate, and signs the handshake with another key.
    SignsWithAnotherKey,
    /// Offers TLS 1.2 alone.
    Tls12Only,
}

/// The server, which answers one request of each connection.
pub struct KeyedServer {
    /// Where it listens, an `https` URL.
    pub url: url::Url,
    /// The `server_key` of the certificate that the server sends.
    pub key: String,
    seen: mpsc::UnboundedReceiver<Option<String>>,
}

impl KeyedServer {
    /// Start one on a free port.
    ///
    /// # Panics
    /// If it cannot be made.
    pub async fn start(kind: Keyed) -> Self {
        let key = KeyPair::generate().unwrap();
        // The certificate names another host than the one that the client asks.
        let certificate = CertificateParams::new(vec!["elsewhere.example".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let pin = hex::encode(Sha256::digest(key.subject_public_key_info()));
        let signs = match kind {
            Keyed::SignsWithAnotherKey => KeyPair::generate().unwrap(),
            Keyed::Honest | Keyed::Tls12Only => key,
        };
        let versions: &[&SupportedProtocolVersion] = match kind {
            Keyed::Tls12Only => &[&rustls::version::TLS12],
            Keyed::Honest | Keyed::SignsWithAnotherKey => rustls::ALL_VERSIONS,
        };
        let provider = Arc::new(aws_lc_rs::default_provider());
        let signing = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                signs.serialize_der(),
            )))
            .unwrap();
        let resolver =
            SingleCertAndKey::from(CertifiedKey::new(vec![certificate.der().clone()], signing));
        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver));
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let (sender, seen) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let sender = sender.clone();
                tokio::spawn(async move {
                    let _ = sender.send(serve(acceptor, stream).await);
                });
            }
        });
        Self {
            url,
            key: pin,
            seen,
        }
    }

    /// The request line of the next connection that ended, or `None` if it carried no
    /// request.
    ///
    /// # Panics
    /// If no connection ends in time.
    pub async fn request(&mut self) -> Option<String> {
        within_hang("a connection to the server", self.seen.recv())
            .await
            .unwrap()
    }
}

/// Answer the one request of a connection. Every request of these tests is a `GET`.
async fn serve(acceptor: TlsAcceptor, stream: tokio::net::TcpStream) -> Option<String> {
    let mut stream = acceptor.accept(stream).await.ok()?;
    let mut head = Vec::new();
    while !head.windows(4).any(|end| end == b"\r\n\r\n") {
        let mut chunk = [0; 1024];
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(read) => head.extend_from_slice(&chunk[..read]),
        }
    }
    let line = String::from_utf8_lossy(&head).lines().next()?.to_owned();
    let body = if line.starts_with("GET /v1/info ") {
        format!(r#"{{"protocols":["warden-request-v1"],"audience":"{AUDIENCE}"}}"#)
    } else {
        "[]".to_owned()
    };
    let answer = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
         connection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(answer.as_bytes()).await;
    let _ = stream.shutdown().await;
    Some(line)
}
