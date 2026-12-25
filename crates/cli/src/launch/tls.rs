//! One ephemeral trust root per launch. CONNECT terminates here. There
//! is no unrestricted tunnel and no change to the system trust store.

use std::convert::Infallible;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result, ensure};
use http_body_util::Empty;
use hyper::body::{Bytes, Incoming};
use hyper::header::{CONTENT_LENGTH, HOST, TRANSFER_ENCODING};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use tempfile::NamedTempFile;
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::{ServerConfig, crypto::aws_lc_rs, pki_types::PrivatePkcs8KeyDer};
use tokio_rustls::server::TlsStream;
use url::Url;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy)]
pub(super) enum Route {
    Direct,
    Tunnel,
}

pub(super) struct Endpoint {
    acceptor: TlsAcceptor,
    trust: NamedTempFile,
    host: String,
    port: u16,
}

impl Endpoint {
    pub(super) fn new(origin: &Url) -> Result<Self> {
        let host = origin.domain().context("expected a DNS name")?.to_owned();
        let port = origin.port_or_known_default().context("missing port")?;
        ensure!(
            origin.scheme() == "https"
                && port != 0
                && !host.contains('*')
                && origin.username().is_empty()
                && origin.password().is_none()
                && origin.path() == "/"
                && origin.query().is_none()
                && origin.fragment().is_none(),
            "expected an HTTPS origin"
        );

        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "warden launch CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let root = KeyPair::generate()?;
        let mut trust = NamedTempFile::new()?;
        trust.write_all(params.self_signed(&root)?.pem().as_bytes())?;
        let issuer = Issuer::new(params, root);
        let key = KeyPair::generate()?;
        let cert = CertificateParams::new(vec![host.clone(), "127.0.0.1".to_owned()])?
            .signed_by(&key, &issuer)?;
        let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )?;
        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(config)),
            trust,
            host,
            port,
        })
    }

    pub(super) fn certificate(&self) -> &Path {
        self.trust.path()
    }

    pub(super) async fn open(&self, stream: TcpStream, route: Route) -> Result<Channel> {
        let mut prefix = [0];
        ensure!(stream.peek(&mut prefix).await? == 1, "client disconnected");
        let (stream, expected_host, sni) = match (route, prefix[0]) {
            (Route::Direct, 22) => {
                // TLS handshake on the direct NOMAD_ADDR route.
                let local = stream.local_addr()?;
                (stream, local.to_string(), None)
            }
            (Route::Tunnel, b'C') => {
                let authority = format!("{}:{}", self.host, self.port);
                let stream = connect(stream, &authority).await?;
                let host = if self.port == 443 {
                    self.host.clone()
                } else {
                    authority
                };
                (stream, host, Some(self.host.as_str()))
            }
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "unexpected launch route",
                )
                .into());
            }
        };
        let stream = self.acceptor.accept(stream).await?;
        ensure!(
            stream.get_ref().1.server_name() == sni,
            "unexpected TLS server name"
        );
        Ok(Channel {
            stream,
            expected_host,
        })
    }
}

pub(super) fn host_matches<B>(req: &Request<B>, expected: &str) -> bool {
    let mut hosts = req.headers().get_all(HOST).iter();
    hosts
        .next()
        .is_some_and(|host| host.as_bytes() == expected.as_bytes())
        && hosts.next().is_none()
}

async fn connect(stream: TcpStream, authority: &str) -> Result<TcpStream> {
    let accepted = AtomicBool::new(false);
    let service = service_fn(|req: Request<Incoming>| {
        let allowed = req.method() == Method::CONNECT
            && req
                .uri()
                .authority()
                .is_some_and(|name| name.as_str() == authority)
            && req.uri().scheme().is_none()
            && req.uri().path_and_query().is_none()
            && host_matches(&req, authority)
            && !req.headers().contains_key(CONTENT_LENGTH)
            && !req.headers().contains_key(TRANSFER_ENCODING);
        accepted.store(allowed, Ordering::Relaxed);
        let mut response = Response::new(Empty::<Bytes>::new());
        if !allowed {
            *response.status_mut() = StatusCode::FORBIDDEN;
        }
        std::future::ready(Ok::<_, Infallible>(response))
    });
    let parts = http1::Builder::new()
        .keep_alive(false)
        .max_buf_size(16384)
        .serve_connection(TokioIo::new(stream), service)
        .without_shutdown()
        .await?;
    ensure!(
        accepted.load(Ordering::Relaxed) && parts.read_buf.is_empty(),
        "unauthorized tunnel"
    );
    Ok(parts.io.into_inner())
}

pub(super) struct Channel {
    pub(super) stream: TlsStream<TcpStream>,
    pub(super) expected_host: String,
}

impl Channel {
    pub(super) async fn check(self) -> Result<()> {
        let verified = AtomicBool::new(false);
        let service = service_fn(|req: Request<Incoming>| {
            let valid = req.method() == Method::GET
                && req.uri() == "/"
                && host_matches(&req, &self.expected_host);
            verified.store(valid, Ordering::Relaxed);
            let mut response = Response::new(Empty::<Bytes>::new());
            *response.status_mut() = if valid {
                StatusCode::NO_CONTENT
            } else {
                StatusCode::FORBIDDEN
            };
            std::future::ready(Ok::<_, Infallible>(response))
        });
        http1::Builder::new()
            .keep_alive(false)
            .max_buf_size(16384)
            .serve_connection(TokioIo::new(self.stream), service)
            .await?;
        ensure!(verified.load(Ordering::Relaxed), "failed endpoint check");
        Ok(())
    }
}
