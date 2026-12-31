//! One ephemeral trust root per launch. CONNECT terminates here. There
//! is no unrestricted tunnel and no change to the system trust store.

use std::collections::HashMap;
use std::convert::Infallible;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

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
use warden_broker_proto::{aws, operation::is_host};

#[cfg(test)]
pub(super) mod tests;

#[derive(Clone, Copy)]
pub(super) enum Route {
    Direct,
    Tunnel,
}

/// The most hosts of one launch, each of which has a certificate until its end.
const MAX_HOSTS: usize = 64;

/// The hosts that the listener answers a CONNECT and an SNI for.
pub(super) enum Names {
    One(String),
    /// Every host under this domain, and not the domain itself.
    Under(&'static str),
}

impl Names {
    fn has(&self, name: &str) -> bool {
        match self {
            Self::One(host) => name == host,
            Self::Under(domain) => {
                is_host(name)
                    && name
                        .strip_suffix(domain)
                        .is_some_and(|rest| rest.ends_with('.'))
            }
        }
    }
}

pub(super) struct Endpoint {
    names: Names,
    port: u16,
    issuer: Issuer<'static, KeyPair>,
    /// What answers for each host, from the first call to it on.
    leaves: Mutex<HashMap<String, TlsAcceptor>>,
    trust: NamedTempFile,
}

/// What answers with a new certificate of `issuer` for `names`.
fn leaf(issuer: &Issuer<'static, KeyPair>, names: Vec<String>) -> Result<TlsAcceptor> {
    let key = KeyPair::generate()?;
    let cert = CertificateParams::new(names)?.signed_by(&key, issuer)?;
    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

impl Endpoint {
    /// The listener of a launch to `origin`: for that host alone, or for every host of AWS.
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
        let mut leaves = HashMap::new();
        let names = if origin.origin().ascii_serialization() == aws::ORIGIN {
            Names::Under(aws::DOMAIN)
        } else {
            // It also answers on the direct route, by the address of the listener.
            let own = leaf(&issuer, vec![host.clone(), "127.0.0.1".to_owned()])?;
            leaves.insert(host.clone(), own);
            Names::One(host)
        };
        Ok(Self {
            names,
            port,
            issuer,
            leaves: Mutex::new(leaves),
            trust,
        })
    }

    /// What answers for `name`, which is one of [`Self::names`].
    fn acceptor(&self, name: &str) -> Result<TlsAcceptor> {
        let mut leaves = self.leaves.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(known) = leaves.get(name) {
            return Ok(known.clone());
        }
        ensure!(
            leaves.len() < MAX_HOSTS,
            "the command called more than {MAX_HOSTS} hosts"
        );
        let new = leaf(&self.issuer, vec![name.to_owned()])?;
        leaves.insert(name.to_owned(), new.clone());
        Ok(new)
    }

    pub(super) fn certificate(&self) -> &Path {
        self.trust.path()
    }

    pub(super) async fn open(&self, stream: TcpStream, route: Route) -> Result<Channel> {
        let mut prefix = [0];
        ensure!(stream.peek(&mut prefix).await? == 1, "client disconnected");
        let (stream, acceptor, expected_host, sni) = match (route, prefix[0], &self.names) {
            (Route::Direct, 22, Names::One(host)) => {
                // TLS handshake on the direct NOMAD_ADDR route.
                let local = stream.local_addr()?;
                (stream, self.acceptor(host)?, local.to_string(), None)
            }
            (Route::Tunnel, b'C', _) => {
                let (stream, name, acceptor) = self.connect(stream).await?;
                let host = if self.port == 443 {
                    name.clone()
                } else {
                    format!("{name}:{}", self.port)
                };
                (stream, acceptor, host, Some(name))
            }
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "unexpected launch route",
                )
                .into());
            }
        };
        let stream = acceptor.accept(stream).await?;
        ensure!(
            stream.get_ref().1.server_name() == sni.as_deref(),
            "unexpected TLS server name"
        );
        Ok(Channel {
            stream,
            expected_host,
            host: sni.filter(|_| matches!(self.names, Names::Under(_))),
        })
    }

    /// The host that `req`, the first request on a connection, may open a tunnel to.
    fn tunnel_to<'a>(&self, req: &'a Request<Incoming>) -> Option<&'a str> {
        let authority = req.uri().authority()?.as_str();
        let (name, port) = authority.rsplit_once(':')?;
        let is_allowed = req.method() == Method::CONNECT
            && port == self.port.to_string()
            && self.names.has(name)
            && req.uri().scheme().is_none()
            && req.uri().path_and_query().is_none()
            && host_matches(req, authority)
            && !req.headers().contains_key(CONTENT_LENGTH)
            && !req.headers().contains_key(TRANSFER_ENCODING);
        is_allowed.then_some(name)
    }

    /// Answer the CONNECT on `stream`. Gives its host and what answers for it.
    async fn connect(&self, stream: TcpStream) -> Result<(TcpStream, String, TlsAcceptor)> {
        let opened = Mutex::new(None);
        let service = service_fn(|req: Request<Incoming>| {
            let tunnel = self
                .tunnel_to(&req)
                .context("unauthorized tunnel")
                .and_then(|name| Ok((name.to_owned(), self.acceptor(name)?)));
            let mut response = Response::new(Empty::<Bytes>::new());
            if tunnel.is_err() {
                *response.status_mut() = StatusCode::FORBIDDEN;
            }
            *opened.lock().unwrap_or_else(PoisonError::into_inner) = Some(tunnel);
            std::future::ready(Ok::<_, Infallible>(response))
        });
        let parts = http1::Builder::new()
            .keep_alive(false)
            .max_buf_size(16384)
            .serve_connection(TokioIo::new(stream), service)
            .without_shutdown()
            .await?;
        let opened = opened.lock().unwrap_or_else(PoisonError::into_inner).take();
        let (name, acceptor) = opened.context("unauthorized tunnel")??;
        ensure!(parts.read_buf.is_empty(), "unauthorized tunnel");
        Ok((parts.io.into_inner(), name, acceptor))
    }
}

pub(super) fn host_matches<B>(req: &Request<B>, expected: &str) -> bool {
    let mut hosts = req.headers().get_all(HOST).iter();
    hosts
        .next()
        .is_some_and(|host| host.as_bytes() == expected.as_bytes())
        && hosts.next().is_none()
}

pub(super) struct Channel {
    pub(super) stream: TlsStream<TcpStream>,
    /// What each request must have as its `Host`.
    pub(super) expected_host: String,
    /// The host that the broker is told, if the launch goes to more than one.
    pub(super) host: Option<String>,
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
