//! A fake of Tailscale's API over HTTPS. It behaves as the real one was tested to, in the table
//! "What Tailscale does, as tested" of the provider's design, and otherwise as Tailscale's
//! published API description says:
//!
//! - `POST /api/v2/oauth/token-exchange` takes the form fields `client_id` and `jwt` and
//!   ignores any other. The token has every scope of the identity and lasts an hour. A pass is
//!   accepted again.
//! - `/api/v2/tailnet/{tailnet}/keys` makes, lists, reads and deletes auth keys, OAuth clients
//!   and federated identities, each for a token with the scope of that kind. What a token makes
//!   has only scopes and tags of its maker. Deleting an identity ends its tokens. A deleted key
//!   is not listed, and a read of it says that it is `invalid`.
//! - Any other path answers `{}` to a live token that has the scope of the call. A call that
//!   the fake does not know needs `all`.

mod scopes;
mod service;

use std::sync::{Arc, Mutex, MutexGuard};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse as _, Response};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tokio::task::AbortHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::crypto::aws_lc_rs::default_provider;
use zeroize::Zeroizing;

use self::service::{Answer, Inner};
use super::ManualClock;
use super::github_app::RSA2048_PKCS8;
use super::tls::{certificates, serve};
use super::upstream::{Gate, Received};
use crate::github_http;
use crate::issuer::Issuer;
use crate::policy::TailscaleTarget;

/// The URL of [`issuer`], which every parent identity trusts.
pub const ISSUER_URL: &str = "https://issuer.example.org";

/// The tailnet of the fake.
pub const TAILNET: &str = "example.ts.net";

/// What every token of the fake starts with.
pub const TOKEN_PREFIX: &str = "tskey-api-";

/// An issuer with the committed test key.
///
/// # Panics
/// Never, unless the committed fixture is damaged.
#[must_use]
pub fn issuer() -> Issuer {
    Issuer::parse("issuer", |label| {
        Ok(Zeroizing::new(match label {
            "issuer" => ISSUER_URL.to_owned(),
            _ => String::from_utf8(RSA2048_PKCS8.to_vec()).expect("PEM is text"),
        }))
    })
    .expect("the committed test key loads")
}

/// A federated identity as the fake holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// Its ID, which is also its client ID.
    pub id: String,
    /// The issuer it trusts.
    pub issuer: String,
    /// The subject it trusts.
    pub subject: String,
    /// Its description.
    pub description: String,
    /// Its scopes.
    pub scopes: Vec<String>,
    /// Its tags.
    pub tags: Vec<String>,
    /// When it was made, Unix seconds.
    pub created: i64,
}

impl Identity {
    fn json(&self) -> Value {
        let created = jiff::Timestamp::from_second(self.created).expect("a time in range");
        json!({
            "id": self.id,
            "keyType": "federated",
            "created": created.to_string(),
            "description": self.description,
            "scopes": self.scopes,
            "tags": self.tags,
            "issuer": self.issuer,
            "subject": self.subject,
            "audience": audience(&self.id),
        })
    }
}

fn audience(id: &str) -> String {
    format!("api.tailscale.com/{id}")
}

type Shared = Arc<Mutex<Inner>>;

/// The fake service, on a port of this host until dropped.
pub struct FakeTailscale {
    origin: String,
    ca_pem: String,
    inner: Shared,
    server: AbortHandle,
}

impl Drop for FakeTailscale {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl FakeTailscale {
    /// Start one that verifies passes with `issuer_jwks`, at [`super::TEST_START`].
    ///
    /// # Panics
    /// If the file of keys is not JSON, or the server cannot start.
    pub async fn start(issuer_jwks: &str) -> Self {
        let clock = Arc::new(ManualClock::new(super::TEST_START));
        Self::start_at(issuer_jwks, clock).await
    }

    /// [`Self::start`], with the time of `clock`.
    ///
    /// # Panics
    /// As [`Self::start`].
    pub async fn start_at(issuer_jwks: &str, clock: Arc<ManualClock>) -> Self {
        let keys = serde_json::from_str(issuer_jwks).expect("the file of keys");
        let inner = Arc::new(Mutex::new(Inner::new(keys, clock)));
        let local = std::net::Ipv4Addr::LOCALHOST;
        let names = vec![local.to_string(), "localhost".to_owned()];
        let (ca_pem, chain, key) = certificates(names);
        let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .expect("TLS server certificate");
        let listener = tokio::net::TcpListener::bind((local, 0))
            .await
            .expect("bind the fake Tailscale");
        let address = listener.local_addr().expect("its address");
        let router = Router::new().fallback(handle).with_state(inner.clone());
        let acceptor = TlsAcceptor::from(Arc::new(config));
        Self {
            origin: format!("https://{address}"),
            ca_pem,
            inner,
            server: tokio::spawn(serve(listener, acceptor, router)).abort_handle(),
        }
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().expect("fake Tailscale poisoned")
    }

    /// `https://127.0.0.1:<port>`.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// A target for this server, whose parent is the identity `parent`. Its client trusts this
    /// server alone.
    ///
    /// # Panics
    /// If `parent` is no client ID.
    #[must_use]
    pub fn target(&self, parent: &str) -> TailscaleTarget {
        self.target_in(TAILNET, parent)
    }

    /// [`Self::target`], whose item names `tailnet`, which the fake need not have.
    ///
    /// # Panics
    /// If `parent` is no client ID, or `tailnet` no name of a tailnet.
    #[must_use]
    pub fn target_in(&self, tailnet: &str, parent: &str) -> TailscaleTarget {
        self.target_at(&self.origin, tailnet, parent)
    }

    /// [`Self::target_in`], for a client that reaches this server at `origin`, which can also
    /// name the host `localhost`.
    ///
    /// # Panics
    /// As [`Self::target_in`], or if `origin` is no URL.
    #[must_use]
    pub fn target_at(&self, origin: &str, tailnet: &str, parent: &str) -> TailscaleTarget {
        let origin = origin.parse().expect("an origin of the fake");
        let client = github_http::client(Some(self.ca_pem.as_bytes())).expect("a client");
        TailscaleTarget::new("tailnet-01", "item", tailnet, parent, origin, client)
            .expect("a target of the fake")
    }

    /// Add an identity that trusts [`issuer`] for warden's parent subject. Its ID.
    ///
    /// # Panics
    /// If Tailscale has no such scope.
    #[must_use]
    pub fn add_parent(&self, scopes: &[&str], tags: &[&str]) -> String {
        self.inner().add(
            ISSUER_URL,
            "warden:tailscale:parent",
            "warden-parent",
            known(scopes),
            owned(tags),
        )
    }

    /// Give the identity `id` other scopes and tags, as its owner can.
    ///
    /// # Panics
    /// If there is no such identity, or Tailscale has no such scope.
    pub fn change(&self, id: &str, scopes: &[&str], tags: &[&str]) {
        let mut inner = self.inner();
        let found = inner.identities.iter_mut().find(|i| i.id == id);
        let identity = found.expect("the identity");
        (identity.scopes, identity.tags) = (known(scopes), owned(tags));
    }

    /// The identities there are now, oldest first.
    #[must_use]
    pub fn identities(&self) -> Vec<Identity> {
        self.inner().identities.clone()
    }

    /// Every call that arrived so far, oldest first.
    #[must_use]
    pub fn calls(&self) -> Vec<Received> {
        self.inner().calls.clone()
    }

    /// The ID of the identity that `token` was given to, also once that is gone.
    ///
    /// # Panics
    /// If the fake gave no such token.
    #[must_use]
    pub fn holder(&self, token: &str) -> String {
        self.inner()
            .holder(token)
            .expect("a token of the fake")
            .to_owned()
    }

    /// Add an identity as [`Self::add_parent`] does, which trusts `issuer` for `subject`.
    #[must_use]
    pub fn add_identity(&self, issuer: &str, subject: &str) -> String {
        let scopes = known(&["dns:read"]);
        self.inner()
            .add(issuer, subject, "somebody's", scopes, Vec::new())
    }

    /// Answer `status` to the next call whose path ends with `path`, or contains it if it ends
    /// with a slash, and do nothing else. The answer repeats the call's token and body.
    pub fn fail_next(&self, path: &str, status: u16) {
        self.fail_next_with_headers(path, status, &[]);
    }

    /// [`Self::fail_next`], with `headers` too.
    pub fn fail_next_with_headers(&self, path: &str, status: u16, headers: &[(&str, &str)]) {
        self.inner().fail_next(path, status, headers);
    }

    /// Answer `body` to the next call that [`Self::fail_next`] would choose, once the call is
    /// done. A call that is refused is answered so instead. `<token>` in the body or a header
    /// becomes the call's token, and `<id>` the ID in the answer that `body` replaces.
    pub fn answer_next(&self, path: &str, body: &Value) {
        self.answer_next_with_headers(path, &[], body);
    }

    /// [`Self::answer_next`], with `headers` too.
    pub fn answer_next_with_headers(&self, path: &str, headers: &[(&str, &str)], body: &Value) {
        self.inner().answer_next(path, headers, body);
    }

    /// Hold the answer to the next call that [`Self::fail_next`] would choose until the gate
    /// opens. The call is in [`Self::calls`] and done by then: only its answer is late.
    #[must_use]
    pub fn hold_next(&self, path: &str) -> Gate {
        self.inner().hold_next(path)
    }
}

fn owned(texts: &[&str]) -> Vec<String> {
    texts.iter().map(|text| (*text).to_owned()).collect()
}

fn known(scopes: &[&str]) -> Vec<String> {
    for scope in scopes {
        assert!(scopes::is_known(scope), "Tailscale has no scope {scope}");
    }
    owned(scopes)
}

async fn handle(State(shared): State<Shared>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let body = body.collect().await;
    let call = Received {
        method: parts.method.to_string(),
        path_and_query: parts.uri.to_string(),
        headers: parts.headers,
        body: body.map_or_default(|b| b.to_bytes().to_vec()),
    };
    let (Answer(status, headers, body), gate) = {
        let mut inner = shared.lock().expect("fake Tailscale poisoned");
        let (answer, gate) = (inner.answer(&call), inner.gate(&call));
        inner.calls.push(call);
        (answer, gate)
    };
    if let Some(gate) = gate {
        gate.opened().await;
    }
    let status = StatusCode::from_u16(status).expect("a status");
    let mut answer = (status, axum::Json(body)).into_response();
    for (name, value) in headers {
        let name = HeaderName::try_from(name).expect("a header name");
        let value = HeaderValue::try_from(value).expect("a header value");
        answer.headers_mut().append(name, value);
    }
    answer
}
