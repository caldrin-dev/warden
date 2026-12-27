//! A fake of Tailscale's API over HTTPS, as tested against the real one: the table "What
//! Tailscale does, as tested" of the provider's design. Tokens for federated identities, and
//! the identities themselves:
//!
//! - `POST /api/v2/oauth/token-exchange` takes the form fields `client_id` and `jwt` and
//!   ignores any other. The token has every scope of the identity and lasts an hour. A pass is
//!   accepted again.
//! - `POST`, and `GET` with and without an ID, and `DELETE` of
//!   `/api/v2/tailnet/{tailnet}/keys`, for a token with `federated_keys`. What it makes has
//!   only scopes and tags of its maker. Deleting an identity ends its tokens.
//! - Any other path answers `{}` to a live token.

use std::sync::{Arc, Mutex, MutexGuard};

use aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use axum::Router;
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tokio::task::AbortHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::crypto::aws_lc_rs::default_provider;
use zeroize::Zeroizing;

use super::ManualClock;
use super::github_app::RSA2048_PKCS8;
use super::tls::{certificates, serve};
use super::upstream::Received;
use crate::issuer::Issuer;
use crate::policy::TailscaleTarget;
use crate::requests::Clock as _;

/// The URL of [`issuer`], which every parent identity trusts.
pub const ISSUER_URL: &str = "https://issuer.example.org";

/// The tailnet of the fake.
pub const TAILNET: &str = "example.ts.net";

/// What every token of the fake starts with.
pub const TOKEN_PREFIX: &str = "tskey-api-";

/// How long a token lasts, whatever is asked, in seconds.
const TOKEN_SECS: i64 = 3600;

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

    /// Whether a token of this identity may do what needs `scope`.
    fn holds(&self, scope: &str) -> bool {
        let read = scope.strip_suffix(":read");
        self.scopes.iter().any(|held| {
            held == scope
                || held == "all"
                || read.is_some_and(|write| held == write || held == "all:read")
        })
    }
}

fn audience(id: &str) -> String {
    format!("api.tailscale.com/{id}")
}

struct Issued {
    token: String,
    identity: String,
    expires: i64,
}

struct Inner {
    clock: Arc<ManualClock>,
    /// The published keys that passes are verified with.
    keys: Value,
    identities: Vec<Identity>,
    tokens: Vec<Issued>,
    made: u32,
    calls: Vec<Received>,
    /// The answers that a test chose, by path: a body, or the status of a failure.
    scripted: Vec<(String, Result<String, u16>)>,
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
        let inner = Arc::new(Mutex::new(Inner {
            clock,
            keys: serde_json::from_str(issuer_jwks).expect("the file of keys"),
            identities: Vec::new(),
            tokens: Vec::new(),
            made: 0,
            calls: Vec::new(),
            scripted: Vec::new(),
        }));
        let local = std::net::Ipv4Addr::LOCALHOST;
        let (ca_pem, chain, key) = certificates(vec![local.to_string()]);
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

    /// A target for this server, whose parent is the identity `parent`.
    ///
    /// # Panics
    /// If `parent` is no client ID.
    #[must_use]
    pub fn target(&self, parent: &str) -> TailscaleTarget {
        let ca = Some(self.ca_pem.as_bytes());
        TailscaleTarget::new("tailnet-01", "item", TAILNET, parent, &self.origin, ca)
            .expect("a target of the fake")
    }

    /// Add an identity that trusts [`issuer`] for warden's parent subject. Its ID.
    #[must_use]
    pub fn add_parent(&self, scopes: &[&str], tags: &[&str]) -> String {
        self.inner().add(
            ISSUER_URL,
            "warden:tailscale:parent",
            "warden-parent",
            owned(scopes),
            owned(tags),
        )
    }

    /// Give the identity `id` other scopes and tags, as its owner can.
    ///
    /// # Panics
    /// If there is no such identity.
    pub fn change(&self, id: &str, scopes: &[&str], tags: &[&str]) {
        let mut inner = self.inner();
        let found = inner.identities.iter_mut().find(|i| i.id == id);
        let identity = found.expect("the identity");
        (identity.scopes, identity.tags) = (owned(scopes), owned(tags));
    }

    /// The identities there are now, oldest first.
    #[must_use]
    pub fn identities(&self) -> Vec<Identity> {
        self.inner().identities.clone()
    }

    /// Every call so far, oldest first.
    #[must_use]
    pub fn calls(&self) -> Vec<Received> {
        self.inner().calls.clone()
    }

    /// Answer `status` to the next call whose path ends with `path`, or contains it if it ends
    /// with a slash. The answer repeats the call's token and body.
    pub fn fail_next(&self, path: &str, status: u16) {
        self.inner().scripted.push((path.to_owned(), Err(status)));
    }

    /// Answer `body` with status 200 to the next call that [`Self::fail_next`] would choose.
    /// `<token>` in it becomes the call's token.
    pub fn answer_next(&self, path: &str, body: &Value) {
        let answer = Ok(body.to_string());
        self.inner().scripted.push((path.to_owned(), answer));
    }
}

fn owned(texts: &[&str]) -> Vec<String> {
    texts.iter().map(|text| (*text).to_owned()).collect()
}

/// What a call is refused with.
type Refused = (u16, String);

fn refused<T>(status: u16, message: &str) -> Result<T, Refused> {
    Err((status, message.to_owned()))
}

impl Inner {
    fn add(
        &mut self,
        issuer: &str,
        subject: &str,
        description: &str,
        scopes: Vec<String>,
        tags: Vec<String>,
    ) -> String {
        self.made += 1;
        let id = format!("TexampleCNTRL-k{}CNTRL", self.made);
        self.identities.push(Identity {
            id: id.clone(),
            issuer: issuer.to_owned(),
            subject: subject.to_owned(),
            description: description.to_owned(),
            scopes,
            tags,
            created: self.clock.now(),
        });
        id
    }

    fn scripted(&mut self, path: &str) -> Option<Result<String, u16>> {
        let chosen = |wanted: &str| {
            path.ends_with(wanted) || (wanted.ends_with('/') && path.contains(wanted))
        };
        let at = self.scripted.iter().position(|(path, _)| chosen(path))?;
        Some(self.scripted.remove(at).1)
    }

    /// The claims of `pass`, if a published key signed it and it is valid now.
    fn claims(&self, pass: &str) -> Option<Value> {
        let decode = |text: &str| URL_SAFE_NO_PAD.decode(text).ok();
        let (signed, signature) = pass.rsplit_once('.')?;
        let (head, claims) = signed.split_once('.')?;
        let head: Value = serde_json::from_slice(&decode(head)?).ok()?;
        let keys = self.keys["keys"].as_array()?;
        let key = keys.iter().find(|key| key["kid"] == head["kid"])?;
        RsaPublicKeyComponents {
            n: decode(key["n"].as_str()?)?,
            e: decode(key["e"].as_str()?)?,
        }
        .verify(
            &RSA_PKCS1_2048_8192_SHA256,
            signed.as_bytes(),
            &decode(signature)?,
        )
        .ok()?;
        let claims: Value = serde_json::from_slice(&decode(claims)?).ok()?;
        let now = self.clock.now();
        let valid = claims["nbf"].as_i64()? <= now && now < claims["exp"].as_i64()?;
        (head["alg"] == "RS256" && valid).then_some(claims)
    }

    fn exchange(&mut self, body: &[u8]) -> Result<Value, Refused> {
        let field = |wanted: &str| {
            url::form_urlencoded::parse(body)
                .find(|(name, _)| name == wanted)
                .map_or_default(|(_, value)| value.into_owned())
        };
        let id = field("client_id");
        let claims = self.claims(&field("jwt"));
        let trusted = self.identities.iter().find(|identity| {
            claims.as_ref().is_some_and(|claims| {
                identity.id == id
                    && claims["iss"] == identity.issuer.as_str()
                    && claims["sub"] == identity.subject.as_str()
                    && claims["aud"] == audience(&id).as_str()
            })
        });
        let Some(identity) = trusted else {
            return refused(401, "invalid token");
        };
        let token = format!("{TOKEN_PREFIX}{}", hex::encode(rand_bytes()));
        let scope = identity.scopes.join(" ");
        self.tokens.push(Issued {
            token: token.clone(),
            identity: id,
            expires: self.clock.now() + TOKEN_SECS,
        });
        Ok(json!({
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": TOKEN_SECS,
            "scope": scope,
        }))
    }

    /// The identity whose live token `bearer` is.
    fn caller(&self, bearer: &str) -> Result<Identity, Refused> {
        let token = bearer.strip_prefix("Bearer ").unwrap_or_default();
        let now = self.clock.now();
        let issued = self
            .tokens
            .iter()
            .find(|issued| issued.token == token && now < issued.expires);
        issued
            .and_then(|issued| self.identities.iter().find(|i| i.id == issued.identity))
            .cloned()
            .ok_or_else(|| (401, "API token invalid".to_owned()))
    }

    fn create(&mut self, maker: &Identity, body: &[u8]) -> Result<Value, Refused> {
        let Ok(asked) = serde_json::from_slice::<Value>(body) else {
            return refused(400, "invalid body");
        };
        let texts = |member: &str| -> Vec<String> {
            let list = asked[member].as_array().cloned().unwrap_or_default();
            list.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        };
        let text = |member: &str| asked[member].as_str().unwrap_or_default();
        let (scopes, tags) = (texts("scopes"), texts("tags"));
        if asked["keyType"] != "federated" || scopes.is_empty() {
            return refused(400, "invalid key type or scopes");
        }
        let plain = |c: char| c.is_ascii_alphanumeric() || c == '-';
        if !text("description").chars().all(plain) {
            return refused(400, "description has invalid characters");
        }
        if let Some(scope) = scopes.iter().find(|scope| !maker.holds(scope)) {
            return refused(403, &format!("actor cannot set scopes: [{scope}]"));
        }
        if let Some(tag) = tags.iter().find(|tag| !maker.tags.contains(tag)) {
            let message = format!("requested tags [{tag}] are invalid or not permitted");
            return refused(400, &message);
        }
        let needs_tag = |scope: &String| scope == "auth_keys" || scope == "devices:core";
        if tags.is_empty() && scopes.iter().any(needs_tag) {
            return refused(400, "tags are required for these scopes");
        }
        let (issuer, subject) = (text("issuer"), text("subject"));
        let id = self.add(issuer, subject, text("description"), scopes, tags);
        self.identity(&id)
    }

    fn identity(&self, id: &str) -> Result<Value, Refused> {
        match self.identities.iter().find(|i| i.id == id) {
            Some(identity) => Ok(identity.json()),
            None => refused(404, "not found"),
        }
    }

    fn delete(&mut self, id: &str) -> Result<Value, Refused> {
        self.identity(id)?;
        self.identities.retain(|identity| identity.id != id);
        self.tokens.retain(|issued| issued.identity != id);
        Ok(json!({}))
    }

    fn answer(&mut self, call: &Received) -> Result<Value, Refused> {
        let path = call.path_and_query.split('?').next().unwrap_or_default();
        let bearer = call.headers.get(header::AUTHORIZATION);
        let bearer = bearer.and_then(|v| v.to_str().ok()).unwrap_or_default();
        match self.scripted(path) {
            Some(Err(status)) => {
                let body = String::from_utf8_lossy(&call.body);
                return refused(status, &format!("refused [{bearer}] {body}"));
            }
            Some(Ok(body)) => {
                let token = bearer.strip_prefix("Bearer ").unwrap_or_default();
                let body = body.replace("<token>", token);
                return Ok(serde_json::from_str(&body).expect("JSON"));
            }
            None => {}
        }
        if path == "/api/v2/oauth/token-exchange" {
            return self.exchange(&call.body);
        }
        let caller = self.caller(bearer)?;
        let keys = path
            .strip_prefix("/api/v2/tailnet/")
            .and_then(|rest| rest.split_once("/keys"));
        let Some((tailnet, id)) = keys else {
            return Ok(json!({}));
        };
        if tailnet != TAILNET && tailnet != "-" {
            return refused(404, "tailnet not found");
        }
        let reads = call.method == Method::GET.as_str();
        let needed = if reads {
            "federated_keys:read"
        } else {
            "federated_keys"
        };
        if !caller.holds(needed) {
            return refused(403, "calling actor does not have enough permissions");
        }
        match (call.method.as_str(), id.strip_prefix('/')) {
            ("POST", None) => self.create(&caller, &call.body),
            ("GET", None) => {
                let mut listed: Vec<Value> = self.identities.iter().map(Identity::json).collect();
                // Of another kind, which has no subject.
                listed.push(json!({"id": "kauthCNTRL", "keyType": "auth",
                    "created": "2026-01-01T00:00:00Z"}));
                Ok(json!({"keys": listed}))
            }
            ("GET", Some(id)) => self.identity(id),
            ("DELETE", Some(id)) => self.delete(id),
            _ => refused(405, "method not allowed"),
        }
    }
}

fn rand_bytes() -> [u8; 16] {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).expect("random bytes");
    bytes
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
    let mut inner = shared.lock().expect("fake Tailscale poisoned");
    let (status, answer) = match inner.answer(&call) {
        Ok(answer) => (200, answer),
        Err((status, message)) => (status, json!({"message": message})),
    };
    inner.calls.push(call);
    let status = StatusCode::from_u16(status).expect("a status");
    (status, axum::Json(answer)).into_response()
}
