//! A local HTTPS server standing in for an API behind a secret: a throwaway
//! CA, a `127.0.0.1` certificate it signed, and handlers that echo, redirect,
//! stream too much or too slowly, hang until the caller gives up, or claim a
//! compressed body.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::Response;
use http_body_util::BodyExt as _;
use tokio::sync::watch;
use tokio::task::AbortHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::crypto::aws_lc_rs;
use tokio_rustls::rustls::pki_types::CertificateDer;
use url::Url;

use super::github_release::GithubReleaseFake;
use super::tls::{certificates, serve};
mod answers;
use answers::{drip, echo, huge_chunked, in_chunks, in_two, name_echo, redirect, respond, slow};
mod github_reference;
mod websocket;
use crate::policy::{AllowedMethods, ApiSecretPolicy, Listing, ValueFormat};

/// Body length served by `/huge` and `/huge-chunked`: twice the default
/// response limit.
pub const HUGE_BYTES: usize = 2 * 1024 * 1024;

/// First bytes `/slow` sends before stalling.
pub const SLOW_PREFIX: &[u8] = b"partial body that must never reach the agent";

/// Body served by `/binary`: not valid UTF-8.
pub const BINARY_BODY: &[u8] = b"\xff\xfe\x00binary\x80";

/// A request the upstream received.
#[derive(Debug, Clone)]
pub struct Received {
    /// Method.
    pub method: String,
    /// Path and query, as sent.
    pub path_and_query: String,
    /// Headers.
    pub headers: HeaderMap,
    /// Body.
    pub body: Vec<u8>,
}

/// A response a test scripts for the GitHub token route.
#[derive(Debug, Clone)]
pub struct Scripted {
    /// Status code.
    pub status: u16,
    /// Response headers.
    pub headers: Vec<(String, String)>,
    /// Body.
    pub body: Vec<u8>,
    /// When set, the response is held back until the gate opens.
    pub gate: Option<Gate>,
    /// The size of the chunks the body goes in, with no `Content-Length`, if it does.
    pub chunk: Option<usize>,
    /// Send just headers and leave the response open until disconnected.
    pub stall_body: bool,
    /// Where the connection breaks, if it does.
    pub breaks: Option<Breaks>,
    /// What comes after the body, in the same answer.
    pub rest: Option<Rest>,
}

/// The end of a [`Scripted`] body, which the upstream holds back.
#[derive(Debug, Clone)]
pub struct Rest {
    /// Holds it back until it opens.
    pub gate: Gate,
    /// Opens once the upstream is done with the answer, also because the connection was closed.
    pub done: Gate,
    /// What is sent then.
    pub body: Vec<u8>,
    /// Holds back the end of the answer after that, until it opens.
    pub end: Gate,
}

/// Where the connection of a [`Scripted`] response breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Breaks {
    /// Before the first byte of the answer.
    BeforeAnswer,
    /// After the body, before the answer's end.
    AfterBody,
}

impl Scripted {
    /// `status` with no headers and an empty body.
    #[must_use]
    pub const fn status(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
            gate: None,
            chunk: None,
            stall_body: false,
            breaks: None,
            rest: None,
        }
    }

    /// Send `rest` after the body, once its gate opens. With [`Self::cut`], the connection breaks
    /// then instead.
    #[must_use]
    pub fn then(mut self, rest: Rest) -> Self {
        self.rest = Some(rest);
        self
    }

    /// Take the request, and break the connection before the first byte of an answer.
    #[must_use]
    pub const fn unanswered() -> Self {
        let mut scripted = Self::status(500);
        scripted.breaks = Some(Breaks::BeforeAnswer);
        scripted
    }

    /// Break the connection after the body, before the answer's end.
    #[must_use]
    pub const fn cut(mut self) -> Self {
        self.breaks = Some(Breaks::AfterBody);
        self
    }

    /// `status` with `body`.
    #[must_use]
    pub fn with_body(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            body: body.into(),
            ..Self::status(status)
        }
    }

    /// Add a response header.
    #[must_use]
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// Send the body in 1 KiB chunks, with no `Content-Length`.
    #[must_use]
    pub const fn chunked(self) -> Self {
        self.in_chunks_of(1024)
    }

    /// Send the body in chunks of `bytes`, with no `Content-Length`.
    #[must_use]
    pub const fn in_chunks_of(mut self, bytes: usize) -> Self {
        self.chunk = Some(bytes);
        self
    }

    /// Hold the response until `gate` opens.
    #[must_use]
    pub fn held_by(mut self, gate: &Gate) -> Self {
        self.gate = Some(gate.clone());
        self
    }
}

/// A condition a scripted response waits on: closed until [`Gate::open`].
#[derive(Debug, Clone)]
pub struct Gate(Arc<watch::Sender<bool>>);

impl Gate {
    /// A closed gate.
    #[must_use]
    pub fn new() -> Self {
        Self(Arc::new(watch::Sender::new(false)))
    }

    /// Let every response held by this gate go.
    pub fn open(&self) {
        self.0.send_replace(true);
    }

    /// Wait until it is open.
    pub async fn opened(&self) {
        // The sender lives in this gate, so this cannot fail.
        let _ = self.0.subscribe().wait_for(|open| *open).await;
    }
}

impl Default for Gate {
    fn default() -> Self {
        Self::new()
    }
}

/// A running HTTPS server on `https://127.0.0.1:<port>`, trusted only
/// through [`HttpsUpstream::ca_pem`]. Stopped on drop.
///
/// Its origin is the address it listens on, not `localhost`: that name is also `::1`,
/// which clients try first on macOS, and where the same port can be another process's.
///
/// Routes (any method):
/// - `/echo`: every request header and the body, raw and in several
///   encodings, in the body and in `x-echo-*` response headers;
/// - `/name-echo`: the `Authorization` value without its `Bearer ` prefix,
///   echoed into a response header *name* (`x-seen-<value>`; the HTTP stack
///   lowercases it);
/// - `/redirect`: `302` to another origin, carrying the request's
///   `Authorization` value percent-encoded in the `Location` query;
/// - `/huge`, `/huge-chunked`: [`HUGE_BYTES`] bytes, with and without
///   `Content-Length`;
/// - `/slow`: [`SLOW_PREFIX`], then nothing for a minute;
/// - `/held` and any path under it: `late answer`, once
///   [`HttpsUpstream::release_held`] is called;
/// - `/hang`: no answer at all, until the caller closes the connection;
/// - `/drip`: `200`, the `Authorization` value in clear, then a chunk every few
///   milliseconds without end, until the caller closes the connection;
/// - `POST /app/installations/<id>/access_tokens`: the next response queued with
///   [`HttpsUpstream::script_github_token`] (`500` when none is), held until its
///   [`Gate`] opens when it has one;
/// - `GET /app/installations/<id>`: the next response queued with
///   [`HttpsUpstream::script_github_installation`], or else the standing answer
///   [`HttpsUpstream::answer_github_installation`] set (`500` when neither is);
/// - the routes of [`GithubReleaseFake`], which [`HttpsUpstream::github_release`]
///   scripts and records;
/// - `/gzip`: a body labelled `Content-Encoding: gzip`;
/// - `/ebcdic`: a body labelled `charset=ibm037`;
/// - `/status/<code>`: that status, body `status <code>`;
/// - `/binary`: [`BINARY_BODY`], which is not UTF-8;
/// - anything else: `200` with `hello from upstream`.
pub struct HttpsUpstream {
    routes: ScriptedRoutes,
    origin: Url,
    ca_pem: String,
    received: Log,
    abandoned: Arc<watch::Sender<u64>>,
    released: Arc<watch::Sender<bool>>,
    scripts: Arc<Mutex<VecDeque<Scripted>>>,
    installations: Arc<Mutex<VecDeque<Scripted>>>,
    installation_standing: Arc<Mutex<Option<Scripted>>>,
    token_calls: Arc<watch::Sender<u64>>,
    github_release: GithubReleaseFake,
    server: AbortHandle,
}

impl Drop for HttpsUpstream {
    fn drop(&mut self) {
        self.server.abort();
    }
}

type Log = watch::Sender<Vec<Received>>;
type ScriptedRoutes = Arc<Mutex<Routes>>;

/// The responses to specific paths that no call has taken, oldest first.
#[derive(Default)]
struct Routes {
    queue: VecDeque<(String, Scripted)>,
    /// Whether a call can take the first one for its path, not only the first of all.
    in_any_order: bool,
}

impl Routes {
    fn take(&mut self, path: &str) -> Option<Scripted> {
        let nth = if self.in_any_order {
            self.queue.iter().position(|(name, _)| name == path)?
        } else {
            0
        };
        let (name, _) = self.queue.get(nth)?;
        if name != path {
            return None;
        }
        self.queue.remove(nth).map(|(_, reply)| reply)
    }
}

/// What the handlers share.
#[derive(Clone)]
struct Shared {
    upgrades: Arc<Mutex<tokio::task::JoinSet<()>>>,
    routes: ScriptedRoutes,
    log: Log,
    /// How many `/hang` and `/drip` calls the caller walked away from.
    abandoned: Arc<watch::Sender<u64>>,
    /// Whether `/held` may answer.
    released: Arc<watch::Sender<bool>>,
    /// Responses for the GitHub token route, oldest first.
    scripts: Arc<Mutex<VecDeque<Scripted>>>,
    /// Responses for the GitHub installation route, oldest first.
    installations: Arc<Mutex<VecDeque<Scripted>>>,
    /// The answer of the GitHub installation route when none is queued.
    installation_standing: Arc<Mutex<Option<Scripted>>>,
    /// How many calls the GitHub token route has received.
    token_calls: Arc<watch::Sender<u64>>,
    /// The fake GitHub of the release client.
    github_release: GithubReleaseFake,
}

/// Counts one abandoned call when dropped, which is what happens to a handler
/// when its connection closes.
struct Abandonment(Arc<watch::Sender<u64>>);

impl Drop for Abandonment {
    fn drop(&mut self) {
        self.0.send_modify(|count| *count += 1);
    }
}

impl HttpsUpstream {
    /// Generate the CA and certificate and start serving.
    ///
    /// # Panics
    /// If certificate generation, TLS setup or binding fails.
    pub async fn start() -> Self {
        Self::serve(None).await
    }

    /// Require a client certificate signed by the given test CA.
    ///
    /// # Panics
    /// If the CA cannot be loaded or the TLS listener cannot start.
    ///
    /// Its certificate also names `localhost`, for a test that forwards both addresses of that
    /// name to it.
    pub async fn with_client_ca(ca: CertificateDer<'static>) -> Self {
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots.add(ca).expect("client CA");
        let verifier = tokio_rustls::rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(aws_lc_rs::default_provider()),
        )
        .build()
        .expect("client verifier");
        Self::serve(Some(verifier)).await
    }

    async fn serve(
        verifier: Option<Arc<dyn tokio_rustls::rustls::server::danger::ClientCertVerifier>>,
    ) -> Self {
        let mut names = vec![std::net::Ipv4Addr::LOCALHOST.to_string()];
        if verifier.is_some() {
            names.push("localhost".to_owned());
        }
        // The first key that a process makes waits for the library to gather entropy, some 30 ms of a
        // processor, in which the runtime can do something else.
        let made = tokio::task::spawn_blocking(move || certificates(names));
        let (ca_pem, chain, key) = made.await.expect("certificates");
        let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("TLS versions");
        let config = match verifier {
            None => config.with_no_client_auth(),
            Some(v) => config.with_client_cert_verifier(v),
        }
        .with_single_cert(chain, key)
        .expect("TLS server certificate");
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind upstream listener");
        let address = listener.local_addr().expect("upstream address");
        let received = Log::new(Vec::new());
        let responses = ScriptedRoutes::default();
        let abandoned = Arc::new(watch::Sender::new(0));
        let released = Arc::new(watch::Sender::new(false));
        let scripts: Arc<Mutex<VecDeque<Scripted>>> = Arc::default();
        let installations: Arc<Mutex<VecDeque<Scripted>>> = Arc::default();
        let installation_standing: Arc<Mutex<Option<Scripted>>> = Arc::default();
        let token_calls = Arc::new(watch::Sender::new(0));
        let github_release = GithubReleaseFake::default();
        let router = Router::new().fallback(handle).with_state(Shared {
            upgrades: Arc::default(),
            routes: responses.clone(),
            log: received.clone(),
            abandoned: abandoned.clone(),
            released: released.clone(),
            scripts: scripts.clone(),
            installations: installations.clone(),
            installation_standing: installation_standing.clone(),
            token_calls: token_calls.clone(),
            github_release: github_release.clone(),
        });
        let server = tokio::spawn(serve(listener, acceptor, router)).abort_handle();
        Self {
            routes: responses,
            origin: Url::parse(&format!("https://{address}")).expect("upstream origin"),
            ca_pem,
            received,
            abandoned,
            released,
            scripts,
            installations,
            installation_standing,
            token_calls,
            github_release,
            server,
        }
    }

    /// `https://127.0.0.1:<port>`.
    #[must_use]
    pub fn origin(&self) -> String {
        self.origin.origin().ascii_serialization()
    }

    /// The absolute URL of `path_and_query` (which starts with `/`).
    #[must_use]
    pub fn url(&self, path_and_query: &str) -> String {
        format!("{}{path_and_query}", self.origin())
    }

    /// PEM of the CA that signed the server's certificate.
    #[must_use]
    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    /// API secret `name` for this server: its origin, pinned CA, header
    /// `Authorization: Bearer {{secret}}`, `GET` and `POST`, prefix `/`.
    ///
    /// # Panics
    /// If `name` is not a valid secret name.
    #[must_use]
    pub fn policy(&self, name: &str) -> ApiSecretPolicy {
        ApiSecretPolicy {
            name: name.to_owned().try_into().expect("valid secret name"),
            origin: self.origin.origin(),
            header: header::AUTHORIZATION,
            format: ValueFormat::default(),
            methods: AllowedMethods::Listed(vec![http::Method::GET, http::Method::POST]),
            path_prefix: "/".to_owned(),
            ca_pem: Some(self.ca_pem.clone()),
            provider_max: None,
            listing: Listing::Full,
        }
    }

    /// Every request received so far, oldest first.
    #[must_use]
    pub fn received(&self) -> Vec<Received> {
        self.received.borrow().clone()
    }

    /// Have received nothing, and have no answer queued, as at its start. For the next scene of a
    /// test, once the calls of the last one are over.
    ///
    /// # Panics
    /// If a lock is poisoned.
    pub fn forget(&self) {
        self.received.send_replace(Vec::new());
        self.token_calls.send_replace(0);
        self.abandoned.send_replace(0);
        self.released.send_replace(false);
        *self.routes.lock().expect("routes lock poisoned") = Routes::default();
        for queued in [&self.scripts, &self.installations] {
            queued.lock().expect("scripts lock poisoned").clear();
        }
    }

    /// Wait until a matching request has arrived, even if it arrived before
    /// the wait began. The caller bounds the wait.
    pub async fn wait_for_request(&self, matches: impl Fn(&Received) -> bool) {
        self.wait_for_requests(1, matches).await;
    }

    /// As [`HttpsUpstream::wait_for_request`], for `count` matching requests.
    pub async fn wait_for_requests(&self, count: usize, matches: impl Fn(&Received) -> bool) {
        // The sender lives as long as this call.
        let _ = self
            .received
            .subscribe()
            .wait_for(|log| log.iter().filter(|call| matches(call)).count() >= count)
            .await;
    }

    /// Wait until `count` calls to `/hang` or `/drip` have lost their caller,
    /// which only a closed connection does. The caller bounds the wait.
    ///
    /// # Panics
    /// If the upstream is gone, which cannot happen while `self` lives.
    pub async fn wait_for_abandoned(&self, count: u64) {
        self.abandoned
            .subscribe()
            .wait_for(|abandoned| *abandoned >= count)
            .await
            .expect("the upstream holds the sender");
    }

    /// Let calls to `/held` answer.
    pub fn release_held(&self) {
        self.released.send_replace(true);
    }

    /// Queue a response to a specific path including its query string.
    ///
    /// # Panics
    /// If the local fixture lock is poisoned.
    pub fn script_route(&self, path: &str, answer: Scripted) {
        self.routes
            .lock()
            .unwrap()
            .queue
            .push_back((path.to_owned(), answer));
    }

    /// Let calls to different paths arrive in another order than their responses were queued in,
    /// for several callers at once.
    ///
    /// # Panics
    /// If the local fixture lock is poisoned.
    pub fn answer_in_any_order(&self) {
        self.routes.lock().unwrap().in_any_order = true;
    }

    /// Drop the responses to specific paths that no call has taken.
    ///
    /// # Panics
    /// If the local fixture lock is poisoned.
    pub fn clear_routes(&self) {
        self.routes.lock().unwrap().queue.clear();
    }

    /// Queue the response for the next call to the GitHub token route.
    ///
    /// # Panics
    /// If the script lock is poisoned.
    pub fn script_github_token(&self, response: Scripted) {
        self.scripts
            .lock()
            .expect("upstream script poisoned")
            .push_back(response);
    }

    /// Drop the queued responses that no call has taken.
    ///
    /// # Panics
    /// If the script lock is poisoned.
    pub fn clear_github_tokens(&self) {
        self.scripts
            .lock()
            .expect("upstream script poisoned")
            .clear();
    }

    /// Queue the response for the next call to the GitHub installation route.
    ///
    /// # Panics
    /// If the script lock is poisoned.
    pub fn script_github_installation(&self, response: Scripted) {
        self.installations
            .lock()
            .expect("upstream script poisoned")
            .push_back(response);
    }

    /// Answer every call to the GitHub installation route that finds nothing queued
    /// with [`HttpsUpstream::script_github_installation`] with `response` (`None`:
    /// `500`). The broker reads the installation at each render of an approval page.
    ///
    /// # Panics
    /// If the script lock is poisoned.
    pub fn answer_github_installation(&self, response: Option<Scripted>) {
        *self
            .installation_standing
            .lock()
            .expect("upstream script poisoned") = response;
    }

    /// Answer every read of the installation that finds nothing queued with an
    /// installation holding the legacy set, the four of 0.14: what an approval of
    /// the default needs.
    ///
    /// # Panics
    /// If the script lock is poisoned.
    pub fn answer_legacy_installation(&self) {
        self.answer_github_installation(Some(Scripted::with_body(
            200,
            installation_json(&[
                ("contents", "write"),
                ("issues", "write"),
                ("metadata", "read"),
                ("pull_requests", "write"),
            ]),
        )));
    }

    /// Wait until the GitHub token route has received `count` calls, answered or
    /// still held. The caller bounds the wait.
    ///
    /// # Panics
    /// If the upstream is gone, which cannot happen while `self` lives.
    pub async fn wait_for_github_token_calls(&self, count: u64) {
        self.token_calls
            .subscribe()
            .wait_for(|calls| *calls >= count)
            .await
            .expect("the upstream holds the sender");
    }

    /// The fake GitHub the release client talks to: install repositories on it,
    /// read what it was asked, make it fail.
    #[must_use]
    pub const fn github_release(&self) -> &GithubReleaseFake {
        &self.github_release
    }

    /// How many calls to `/hang` or `/drip` have lost their caller so far.
    #[must_use]
    pub fn abandoned(&self) -> u64 {
        *self.abandoned.borrow()
    }
}

fn cloudflare_child(method: &http::Method, path: &str, body: &[u8]) -> Option<Scripted> {
    // Mint responses include the unpredictable operation name and deadline of this launch.
    if *method == http::Method::POST
        && path == "/client/v4/accounts/11111111111111111111111111111111/tokens"
    {
        let mut result: serde_json::Value = serde_json::from_slice(body).unwrap();
        result["id"] = serde_json::json!("44444444444444444444444444444444");
        result["status"] = serde_json::json!("active");
        result["value"] = serde_json::json!("cfat_example_child_for_local_test_only");
        let group = &mut result["policies"][0]["permission_groups"][0];
        group["name"] = if group["id"] == "55555555555555555555555555555555" {
            serde_json::json!("Workers Scripts Write")
        } else if group["id"] == "66666666666666666666666666666666" {
            serde_json::json!("Workers R2 Storage Bucket Item Read")
        } else {
            serde_json::json!("DNS Read")
        };
        return Some(Scripted::with_body(
            200,
            serde_json::json!({"result":result,"success":true}).to_string(),
        ));
    }
    None
}

fn scripted_reply(
    shared: &Shared,
    method: &http::Method,
    path: &str,
    body: &[u8],
) -> Option<Scripted> {
    shared
        .routes
        .lock()
        .unwrap()
        .take(path)
        .or_else(|| cloudflare_child(method, path, body))
}

async fn handle(State(shared): State<Shared>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let body = body
        .collect()
        .await
        .map_or_default(|b| b.to_bytes().to_vec());
    let path_and_query = parts
        .uri
        .path_and_query()
        .map_or_else(|| parts.uri.path().to_owned(), ToString::to_string);
    shared.log.send_modify(|log| {
        log.push(Received {
            method: parts.method.to_string(),
            path_and_query: path_and_query.clone(),
            headers: parts.headers.clone(),
            body: body.clone(),
        });
    });
    if let Some(reply) = scripted_reply(&shared, &parts.method, &path_and_query, &body) {
        return websocket::answer(parts, reply, &shared.upgrades).await;
    }
    // The release fake takes every /repos path. Route this specific public
    // reference first, after any scenario's own scripted answer.
    if parts.method == http::Method::GET
        && parts.uri.path()
            == "/repos/github/rest-api-description/contents/descriptions/api.github.com/api.github.com.json"
    {
        return github_reference::schema();
    }
    if let Some(response) = shared
        .github_release
        .route(&parts.method, &path_and_query, &parts.headers, &body)
        .await
    {
        return response;
    }
    if parts.method == http::Method::POST && is_github_token_route(parts.uri.path()) {
        return github_token(&shared).await;
    }
    if parts.method == http::Method::GET && is_github_installation_route(parts.uri.path()) {
        return github_installation(&shared).await;
    }
    match parts.uri.path() {
        "/app" if parts.method == http::Method::GET => github_reference::registration(&shared),
        "/echo" => echo(&parts.headers, &body),
        "/name-echo" => name_echo(&parts.headers),
        "/redirect" => redirect(&parts.headers),
        "/huge" => respond(StatusCode::OK, &[], Body::from(vec![b'a'; HUGE_BYTES])),
        "/huge-chunked" => respond(StatusCode::OK, &[], huge_chunked()),
        "/slow" => respond(StatusCode::OK, &[], slow()),
        path if path == "/held" || path.starts_with("/held/") => {
            // The sender lives in `shared`, so this cannot fail.
            let _ = shared
                .released
                .subscribe()
                .wait_for(|released| *released)
                .await;
            respond(StatusCode::OK, &[], Body::from("late answer"))
        }
        "/hang" => {
            let _abandonment = Abandonment(shared.abandoned);
            std::future::pending().await
        }
        "/drip" => respond(
            StatusCode::OK,
            &[],
            drip(&parts.headers, Abandonment(shared.abandoned)),
        ),
        "/binary" => respond(StatusCode::OK, &[], Body::from(BINARY_BODY)),
        path if path.starts_with("/status/") => {
            let code = path["/status/".len()..]
                .parse::<u16>()
                .ok()
                .and_then(|c| StatusCode::from_u16(c).ok())
                .unwrap_or(StatusCode::BAD_REQUEST);
            respond(code, &[], Body::from(format!("status {}", code.as_u16())))
        }
        "/gzip" => respond(
            StatusCode::OK,
            &[("content-encoding", "gzip".to_owned())],
            Body::from(b"\x1f\x8b\x08\x00 not really gzip".to_vec()),
        ),
        "/ebcdic" => respond(
            StatusCode::OK,
            &[("content-type", "text/plain; charset=ibm037".to_owned())],
            Body::from(b"\x88\x85\x93\x93\x96".to_vec()),
        ),
        _ => respond(
            StatusCode::OK,
            &[("content-type", "text/plain".to_owned())],
            Body::from("hello from upstream"),
        ),
    }
}

fn is_github_token_route(path: &str) -> bool {
    path.strip_prefix("/app/installations/")
        .and_then(|rest| rest.strip_suffix("/access_tokens"))
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
}

fn is_github_installation_route(path: &str) -> bool {
    path.strip_prefix("/app/installations/")
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
}

/// GitHub's installation object with `permissions`, as `(name, level)`.
///
/// # Panics
/// Never: the value is always serialisable.
#[must_use]
pub fn installation_json(permissions: &[(&str, &str)]) -> Vec<u8> {
    let permissions: serde_json::Map<String, serde_json::Value> = permissions
        .iter()
        .map(|(name, level)| ((*name).to_owned(), serde_json::json!(level)))
        .collect();
    serde_json::to_vec(&serde_json::json!({
        "id":super::github_app::INSTALLATION_ID, "app_id":123_456,
        "account":{"login":"example-owner"}, "suspended_at":null,
        "permissions":permissions
    }))
    .expect("a JSON value serialises")
}

/// The next scripted installation response, else the standing one; `500` when
/// there is neither.
async fn github_installation(shared: &Shared) -> Response {
    let queued = shared
        .installations
        .lock()
        .expect("upstream script poisoned")
        .pop_front();
    let scripted = queued.or_else(|| {
        shared
            .installation_standing
            .lock()
            .expect("upstream script poisoned")
            .clone()
    });
    match scripted {
        Some(scripted) => answer_scripted(scripted).await,
        None => respond(StatusCode::INTERNAL_SERVER_ERROR, &[], Body::empty()),
    }
}

/// The next scripted response, after its gate opens; `500` when none is queued.
async fn github_token(shared: &Shared) -> Response {
    shared.token_calls.send_modify(|calls| *calls += 1);
    let scripted = shared
        .scripts
        .lock()
        .expect("upstream script poisoned")
        .pop_front();
    match scripted {
        Some(scripted) => answer_scripted(scripted).await,
        None => respond(StatusCode::INTERNAL_SERVER_ERROR, &[], Body::empty()),
    }
}

/// `scripted` as a response, after its gate opens.
pub(super) async fn answer_scripted(scripted: Scripted) -> Response {
    if let Some(gate) = &scripted.gate {
        gate.opened().await;
    }
    // The task of the connection ends with this, and its socket closes.
    assert!(
        scripted.breaks != Some(Breaks::BeforeAnswer),
        "scripted to break the connection"
    );
    let body = if scripted.stall_body {
        Body::from_stream(tokio_stream::pending::<std::io::Result<Bytes>>())
    } else if let Some(rest) = scripted.rest {
        in_two(scripted.body, rest, scripted.breaks.is_some())
    } else if scripted.breaks == Some(Breaks::AfterBody) {
        Body::from_stream(tokio_stream::iter([
            Ok(Bytes::from(scripted.body)),
            Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset)),
        ]))
    } else if let Some(bytes) = scripted.chunk {
        in_chunks(scripted.body, bytes)
    } else {
        Body::from(scripted.body)
    };
    let mut response = Response::new(body);
    *response.status_mut() = StatusCode::from_u16(scripted.status).expect("scripted status");
    for (name, value) in &scripted.headers {
        response.headers_mut().append(
            HeaderName::from_bytes(name.as_bytes()).expect("scripted header name"),
            HeaderValue::from_str(value).expect("scripted header value"),
        );
    }
    response
}

#[cfg(test)]
mod tests;
