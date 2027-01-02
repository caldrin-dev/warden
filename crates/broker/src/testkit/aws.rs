//! A fake of AWS over HTTPS: STS, and any service's host in the regions of the tests. It behaves
//! as "What AWS does" in the design of the AWS provider says:
//!
//! - `AssumeRoleWithWebIdentity` is unsigned. The pass must be signed by a published key, be valid
//!   now and be for `sts.amazonaws.com`. The role must trust its subject. If the pass has the
//!   claim `roles`, the role must be in it, and the name of the session must be the one it says.
//! - The session lasts as long as it was asked to, from 15 minutes to an hour, and the inline
//!   policy has at most 2,048 characters.
//! - `GetCallerIdentity` answers any live session, whatever its policy says.
//! - Any other call needs a live session too, signed for the region of its host. The answer is
//!   what the test set, or `200` and `{}`. The signature itself is not checked, and what the
//!   policy allows is for the test to read.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use futures_util::StreamExt as _;
use http_body_util::BodyExt as _;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde_json::Value;
use tokio::sync::oneshot;
use tokio::task::AbortHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::crypto::aws_lc_rs::default_provider;
use warden_broker_proto::aws::RoleArn;
use zeroize::Zeroizing;

use super::ManualClock;
use super::tls::{certificates, serve};
use crate::github_http;
use crate::policy::AwsTarget;
use crate::requests::Clock as _;

/// The role of [`FakeAws::target`].
pub const ROLE: &str = "arn:aws:iam::123456789012:role/warden-build";

/// A call that the fake got.
#[derive(Debug, Clone)]
pub struct Seen {
    /// The host that it was sent to.
    pub host: String,
    /// Method.
    pub method: String,
    /// Path and query, as sent.
    pub path: String,
    /// Headers.
    pub headers: HeaderMap,
    /// Body.
    pub body: Vec<u8>,
    /// The session policy of the credential that it was made with, if it had both.
    pub policy: Option<String>,
}

impl Seen {
    /// The field `name` of the form in the body.
    #[must_use]
    pub fn form(&self, name: &str) -> Option<String> {
        url::form_urlencoded::parse(&self.body)
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.into_owned())
    }

    /// The claims of the pass in the body, unchecked.
    ///
    /// # Panics
    /// If there is no pass.
    #[must_use]
    pub fn claims(&self) -> Value {
        use base64::Engine as _;
        let pass = self.form("WebIdentityToken").expect("a pass");
        let claims = pass.split('.').nth(1).expect("a JWT");
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(claims);
        serde_json::from_slice(&bytes.expect("base64url")).expect("claims")
    }
}

/// A session that the fake gave.
#[derive(Clone)]
struct Session {
    access_key_id: String,
    token: String,
    policy: Option<String>,
    /// What `GetCallerIdentity` says of it.
    arn: String,
    account: String,
    expires: i64,
}

struct Inner {
    keys: Value,
    clock: Arc<ManualClock>,
    /// Each role that there is, and the subject that it trusts.
    roles: Vec<(String, String)>,
    refused: Option<u16>,
    logins: VecDeque<String>,
    held: Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>,
    answers: VecDeque<Answer>,
    sessions: Vec<Session>,
    calls: Vec<Seen>,
}

type Shared = Arc<Mutex<Inner>>;

#[derive(Default)]
struct Answer {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
    /// The connection ends within the body.
    is_cut: bool,
}

impl Answer {
    fn new(status: u16, body: String) -> Self {
        Self {
            status,
            body,
            ..Self::default()
        }
    }

    /// With what the test cannot know of `session` and of its `call` in the place of its markers.
    fn of(mut self, session: &Session, call: &Seen) -> Self {
        let signed = call.headers.get(header::AUTHORIZATION);
        let signed = signed.and_then(|value| value.to_str().ok());
        let signature = signed.and_then(|value| value.split_once("Signature="));
        let signature = signature.map_or("", |(_, signature)| signature);
        let filled = |text: &str| {
            text.replace("<token>", &session.token)
                .replace("<key id>", &session.access_key_id)
                .replace("<secret>", &secret())
                .replace("<signature>", signature)
        };
        self.body = filled(&self.body);
        for (name, value) in &mut self.headers {
            *name = filled(name);
            *value = filled(value);
        }
        self
    }
}

/// A login that the fake got and has not answered.
pub struct HeldLogin {
    arrived: oneshot::Receiver<()>,
    answer: oneshot::Sender<()>,
}

impl HeldLogin {
    /// Once the login arrived, run `meanwhile` and then have it answered.
    ///
    /// # Panics
    /// If the fake ends first.
    pub async fn during(self, meanwhile: impl Future<Output = ()>) {
        self.arrived.await.expect("a login");
        meanwhile.await;
        // The broker may have given the login up by now.
        let _ = self.answer.send(());
    }
}

/// The secret key of every session.
fn secret() -> String {
    "y".repeat(40)
}

/// The fake service, on a port of this host until dropped.
pub struct FakeAws {
    address: SocketAddr,
    ca_pem: String,
    inner: Shared,
    server: AbortHandle,
}

impl Drop for FakeAws {
    fn drop(&mut self) {
        self.server.abort();
    }
}

/// Every host is the fake.
struct Here(SocketAddr);

impl Resolve for Here {
    fn resolve(&self, _: Name) -> Resolving {
        let found: Addrs = Box::new(std::iter::once(self.0));
        Box::pin(std::future::ready(Ok(found)))
    }
}

impl FakeAws {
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
        let local = std::net::Ipv4Addr::LOCALHOST;
        let names = ["*.eu-west-1", "*.eu-central-1", "*.us-east-1", "*"];
        let names = names.map(|name| format!("{name}.amazonaws.com"));
        let (ca_pem, chain, key) = certificates(names.to_vec());
        let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .expect("TLS server certificate");
        let listener = tokio::net::TcpListener::bind((local, 0))
            .await
            .expect("bind the fake AWS");
        let address = listener.local_addr().expect("its address");
        let inner = Arc::new(Mutex::new(Inner {
            keys: serde_json::from_str(issuer_jwks).expect("the file of keys"),
            clock,
            roles: Vec::new(),
            refused: None,
            logins: VecDeque::new(),
            held: None,
            answers: VecDeque::new(),
            sessions: Vec::new(),
            calls: Vec::new(),
        }));
        let router = Router::new().fallback(handle).with_state(inner.clone());
        let acceptor = TlsAcceptor::from(Arc::new(config));
        Self {
            address,
            ca_pem,
            inner,
            server: tokio::spawn(serve(listener, acceptor, router)).abort_handle(),
        }
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().expect("fake AWS poisoned")
    }

    /// The client of warden for AWS, for which every host is this server, and which trusts it
    /// alone.
    ///
    /// # Panics
    /// If no client can be made.
    #[must_use]
    pub fn client(&self) -> reqwest::Client {
        github_http::builder(Some(self.ca_pem.as_bytes()))
            .expect("the CA of the fake")
            .dns_resolver(Arc::new(Here(self.address)))
            .build()
            .expect("a client")
    }

    /// The target `name` in `eu-west-1`, for the role [`ROLE`] and the issuer of
    /// [`super::tailscale::issuer`].
    ///
    /// # Panics
    /// If `name` is no name of a target.
    #[must_use]
    pub fn target(&self, name: &str) -> AwsTarget {
        self.target_with(name, &[])
    }

    /// [`Self::target`], with `fields` of its item in the place of its own, by their labels.
    ///
    /// # Panics
    /// If that is no valid target.
    #[must_use]
    pub fn target_with(&self, name: &str, fields: &[(&str, &str)]) -> AwsTarget {
        let make = AwsTarget::parse(&name.parse().expect("a name"), "item", |label| {
            let given = fields.iter().find(|(field, _)| *field == label);
            let value = match (given, label) {
                (Some((_, value)), _) => value,
                (None, "role_arn") => ROLE,
                (None, "regions") => "eu-west-1",
                (None, "max_window") => "1h",
                (None, _) => return Ok(None),
            };
            Ok(Some(Zeroizing::new(value.to_owned())))
        });
        let issuer = Arc::new(super::tailscale::issuer());
        make.expect("a valid target")(issuer, self.client())
    }

    /// Add the role `arn`, which trusts `subject`.
    pub fn role(&self, arn: &str, subject: &str) {
        self.inner()
            .roles
            .push((arn.to_owned(), subject.to_owned()));
    }

    /// Answer `status` to every login from now on. The answer repeats the pass.
    pub fn refuse_login(&self, status: u16) {
        self.inner().refused = Some(status);
    }

    /// Answer the next login with `200` and `body`, whatever it asks.
    pub fn answer_login(&self, body: &str) {
        self.inner().logins.push_back(body.to_owned());
    }

    /// Leave the next login without an answer until the test lets it go.
    #[must_use]
    pub fn hold_login(&self) -> HeldLogin {
        let (tell, arrived) = oneshot::channel();
        let (answer, wait) = oneshot::channel();
        self.inner().held = Some((tell, wait));
        HeldLogin { arrived, answer }
    }

    /// Answer the next call to a service that has a live session with `status` and `body`, in
    /// which `<token>`, `<secret>` and `<key id>` become those of the session, and `<signature>`
    /// that of the call.
    pub fn answer_next(&self, status: u16, body: &str) {
        self.answer_with(status, &[], body);
    }

    /// [`Self::answer_next`], with `headers`, in whose names and values the same is replaced. Each
    /// character of a value is sent as one byte, as Latin-1.
    pub fn answer_with(&self, status: u16, headers: &[(&str, &str)], body: &str) {
        let owned = |(name, value): &(&str, &str)| ((*name).to_owned(), (*value).to_owned());
        self.inner().answers.push_back(Answer {
            headers: headers.iter().map(owned).collect(),
            ..Answer::new(status, body.to_owned())
        });
    }

    /// End the connection of the next call to a service within its answer.
    pub fn cut_next(&self) {
        self.inner().answers.push_back(Answer {
            is_cut: true,
            ..Answer::new(200, String::new())
        });
    }

    /// Every call that arrived so far, oldest first.
    #[must_use]
    pub fn calls(&self) -> Vec<Seen> {
        self.inner().calls.clone()
    }
}

/// STS's answer to a login, whose session has this key and token and ends at `expires`.
///
/// # Panics
/// If `expires` is no time.
#[must_use]
pub fn login_answer(access_key_id: &str, token: &str, expires: i64) -> String {
    let expires = jiff::Timestamp::from_second(expires).expect("a time in range");
    format!(
        "<AssumeRoleWithWebIdentityResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\">\
         <AssumeRoleWithWebIdentityResult><Audience>sts.amazonaws.com</Audience><Credentials>\
         <AccessKeyId>{access_key_id}</AccessKeyId><SecretAccessKey>{}</SecretAccessKey>\
         <SessionToken>{token}</SessionToken><Expiration>{expires}</Expiration></Credentials>\
         </AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>",
        secret()
    )
}

fn error(status: u16, code: &str, message: &str) -> Answer {
    let body = format!(
        "<ErrorResponse><Error><Code>{code}</Code><Message>{message}</Message></Error>\
         </ErrorResponse>"
    );
    Answer::new(status, body)
}

impl Inner {
    fn answer(&mut self, call: &mut Seen) -> Answer {
        let is_sts = call.host.starts_with("sts.");
        if is_sts && call.form("Action").as_deref() == Some("AssumeRoleWithWebIdentity") {
            return self.log_in(call);
        }
        // Of its operations, the tests call one that nobody signs.
        if call.host.starts_with("cognito-idp.") && !call.headers.contains_key("authorization") {
            return Answer::new(200, "{}".to_owned());
        }
        let Some(session) = self.session(call) else {
            return error(403, "InvalidClientTokenId", "no live session");
        };
        call.policy.clone_from(&session.policy);
        let asks_whose = is_sts && call.form("Action").as_deref() == Some("GetCallerIdentity");
        if asks_whose && self.answers.is_empty() {
            let body = format!(
                "<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>{}</Arn>\
                 <UserId>AROAEXAMPLE</UserId><Account>{}</Account></GetCallerIdentityResult>\
                 </GetCallerIdentityResponse>",
                session.arn, session.account
            );
            return Answer::new(200, body);
        }
        let session = session.clone();
        let next = self.answers.pop_front();
        next.unwrap_or_else(|| Answer::new(200, "{}".to_owned()))
            .of(&session, call)
    }

    /// The live session that signed `call` for the region of its host.
    fn session(&self, call: &Seen) -> Option<&Session> {
        let header = |name: &str| call.headers.get(name)?.to_str().ok();
        let (token, signed) = (header("x-amz-security-token")?, header("authorization")?);
        let region = call.host.split('.').nth(1)?;
        let now = self.clock.now();
        self.sessions.iter().find(|session| {
            let credential = format!("AWS4-HMAC-SHA256 Credential={}/", session.access_key_id);
            session.token == token
                && now < session.expires
                && signed.starts_with(&credential)
                && (region == "amazonaws" || signed.contains(&format!("/{region}/")))
        })
    }

    fn log_in(&mut self, call: &Seen) -> Answer {
        let field = |name: &str| call.form(name).unwrap_or_default();
        let pass = field("WebIdentityToken");
        if let Some(status) = self.refused {
            return error(status, "AccessDenied", &pass);
        }
        if let Some(body) = self.logins.pop_front() {
            return Answer::new(200, body);
        }
        if call.headers.contains_key(header::AUTHORIZATION) || field("Version") != "2011-06-15" {
            return error(400, "InvalidAction", "not an unsigned call");
        }
        let now = self.clock.now();
        let claims = super::passes::claims(&self.keys, &pass, now)
            .filter(|claims| claims["aud"] == "sts.amazonaws.com");
        let Some(claims) = claims else {
            return error(400, "InvalidIdentityToken", &pass);
        };
        let (arn, name) = (field("RoleArn"), field("RoleSessionName"));
        let said = |claim: &str| &claims[format!("https://aws.amazon.com/{claim}")];
        let is_trusted = self
            .roles
            .iter()
            .any(|(role, subject)| *role == arn && claims["sub"] == subject.as_str());
        let (roles, session_name) = (said("roles"), said("role_session_name"));
        let is_named = roles
            .as_array()
            .is_none_or(|roles| roles.iter().any(|role| role == arn.as_str()));
        if !is_trusted || !is_named || (!session_name.is_null() && session_name != name.as_str()) {
            return error(403, "AccessDenied", &pass);
        }
        let policy = call.form("Policy");
        let duration: i64 = field("DurationSeconds").parse().unwrap_or(3600);
        if policy.as_ref().is_some_and(|policy| policy.len() > 2048)
            || !(900..=3600).contains(&duration)
        {
            return error(400, "ValidationError", "out of range");
        }
        let role: RoleArn = arn.parse().expect("the ARN of a role that was added");
        let number = self.sessions.len();
        let session = Session {
            access_key_id: format!("ASIAEXAMPLE{number:09}"),
            token: format!("session-token-of-the-fake-{number}"),
            policy,
            arn: format!(
                "arn:aws:sts::{}:assumed-role/{}/{name}",
                role.account(),
                role.name()
            ),
            account: role.account().to_owned(),
            expires: now + duration,
        };
        let body = login_answer(&session.access_key_id, &session.token, session.expires);
        self.sessions.push(session);
        Answer::new(200, body)
    }
}

async fn handle(State(shared): State<Shared>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let body = body.collect().await;
    let host = parts.headers.get(header::HOST);
    let mut call = Seen {
        host: host
            .and_then(|host| host.to_str().ok())
            .unwrap_or_default()
            .to_owned(),
        method: parts.method.to_string(),
        path: parts.uri.to_string(),
        headers: parts.headers,
        body: body.map_or_default(|b| b.to_bytes().to_vec()),
        policy: None,
    };
    let held = if call.form("WebIdentityToken").is_some() {
        shared.lock().expect("fake AWS poisoned").held.take()
    } else {
        None
    };
    if let Some((tell, wait)) = held {
        // The test may have ended.
        let _ = tell.send(());
        let _ = wait.await;
    }
    let mut inner = shared.lock().expect("fake AWS poisoned");
    let answer = inner.answer(&mut call);
    inner.calls.push(call);
    drop(inner);
    let status = StatusCode::from_u16(answer.status).expect("a status");
    if answer.is_cut {
        let start = futures_util::stream::iter([Ok(b"<".to_vec())]);
        let end = futures_util::stream::once(async {
            // The server sends the start while it waits for the rest.
            tokio::task::yield_now().await;
            Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset))
        });
        let body = axum::body::Body::from_stream(start.chain(end));
        return (status, body).into_response();
    }
    let mut response = (status, answer.body).into_response();
    for (name, value) in answer.headers {
        let name: HeaderName = name.parse().expect("the name of a header");
        let bytes: Result<Vec<u8>, _> = value.chars().map(u8::try_from).collect();
        let value = HeaderValue::from_bytes(&bytes.expect("Latin-1"));
        let value = value.expect("the value of a header");
        response.headers_mut().insert(name, value);
    }
    response
}
