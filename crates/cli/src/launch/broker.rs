//! Register with the enrolled device or signer, and make every other call with the credential
//! that the broker gave the launch then. Without one the launch can only be closed, by the device
//! or signer again. No bearer fallback, ambient HTTP proxy or redirects. Nothing is sent twice but
//! a status poll.

use std::{sync::OnceLock, time::Duration};

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hyper::header::{AUTHORIZATION, HeaderName, HeaderValue};
use reqwest::{Client, StatusCode};
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Serialize, de::DeserializeOwned};
use tokio::time::timeout;
use url::Url;
use warden_broker_proto::{
    AgentName, Ended, InfoResponse, aws,
    doctor::sanitize,
    launch::{
        Close, Create, Deploy, Entry, Execute, LAUNCH_PROTOCOL, LIVE_SECS, Reference, Register,
        Registered, Renewed, Reply, Request, Status, Transport, not_sent,
    },
    operation::{self, Operation, Principal, Provider},
    signing::Audience,
};
use zeroize::Zeroizing;

use super::{call::Call, provider::Rules, supervisor::controller::Channel};
use crate::{config::Config, pause::Pause, pin, sign::Signer, unix_now};
mod offers;
mod refused;
pub(super) mod stream;
pub(super) use refused::Refused;
#[cfg(test)]
mod tests;

const USE_PATH: &str = "/v1/launch/use";
const UPLOAD_USE: &str = "/v1/launch/cloudflare/use";

/// What every credential of a launch starts with.
const PREFIX: &str = "wdl_";

/// Said of a broker that gives a launch no credential.
const TOO_OLD: &str = "this broker is older than this CLI: upgrade the broker first";

/// Why a broker without [`InfoResponse::launch_hosts`] refused a call that names its host.
const NO_HOSTS: &str =
    "this broker is older than this launcher and cannot take AWS calls: upgrade the broker";

fn large(request: &Request) -> bool {
    // Canonical padded base64. Adjacent decoded sizes can have the same encoded length.
    let encoded = &request.body_b64;
    let padding = encoded.len() - encoded.trim_end_matches('=').len();
    (encoded.len() / 4 * 3).saturating_sub(padding) > MAX
}

/// How long the outcome of an operation that was sent is waited for. The broker allows up to five
/// minutes from approval through delivery. Leave room for a gateway's 305s read deadline.
pub(super) const USE: Duration = Duration::from_secs(310);

/// How long the broker has to confirm that an operation was abandoned. It ends one that nobody
/// waits for by itself, only later.
const ABANDON: Duration = Duration::from_secs(5);

/// How often the broker is asked whether the owner has decided.
const POLL: Pause = Pause::new(Duration::from_secs(1));

/// Whether what failed may work when it is asked again: the broker was not reached, or could
/// not answer.
fn passes(error: &anyhow::Error) -> bool {
    match error.downcast_ref() {
        Some(Refused { status, .. }) => {
            status.is_server_error() || *status == StatusCode::TOO_MANY_REQUESTS
        }
        None => error.is::<reqwest::Error>(),
    }
}

/// Who registers the launch, and closes one that got no credential.
enum Login {
    Device(Audience),
    Signed(Box<Signer>),
}

impl Login {
    fn audience(&self) -> &Audience {
        match self {
            Self::Device(audience) => audience,
            Self::Signed(signer) => signer.audience(),
        }
    }
}

/// An operation that the broker made for a request of this launch.
pub(super) struct Proposal {
    pub(super) reference: Reference,
    operation: Operation,
    status: Status,
    call: Call,
    /// As `warden request` names it.
    provider: &'static str,
    /// As a person names it.
    service: &'static str,
}

impl Proposal {
    pub(super) fn is_pending(&self) -> bool {
        self.status == Status::Pending
    }

    /// What to say while it waits for the owner. Silence would look like a command that hangs.
    fn waits(&self) -> String {
        let scope = self.operation.scope();
        let what = if scope.deployment.is_some() {
            "the deployment"
        } else {
            &self.call.name
        };
        // One approved at the last moment still has its whole time to be sent.
        let seconds = scope.dispatch_before - LIVE_SECS - scope.issued;
        let time = match seconds {
            ..=0 => String::new(),
            1..120 => format!(", for up to {seconds} seconds"),
            _ => format!(", for up to {} minutes", (seconds + 30) / 60),
        };
        let ask = match scope.on_target() {
            // Its command names what no other does, and not every call can be asked for so.
            Some((target, Provider::Aws { region, .. })) => {
                let ahead = self.call.ahead.as_ref();
                ahead.map(|name| format!("aws {target} {name} --region {region}"))
            }
            _ => Some(self.provider.to_owned()),
        };
        let ask = ask.map_or_else(String::new, |ask| {
            format!(". `warden request {ask}` asks for such calls before you start long work")
        });
        sanitize(&format!(
            "warden: {what} waits for the owner's approval{time}. Let this command run: once it \
             stops waiting, the request is over{ask}"
        ))
    }
}

/// The request that has the broker send one operation, ready to go.
pub(super) struct Use(reqwest::RequestBuilder);

pub(super) struct Broker {
    http: Client,
    server: Url,
    login: Login,
    agent: AgentName,
    controller: Option<Channel>,
    poll: Duration,
    pub(super) registration: Register,
    /// What every call after the registration shows. It stays in this process: the tool, its
    /// environment and its arguments never have it, and no file, error or output does.
    credential: OnceLock<SecretString>,
    /// The tailnet that the target is, once the broker said so.
    tailnet: OnceLock<String>,
    account: OnceLock<String>,
    /// Set if the target is at AWS.
    aws: OnceLock<()>,
}

impl Broker {
    pub(super) async fn new(
        config: &Config,
        registration: Register,
        ca: Option<&[u8]>,
        controller: Option<Channel>,
    ) -> Result<Self> {
        ensure!(config.server.scheme() == "https", "launcher requires HTTPS");
        crate::config::check_root_url(&config.server)?;
        let mut builder = Client::builder();
        if let Some(key) = &config.server_key {
            ensure!(
                ca.is_none(),
                "launch.toml has a broker_ca and the configuration a server_key: each alone \
                 says whom to trust, so remove one"
            );
            builder = pin::pinned(builder, key)?;
        }
        if let Some(pem) = ca {
            builder = builder.tls_certs_only([reqwest::Certificate::from_pem(pem)?]);
        }
        let http = builder
            .no_proxy()
            .http1_only()
            .retry(reqwest::retry::never())
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(30))
            .build()?;
        let login = if config.device {
            ensure!(config.ssh_key.is_none(), "ambiguous device authentication");
            // Device login has no signing profile. Bind this launch to the
            // audience reported over the same trusted HTTPS transport.
            let response = http.get(config.server.join("/v1/info")?).send().await?;
            Login::Device(Self::decode::<InfoResponse>(response).await?.audience)
        } else {
            Login::Signed(Box::new(
                config
                    .signer()?
                    .context("launcher requires an enrolled device or signing key")?,
            ))
        };
        Ok(Self {
            http,
            server: config.server.clone(),
            login,
            agent: config.agent.clone(),
            controller,
            poll: POLL.length(),
            registration,
            credential: OnceLock::new(),
            tailnet: OnceLock::new(),
            account: OnceLock::new(),
            aws: OnceLock::new(),
        })
    }

    pub(super) async fn disconnected(&self) {
        if let Some(channel) = &self.controller {
            channel.disconnected().await;
        } else {
            std::future::pending::<()>().await;
        }
    }

    /// `req` with the credential of the launch.
    ///
    /// # Errors
    /// If the broker gave none. The agent's key or device never takes its place.
    fn show(&self, req: reqwest::RequestBuilder) -> Result<reqwest::RequestBuilder> {
        let credential = self
            .credential
            .get()
            .context("the broker gave this launch no credential")?;
        let line = Zeroizing::new(format!("WardenLaunch {}", credential.expose_secret()));
        let mut value = HeaderValue::from_str(&line)?;
        // Debug output of the request leaves it out.
        value.set_sensitive(true);
        Ok(req.header(AUTHORIZATION, value))
    }

    /// The request that posts `body` to `path`, which does not say yet who makes it.
    fn json(&self, path: &str, body: Vec<u8>) -> Result<reqwest::RequestBuilder> {
        let req = self
            .http
            .post(self.server.join(path)?)
            .header("content-type", "application/json");
        Ok(req.body(body))
    }

    /// The request of the launch that posts `body` to `path`.
    fn ready(&self, path: &str, body: Vec<u8>) -> Result<reqwest::RequestBuilder> {
        let mut req = self.json(path, body)?;
        if matches!(path, USE_PATH | UPLOAD_USE) {
            req = req.timeout(USE);
        }
        self.show(req)
    }

    /// The request that posts `body` to `path` by the agent's key or device. Only what registers a
    /// launch, and what closes one without a credential, is made so.
    async fn authenticated(
        &self,
        path: &str,
        body: &impl Serialize,
    ) -> Result<reqwest::RequestBuilder> {
        let bytes = serde_json::to_vec(body)?;
        let signer = match &self.login {
            Login::Device(_) => {
                let req = self.json(path, bytes)?;
                return Ok(crate::client::device_request(req, &self.agent));
            }
            Login::Signed(signer) => signer,
        };
        let headers = signer.sign_request("POST", path, &bytes).await?;
        let req = self.json(path, bytes)?;
        Ok(headers
            .into_iter()
            .fold(req, |req, (name, value)| req.header(name, value)))
    }

    fn check_controller(&self) -> Result<()> {
        self.controller.as_ref().map_or(Ok(()), Channel::check)
    }

    async fn send(req: reqwest::RequestBuilder) -> Result<reqwest::Response> {
        let response = req.send().await.context("launcher exchange failed")?;
        ensure!(
            !response.headers().contains_key("content-encoding"),
            "encoded broker response"
        );
        Ok(response)
    }

    async fn exchange<T: DeserializeOwned>(&self, path: &str, body: &impl Serialize) -> Result<T> {
        self.answered(path, serde_json::to_vec(body)?).await
    }

    /// What the broker answers the launch that posts `body` to `path`.
    async fn answered<T: DeserializeOwned>(&self, path: &str, body: Vec<u8>) -> Result<T> {
        let req = self.ready(path, body)?;
        self.check_controller()?;
        Self::decode(Self::send(req).await?).await
    }

    async fn decode<T: DeserializeOwned>(mut res: reqwest::Response) -> Result<T> {
        if res.status() != StatusCode::OK {
            return Err(Refused::read(res).await.into());
        }
        ensure!(
            !res.headers().contains_key("content-encoding"),
            "encoded broker response"
        );
        let mut bytes = Zeroizing::new(Vec::new());
        while let Some(chunk) = res.chunk().await? {
            ensure!(
                chunk.len() <= 2 * 1024 * 1024 - bytes.len(),
                "broker response too large"
            );
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("invalid broker response"))
    }

    /// Send the registration of the launch and keep the credential of the answer, which is returned
    /// without it.
    async fn enter(&self) -> Result<Registered> {
        let req = self.authenticated("/v1/launch/register", &self.registration);
        let req = req.await?;
        self.check_controller()?;
        let mut registered: Registered = Self::decode(Self::send(req).await?).await?;
        let credential = registered.credential.take().context(TOO_OLD)?;
        let credential = SecretString::from(credential);
        ensure!(
            is_credential(credential.expose_secret()),
            "invalid broker response"
        );
        let kept = self.credential.set(credential);
        ensure!(kept.is_ok(), "the launch was registered twice");
        Ok(registered)
    }

    /// Register the launch, once: a generation has one registration.
    ///
    /// # Errors
    /// [`Refused`], or that the broker cannot be reached. The one for a broker too old for this
    /// CLI says so.
    pub(super) async fn register(&self) -> Result<Registered> {
        let refused = match self.enter().await {
            Err(e) if e.is::<Refused>() => e,
            done => {
                let registered = done?;
                ensure!(
                    registered.cloudflare_account.is_some()
                        == (registered.origin == "https://api.cloudflare.com"),
                    "wrong Cloudflare launch origin"
                );
                if let Some(account) = &registered.cloudflare_account {
                    ensure!(
                        registered.tailnet.is_none()
                            && account.len() == 32
                            && account.bytes().all(|b| b.is_ascii_hexdigit()),
                        "invalid Cloudflare account"
                    );
                    self.account.get_or_init(|| account.clone());
                }
                if let Some(tailnet) = &registered.tailnet {
                    ensure!(!tailnet.is_empty(), "the broker named no tailnet");
                    self.tailnet.get_or_init(|| tailnet.clone());
                }
                if registered.origin == aws::ORIGIN {
                    ensure!(registered.tailnet.is_none(), "invalid AWS launch");
                    self.aws.get_or_init(|| ());
                }
                return Ok(registered);
            }
        };
        match self.info().await {
            Ok(info) if info.launch_protocol < LAUNCH_PROTOCOL => Err(refused.context(TOO_OLD)),
            _ => Err(refused),
        }
    }

    /// The tailnet that the calls of this launch go to, or `None` if they go to a Nomad cluster.
    pub(super) fn tailnet(&self) -> Option<&str> {
        self.tailnet.get().map(String::as_str)
    }

    /// What the launcher does with those calls.
    pub(super) fn rules(&self) -> &'static Rules {
        if self.cloudflare_account().is_some() {
            &super::provider::CLOUDFLARE
        } else if self.is_aws() {
            &super::provider::AWS
        } else {
            Rules::of(self.tailnet())
        }
    }

    pub(super) fn cloudflare_account(&self) -> Option<&str> {
        self.account.get().map(String::as_str)
    }

    /// Whether the calls of this launch go to AWS.
    pub(super) fn is_aws(&self) -> bool {
        self.aws.get().is_some()
    }

    async fn info(&self) -> Result<InfoResponse> {
        let url = self.server.join("/v1/info")?;
        Self::decode(self.http.get(url).send().await?).await
    }

    /// Renew the lease of the launch.
    ///
    /// # Errors
    /// [`Refused`], or that the broker cannot be reached.
    pub(super) async fn renew(&self) -> Result<Renewed> {
        self.exchange("/v1/launch/renew", &serde_json::json!({}))
            .await
    }

    /// Close the launch for good, also when its controller is gone. Without the answer to its
    /// registration it has no credential, but may be registered: then the agent closes it.
    ///
    /// # Errors
    /// If the broker did not confirm it.
    pub(super) async fn close(&self) -> Result<()> {
        let path = "/v1/launch/close";
        let body = Close {
            generation: self.registration.generation.clone(),
        };
        let req = if self.credential.get().is_some() {
            self.ready(path, serde_json::to_vec(&body)?)?
        } else {
            self.authenticated(path, &body).await?
        };
        let res = Self::send(req).await?;
        ensure!(
            res.status() == StatusCode::NO_CONTENT,
            "generation close unconfirmed"
        );
        Ok(())
    }

    pub(super) async fn approve(
        &self,
        request: &Request,
        deployment: Option<&operation::Digest>,
    ) -> Result<Reference> {
        let proposal = self.propose(request, deployment).await?;
        self.decision(&proposal).await?;
        Ok(proposal.reference)
    }

    pub(super) async fn deploy(&self, body: &Deploy) -> Result<(Reference, operation::Digest)> {
        let created: Entry = self.exchange("/v1/launch/deploy", body).await?;
        let proposal = self.proposal(created, &body.plan, Some(&body.digest()?))?;
        self.decision(&proposal).await?;
        Ok((proposal.reference, proposal.operation.digest()))
    }

    /// Ask the broker for `request`. Once this began it must finish: only its answer names what
    /// [`Broker::abandon`] can end.
    pub(super) async fn propose(
        &self,
        request: &Request,
        deployment: Option<&operation::Digest>,
    ) -> Result<Proposal> {
        let body = Create {
            generation: self.registration.generation.clone(),
            request: request.clone(),
        };
        let path = if large(request) {
            ensure!(
                self.cloudflare_account().is_some(),
                "request body too large"
            );
            "/v1/launch/cloudflare/create"
        } else {
            "/v1/launch/create"
        };
        let created: Entry = match self.answered(path, body.to_json()?).await {
            Err(why) if request.host.is_some() => return Err(self.unknown_host(why).await),
            created => created?,
        };
        self.proposal(created, request, deployment)
    }

    /// `why` the broker did not take a call that names its host, or that it is too old for one. It
    /// is a [`Refused`] all the same, because the tool reads the reason of nothing else.
    async fn unknown_host(&self, why: anyhow::Error) -> anyhow::Error {
        let Some(status) = why.downcast_ref().map(|refused: &Refused| refused.status) else {
            return why;
        };
        match self.info().await {
            Ok(info) if !info.launch_hosts.iter().any(|domain| domain == aws::DOMAIN) => {
                Refused::new(status, Some(NO_HOSTS.to_owned()), None).into()
            }
            _ => why,
        }
    }

    /// Check the ledger before treating an unsuccessful exchange as conclusive.
    pub(super) async fn recorded(&self, reference: &Reference) -> Option<(Status, Provider)> {
        let entry = self
            .exchange::<Entry>("/v1/launch/status", reference)
            .await
            .ok()?;
        if entry.operation_b64 != reference.operation_b64 {
            return None;
        }
        let envelope = STANDARD.decode(&reference.operation_b64).ok()?;
        let op = Operation::decode(&envelope).ok()?;
        let (_, provider) = op.scope().on_target()?;
        Some((entry.status, provider.clone()))
    }

    /// Tell the broker that the command stopped waiting for the operation. Never send it after
    /// this, whatever the answer: the owner may have approved it meanwhile.
    ///
    /// # Errors
    /// If the broker did not confirm it in time, or is too old to know of it.
    pub(super) async fn abandon(&self, reference: &Reference) -> Result<()> {
        let told = self.exchange::<Entry>("/v1/launch/abandon", reference);
        timeout(ABANDON, told).await??;
        Ok(())
    }

    /// What the broker `created` for `request`, checked against it and this launch.
    fn proposal(
        &self,
        created: Entry,
        request: &Request,
        deployment: Option<&operation::Digest>,
    ) -> Result<Proposal> {
        let reference = Reference {
            operation_b64: created.operation_b64,
        };
        let op = Operation::parse(&STANDARD.decode(&reference.operation_b64)?, unix_now())?;
        let scope = op.scope();
        let on_target = scope.on_target();
        let (target, provider) = on_target.context("broker returned a call without a target")?;
        let account = match provider {
            Provider::Cloudflare { account } => Some(account.as_str()),
            _ => None,
        };
        ensure!(
            account == self.cloudflare_account(),
            "wrong Cloudflare launch account"
        );
        ensure!(
            matches!(provider, Provider::Aws { .. }) == self.is_aws(),
            "broker returned a different launch"
        );
        let service = provider.name();
        let (provider, tailnet) = match provider {
            Provider::Tailscale { tailnet } => ("tailscale", Some(tailnet.as_str())),
            Provider::Aws { .. } => ("aws", None),
            Provider::Nomad { .. } => ("nomad", None),
            Provider::Cloudflare { .. } => ("cloudflare", None),
        };
        ensure!(
            tailnet == self.tailnet()
                && scope.audience == *self.login.audience()
                && scope.principal == Principal::Agent(self.agent.clone())
                && scope.session == self.registration.session
                && scope.generation == self.registration.generation
                && scope.project == self.registration.project
                && scope.repository == self.registration.repository
                && *target == self.registration.target
                && scope.deployment.as_ref() == deployment,
            "broker returned a different launch"
        );
        check(request, Some(&op))?;
        Ok(Proposal {
            reference,
            operation: op,
            status: created.status,
            call: Call::of(request),
            provider,
            service,
        })
    }

    /// Wait until the owner approves the operation of `proposal`, and say so on stderr. One that
    /// a rule or a deployment covers was approved when it was made.
    ///
    /// # Errors
    /// What ended it instead.
    pub(super) async fn decision(&self, proposal: &Proposal) -> Result<()> {
        let reference = &proposal.reference;
        let mut status = proposal.status;
        if status == Status::Pending {
            crate::tell(&proposal.waits());
        }
        let mut ended = None;
        let mut poll = tokio::time::interval(self.poll);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        while status == Status::Pending {
            poll.tick().await;
            ensure!(
                unix_now() < proposal.operation.scope().dispatch_before,
                unsent(Status::Expired, None, proposal.service)
            );
            // Asking changes nothing, so it is the one exchange that is repeated.
            let updated: Entry = match self.exchange("/v1/launch/status", reference).await {
                Err(e) if passes(&e) => continue,
                answer => answer?,
            };
            ensure!(
                updated.operation_b64 == reference.operation_b64,
                "operation changed"
            );
            status = updated.status;
            ended = updated.ended;
        }
        ensure!(
            status == Status::Approved,
            unsent(status, ended.as_ref(), proposal.service)
        );
        Ok(())
    }

    pub(super) fn prepare(reference: Reference, request: Request) -> Result<Execute> {
        let op = Operation::parse(&STANDARD.decode(&reference.operation_b64)?, unix_now())?;
        check(&request, Some(&op))?;
        Ok(Execute {
            operation_b64: reference.operation_b64,
            request,
        })
    }

    pub(super) fn ready_upload(
        &self,
        body: &Execute,
        upload: super::upload::Upload,
    ) -> Result<Use> {
        let (length, bytes) = upload.body(body.to_json()?)?;
        let path = warden_broker_proto::cloudflare::upload::PATH;
        let request = self
            .http
            .post(self.server.join(path)?)
            .header("content-type", "application/octet-stream")
            .header("content-length", length)
            .body(bytes)
            .timeout(USE);
        Ok(Use(self.show(request)?))
    }

    /// The request that has the broker send the operation of `body`.
    pub(super) fn ready_use(&self, body: &Execute) -> Result<Use> {
        let path = if large(&body.request) {
            UPLOAD_USE
        } else {
            USE_PATH
        };
        let mut req = self.ready(path, body.to_json()?)?;
        if self.cloudflare_account().is_some() && body.request.path_and_query.starts_with("/r2-s3/")
        {
            req = req.header(warden_broker_proto::cloudflare::r2::OPT_IN, "1");
        }
        Ok(Use(req))
    }

    pub(super) async fn execute(&self, ready: Use) -> Result<Reply> {
        self.check_controller()?;
        let answer = Self::decode(Self::send(ready.0).await?).await;
        answer.map_err(Refused::after_send)
    }
}

/// Whether `text` has the form of a credential: [`PREFIX`] and base64url.
fn is_credential(text: &str) -> bool {
    text.strip_prefix(PREFIX).is_some_and(|rest| {
        !rest.is_empty()
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    })
}

/// Why an operation at `provider` in `status` is not sent, and what to do next. `ended` is what the
/// broker says ended it. An older broker does not say, and then every possible cause is named.
fn unsent(status: Status, ended: Option<&Ended>, provider: &str) -> String {
    let (what, causes, next) = match status {
        Status::Expired => (
            "operation expired",
            "the owner did not decide in time, or approved it and it was not sent within five \
             minutes",
            "Run the command again when the owner is there",
        ),
        Status::Cancelled => (
            "the operation was cancelled",
            "it was withdrawn, its launch ended, the broker restarted or the owner could not be \
             notified",
            "Run the command again",
        ),
        Status::Revoked => (
            "the approval ended before the operation was sent",
            "the owner revoked it, its launch ended or the broker restarted",
            if ended.is_some_and(|ended| ended.by == "owner") {
                "Ask the owner before you run the command again"
            } else {
                "Run the command again if the task still needs it"
            },
        ),
        Status::Denied => {
            return "the owner denied this operation. Ask the owner before you try again, in this \
                    way or another"
                .to_owned();
        }
        Status::NeverSent { status } => return not_sent(provider, status),
        Status::Approved | Status::Pending | Status::Uncertain | Status::Completed => {
            return "the operation was sent already, so it is not sent again. Find out what it \
                    did before you run the command again"
                .to_owned();
        }
    };
    let cause = ended.map_or_else(|| causes.to_owned(), |ended| sanitize(&ended.reason));
    format!("{what}: {cause}. {next}")
}

pub(super) const MAX: usize = 1024 * 1024;

/// Hyper groups repeated names. Sorting stably preserves the original
/// sequence of values for each field on both paths.
pub(super) fn canonical(mut request: Request) -> Result<Request> {
    // Bind the transport's default just as we bind an explicit Accept.
    if !request.headers.iter().any(|(name, _)| name == "accept") {
        request
            .headers
            .push(("accept".into(), STANDARD.encode(b"*/*")));
    }
    check(&request, None)?;
    request.headers.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(request)
}

fn check(request: &Request, operation: Option<&Operation>) -> Result<()> {
    if request.transport == Transport::WebSocket {
        ensure!(stream::exec(&request.path_and_query), "unsupported upgrade");
    }
    ensure!(request.method.len() <= 32, "method too long");
    ensure!(request.headers.len() <= 100, "too many headers");
    let headers: Vec<_> = request
        .headers
        .iter()
        .map(|(k, v)| -> Result<_> {
            let name = HeaderName::from_bytes(k.as_bytes())?;
            ensure!(
                name.as_str() == k && k != "accept-encoding" && !k.starts_with("sec-websocket-"),
                "noncanonical header"
            );
            Ok((name, HeaderValue::from_bytes(&STANDARD.decode(v)?)?))
        })
        .collect::<Result<_>>()?;
    let pairs: Vec<_> = headers.iter().map(|(name, value)| (name, value)).collect();
    let body = Zeroizing::new(STANDARD.decode(&request.body_b64)?);
    let max = if matches!(request.method.as_str(), "POST" | "PUT" | "PATCH")
        && operation
            .is_none_or(|op| matches!(op.scope().provider, Some(Provider::Cloudflare { .. })))
    {
        warden_broker_proto::cloudflare::MAX_UPLOAD
    } else {
        MAX
    };
    ensure!(body.len() <= max, "request body too large");
    let target: hyper::http::uri::PathAndQuery = request.path_and_query.parse()?;
    ensure!(
        target.as_str() == request.path_and_query,
        "noncanonical request target"
    );
    let actual = operation::Request {
        transport: match request.transport {
            Transport::Http => operation::Transport::Http,
            Transport::WebSocket => operation::Transport::WebSocket,
        },
        method: &request.method.parse()?,
        host: request.host.as_deref(),
        path_and_query: &target,
        headers: &pairs,
        body: &body,
    };
    match operation {
        Some(op) => op.verify(op.scope(), actual, unix_now())?,
        None => actual.validate()?,
    }
    Ok(())
}
