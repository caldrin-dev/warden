//! Use the enrolled device or signer. No bearer fallback, ambient HTTP
//! proxy, redirects or retries.

use std::time::Duration;

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hyper::header::{HeaderName, HeaderValue};
use reqwest::{Client, StatusCode};
use serde::{Serialize, de::DeserializeOwned};
use url::Url;
use warden_broker_proto::{
    AgentName, InfoResponse,
    launch::{
        Close, Create, Deploy, Entry, Execute, Reference, Register, Registered, Reply, Request,
        Status, Transport,
    },
    operation::{self, Operation, Principal},
    signing::Audience,
};
use zeroize::Zeroizing;

use super::supervisor::controller::Channel;
use crate::{config::Config, sign::Signer, unix_now};
pub(super) mod stream;
#[cfg(test)]
mod tests;

const USE_PATH: &str = "/v1/launch/use";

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

pub(super) struct Broker {
    http: Client,
    server: Url,
    login: Login,
    agent: AgentName,
    controller: Option<Channel>,
    pub(super) registration: Register,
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
            registration,
        })
    }

    pub(super) async fn disconnected(&self) {
        if let Some(channel) = &self.controller {
            channel.disconnected().await;
        } else {
            std::future::pending::<()>().await;
        }
    }

    async fn authenticate(
        &self,
        mut req: reqwest::RequestBuilder,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<reqwest::RequestBuilder> {
        match &self.login {
            Login::Device(_) => Ok(crate::client::device_request(req, &self.agent)),
            Login::Signed(signer) => {
                for (name, value) in signer.sign_request(method, path, body).await? {
                    req = req.header(name, value);
                }
                Ok(req)
            }
        }
    }

    async fn post(&self, path: &str, body: &impl Serialize) -> Result<reqwest::Response> {
        let bytes = serde_json::to_vec(body)?;
        let mut req = self
            .http
            .post(self.server.join(path)?)
            .header("content-type", "application/json");
        if path == USE_PATH {
            // The broker allows up to five minutes from proposal through
            // delivery. Leave room for a gateway's 305s read deadline.
            req = req.timeout(Duration::from_secs(310));
        }
        let req = self.authenticate(req, "POST", path, &bytes).await?;
        if path != "/v1/launch/close"
            && let Some(channel) = &self.controller
        {
            channel.check()?;
        }
        let response = req
            .body(bytes)
            .send()
            .await
            .context("launcher exchange failed")?;
        ensure!(
            !response.headers().contains_key("content-encoding"),
            "encoded broker response"
        );
        Ok(response)
    }

    async fn exchange<T: DeserializeOwned>(&self, path: &str, body: &impl Serialize) -> Result<T> {
        Self::decode(self.post(path, body).await?).await
    }

    async fn decode<T: DeserializeOwned>(mut res: reqwest::Response) -> Result<T> {
        ensure!(
            res.status() == StatusCode::OK && !res.headers().contains_key("content-encoding"),
            "broker refused the launch operation"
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

    pub(super) async fn register(&self) -> Result<Registered> {
        self.exchange("/v1/launch/register", &self.registration)
            .await
    }

    pub(super) async fn close(&self) -> Result<()> {
        let body = Close {
            generation: self.registration.generation.clone(),
        };
        let res = self.post("/v1/launch/close", &body).await?;
        ensure!(
            res.status() == StatusCode::NO_CONTENT,
            "generation close unconfirmed"
        );
        Ok(())
    }

    pub(super) async fn approve(
        &self,
        request: &Request,
        end: i64,
        deployment: Option<&operation::Digest>,
    ) -> Result<Reference> {
        let body = Create {
            generation: self.registration.generation.clone(),
            request: request.clone(),
        };
        let created: Entry = self.exchange("/v1/launch/create", &body).await?;
        Ok(self
            .await_approval(created, request, end, deployment)
            .await?
            .0)
    }

    pub(super) async fn deploy(
        &self,
        body: &Deploy,
        end: i64,
    ) -> Result<(Reference, operation::Digest)> {
        let created: Entry = self.exchange("/v1/launch/deploy", body).await?;
        self.await_approval(created, &body.plan, end, Some(&body.digest()?))
            .await
    }

    async fn await_approval(
        &self,
        created: Entry,
        request: &Request,
        end: i64,
        deployment: Option<&operation::Digest>,
    ) -> Result<(Reference, operation::Digest)> {
        let reference = Reference {
            operation_b64: created.operation_b64,
        };
        let op = Operation::parse(&STANDARD.decode(&reference.operation_b64)?, unix_now())?;
        let scope = op.scope();
        ensure!(
            scope.audience == *self.login.audience()
                && scope.principal == Principal::Agent(self.agent.clone())
                && scope.session == self.registration.session
                && scope.generation == self.registration.generation
                && scope.project == self.registration.project
                && scope.repository == self.registration.repository
                && scope.target == self.registration.target
                && scope.deployment.as_ref() == deployment
                && scope.end_before <= end,
            "broker returned a different launch"
        );
        check(request, Some(&op))?;
        let mut status = created.status;
        let mut poll = tokio::time::interval(Duration::from_millis(500));
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        while status == Status::Pending {
            poll.tick().await;
            ensure!(unix_now() < scope.dispatch_before, "approval expired");
            let updated: Entry = self.exchange("/v1/launch/status", &reference).await?;
            ensure!(
                updated.operation_b64 == reference.operation_b64,
                "operation changed"
            );
            status = updated.status;
        }
        ensure!(status == Status::Approved, "operation not approved");
        Ok((reference, op.digest()))
    }

    pub(super) fn prepare(reference: Reference, request: Request) -> Result<Execute> {
        let op = Operation::parse(&STANDARD.decode(&reference.operation_b64)?, unix_now())?;
        check(&request, Some(&op))?;
        Ok(Execute {
            operation_b64: reference.operation_b64,
            request,
        })
    }

    pub(super) async fn execute(&self, body: &Execute) -> Result<Reply> {
        self.exchange(USE_PATH, body).await
    }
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
    ensure!(body.len() <= MAX, "request body too large");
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
