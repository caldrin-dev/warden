//! A controller may spend an approval on the immutable operation once.
//! Each adapter constructs its own upstream call. No endpoint returns a key.
use crate::audit::{AuditEvent, NativeCommitSigned};
use crate::delegate::{
    intent::Action,
    requests::{self, Entry},
};
use crate::{AppState, commit_signing, proxy};
use axum::body::Bytes;
pub(crate) mod aws;
pub(crate) mod failure;
mod git;
mod github;
mod nomad;
use failure::Failure;
pub(crate) use nomad::{agent_login, management_login, read_health};
mod ssh;
pub(crate) use github::classify;
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Duration;
use warden_broker_proto::{DelegateName, ProxyRequest};
#[cfg(feature = "fuzzing")]
pub(crate) use {git::packet_directions, github::graph_right};

pub(super) struct Use<'a> {
    state: &'a AppState,
    delegate: &'a DelegateName,
    entry: &'a Entry,
}

impl Use<'_> {
    async fn before_send(&self) -> Result<(), Failure> {
        self.entry.verify(self.state, self.delegate).await?;
        self.live().await
    }

    async fn live(&self) -> Result<(), Failure> {
        if tokio::time::Instant::now() >= self.entry.deadline {
            return Err(Failure::Expired);
        }
        tokio::time::timeout_at(
            self.entry.deadline,
            requests::live(self.state, self.delegate, self.entry),
        )
        .await
        .map_err(|_| Failure::Expired)?
    }

    async fn ended(&self) -> Failure {
        tokio::select! {
            ()=tokio::time::sleep_until(self.entry.deadline)=>Failure::Expired,
            end=self.watch()=>end,
        }
    }

    async fn watch(&self) -> Failure {
        let mut check = tokio::time::interval(Duration::from_millis(200));
        check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            check.tick().await;
            if let Err(e) = self.live().await {
                return e;
            }
        }
    }
}

pub(crate) enum Reply {
    Data(Value),
    Git(Box<git::Stream>),
}

pub(crate) async fn run(
    state: &AppState,
    delegate: &DelegateName,
    entry: &Entry,
    bytes: Bytes,
) -> Result<Reply, Failure> {
    if entry.state != "approved" {
        return Err(Failure::Conflict);
    }
    if requests::digest(&bytes) != entry.intent.digest {
        return Err(Failure::Denied);
    }
    let (_api, _ssh) = match entry.intent.action.profile().admission {
        crate::delegate::profile::Admission::Proxy => (
            Some(
                state
                    .requests
                    .proxy_calls()
                    .try_controller(delegate)
                    .map_err(|_| Failure::Busy)?,
            ),
            None,
        ),
        crate::delegate::profile::Admission::Relay => {
            let config = crate::relay::RelayLimits::default();
            let slots = state.requests.relay_slots(
                state.config.relay.max_sessions,
                config.max_sessions_per_grant,
            );
            let launch =
                warden_broker_proto::Id::try_from(entry.intent.generation.replace('-', ""))
                    .map_err(|_| Failure::Invalid)?;
            (
                None,
                Some(slots.try_acquire(&launch).map_err(|_| Failure::Busy)?),
            )
        }
        crate::delegate::profile::Admission::NoExtraSlot => (None, None),
    };
    requests::consume(state, delegate, entry).await?;
    let grant = Use {
        state,
        delegate,
        entry,
    };
    let operation = async {
        let data = match &entry.intent.action {
            Action::Aws { request } => aws::execute(&grant, request, &bytes).await,
            Action::Nomad { request, rights } => {
                nomad::execute(&grant, request, rights, &bytes).await
            }
            Action::NomadApi {
                target,
                rights,
                method,
                path,
            } => nomad::api(&grant, target, rights, method, path, &bytes).await,
            Action::Commit {} => sign(&grant, bytes).await,
            Action::Ssh { target, user } => ssh::execute(&grant, target, user, &bytes).await,
            Action::Api {
                secret,
                method,
                path,
            } => api(&grant, secret, method, path, &bytes).await,
            Action::GithubRest { .. } | Action::Github { .. } => {
                github::execute(&grant, &bytes).await
            }
            Action::Fetch {} => return git::execute(&grant, bytes, git::Direction::Fetch).await,
            Action::Push {} => return git::execute(&grant, bytes, git::Direction::Push).await,
        }?;
        Ok::<_, Failure>(Reply::Data(data))
    };
    let response = tokio::select! {
        biased;
        end=grant.ended()=>return Err(end),
        result=operation=>result?,
    };
    grant.before_send().await?;
    Ok(response)
}

async fn sign(grant: &Use<'_>, bytes: Bytes) -> Result<Value, Failure> {
    let parsed = commit_signing::payload::parse(&bytes).map_err(|_| Failure::Invalid)?;
    let key = grant.state.backend.commit_signing_key_of_its_own().await?;
    let policy = key.policy()?;
    if policy.destination_digest() != grant.entry.destination {
        return Err(Failure::Denied);
    }
    grant.live().await?;
    let signed = tokio::task::spawn_blocking(move || commit_signing::sign(&key, &bytes, &parsed))
        .await
        .map_err(|_| Failure::Unavailable)?
        .map_err(|_| Failure::Unavailable)?;
    grant
        .state
        .audit
        .append(AuditEvent::NativeCommitSigned(NativeCommitSigned {
            delegate: grant.delegate.clone(),
            nonce: grant.entry.intent.nonce.clone(),
            payload_sha256: grant.entry.intent.digest.clone(),
            key_fingerprint: policy.key_fingerprint,
        }))
        .await?;
    Ok(json!({"signature":signed.signature,"commit":signed.commit,"public_key":policy.public_key}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    query: Option<String>,
    headers: Vec<(String, String)>,
    body_b64: Option<String>,
}

async fn api(
    grant: &Use<'_>,
    name: &warden_broker_proto::SecretName,
    method: &str,
    path: &str,
    bytes: &[u8],
) -> Result<Value, Failure> {
    let call: Call = serde_json::from_slice(bytes).map_err(|_| Failure::Invalid)?;
    let (policy, secret) = grant.state.backend.api_secret_with_value(name).await?;
    if &policy.name != name || policy.destination_digest() != grant.entry.destination {
        return Err(Failure::Denied);
    }
    let mut url = format!("{}{path}", policy.origin.ascii_serialization());
    if let Some(query) = call.query {
        if query.len() > 4096
            || !query
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b'#' | b'\\'))
        {
            return Err(Failure::Invalid);
        }
        url.push('?');
        url.push_str(&query);
    }
    let req = ProxyRequest {
        url,
        method: method.to_owned(),
        headers: call.headers,
        body_b64: call.body_b64,
    };
    let limits = grant.state.config.proxy;
    let prepared =
        proxy::check(&policy, &req, limits.max_request_bytes).map_err(|_| Failure::Denied)?;
    if prepared.url.path() != path
        || prepared.url.scheme() != "https"
        || prepared.method.as_str() != method
    {
        return Err(Failure::Denied);
    }
    let needles = proxy::Needles::new(secret.expose(), &policy.format.render(secret.expose()));
    grant.live().await?;
    let response = proxy::forward(
        &policy,
        &secret,
        prepared,
        &limits,
        &std::sync::Arc::default(),
    )
    .await
    .map_err(|_| Failure::Unavailable)?;
    drop(secret);
    tokio::task::spawn_blocking(move || json!(proxy::redact_response(&response, &needles)))
        .await
        .map_err(|_| Failure::Unavailable)
}
