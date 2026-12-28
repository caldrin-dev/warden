//! A controller may spend an approval on the immutable operation once.
//! The upstream call itself is made by [`crate::upstream`].
use super::{
    Failure,
    intent::Action,
    limit,
    requests::{self, Entry},
};
use crate::audit::{AuditEvent, NativeCommitSigned};
use crate::upstream::{GithubNeed, Use, api, aws, git, github, nomad, sign, ssh};
use crate::{AppState, github_app::MintError, load::BodyReservation};
use axum::{
    body::{Body, Bytes},
    response::Response,
};
use http::header;
use serde_json::{Value, json};
use std::{io, time::Duration};
use tokio::sync::mpsc;
use tokio_stream::{StreamExt as _, wrappers::ReceiverStream};
use warden_broker_proto::{AgentName, DelegateName, Id};

pub(super) enum Reply {
    Data(Value),
    Git(Box<git::Stream>),
}

/// One consumed operation of a delegate.
#[derive(Clone, Copy)]
pub(crate) struct DelegateUse<'a> {
    pub(crate) state: &'a AppState,
    pub(crate) delegate: &'a DelegateName,
    pub(crate) entry: &'a Entry,
}

impl DelegateUse<'_> {
    pub(crate) async fn before_send(&self) -> Result<(), Failure> {
        self.entry.verify(self.state, self.delegate).await?;
        self.live().await
    }

    pub(crate) async fn live(&self) -> Result<(), Failure> {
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

    /// These identifiers label only the broker-held certificate. The normal
    /// agent and grant tables are never consulted.
    pub(crate) fn certificate_id(&self) -> Result<(AgentName, Id), Failure> {
        let name_hash = requests::digest(self.delegate.as_str().as_bytes());
        let agent = AgentName::try_from(format!("ctl-{}", &name_hash[..24]))
            .map_err(|_| Failure::Invalid)?;
        let id =
            Id::try_from(self.entry.intent.nonce.replace('-', "")).map_err(|_| Failure::Invalid)?;
        Ok((agent, id))
    }

    pub(crate) async fn github(&self) -> Result<GithubNeed, Failure> {
        let intent = &self.entry.intent;
        let (revision, id) = limit::authorized(self.state, self.delegate, intent).await?;
        let repository_id = id.ok_or(Failure::Denied)?;
        let (app, rights) = limit::app_for(self.state, intent).await?;
        if revision != self.entry.revision {
            return Err(Failure::Denied);
        }
        Ok(GithubNeed {
            repository_id,
            app,
            rights,
        })
    }

    pub(crate) fn mint_failed(&self, error: &MintError) {
        tracing::warn!(delegate = %self.delegate, %error, "minting a GitHub token for a controller failed");
    }

    pub(crate) async fn writable(&self, branch: &str) -> Result<(), Failure> {
        limit::writable(
            self.state,
            self.delegate,
            &self.entry.intent,
            self.entry.revision,
            branch,
        )
        .await
    }

    /// The signature leaves only once it is on record.
    async fn commit(self, bytes: Bytes) -> Result<Value, Failure> {
        let signed = sign(&Use::Delegate(self), bytes).await?;
        self.state
            .audit
            .append(AuditEvent::NativeCommitSigned(NativeCommitSigned {
                delegate: self.delegate.clone(),
                nonce: self.entry.intent.nonce.clone(),
                payload_sha256: signed.payload_sha256,
                key_fingerprint: signed.key_fingerprint,
            }))
            .await?;
        Ok(
            json!({"signature":signed.signature,"commit":signed.commit,"public_key":signed.public_key}),
        )
    }
}

pub(super) async fn run(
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
        super::profile::Admission::Proxy => (
            Some(
                state
                    .requests
                    .proxy_calls()
                    .try_controller(delegate)
                    .map_err(|_| Failure::Busy)?,
            ),
            None,
        ),
        super::profile::Admission::Relay => {
            let config = crate::relay::RelayLimits::default();
            let slots = state.requests.relay_slots(
                state.config.relay.max_sessions,
                config.max_sessions_per_grant,
            );
            let launch = Id::try_from(entry.intent.generation.replace('-', ""))
                .map_err(|_| Failure::Invalid)?;
            (
                None,
                Some(slots.try_acquire(&launch).map_err(|_| Failure::Busy)?),
            )
        }
        super::profile::Admission::NoExtraSlot => (None, None),
    };
    requests::consume(state, delegate, entry).await?;
    let own = DelegateUse {
        state,
        delegate,
        entry,
    };
    let grant = Use::Delegate(own);
    let operation = async {
        let data = match &entry.intent.action {
            Action::Aws { request } => aws::execute(&own, request, &bytes).await,
            Action::Nomad { request, rights } => {
                nomad::execute(&own, request, rights, &bytes).await
            }
            Action::NomadApi {
                target,
                rights,
                method,
                path,
            } => nomad::api(&own, target, rights, method, path, &bytes).await,
            Action::Commit {} => own.commit(bytes).await,
            Action::Ssh { target, user } => ssh::execute(&grant, target, user, &bytes).await,
            Action::Api {
                secret,
                method,
                path,
            } => api(&grant, secret, method, path, &bytes).await,
            action @ Action::GithubRest { .. } => {
                let call = github::repository_call(&entry.intent.repository, action, &bytes)?;
                github::execute(&grant, call).await
            }
            Action::Github { .. } => github::execute(&grant, github::parse(&bytes)?).await,
            Action::Fetch {} => {
                let stream = git::open(&grant, bytes, git::Direction::Fetch).await?;
                return Ok(Reply::Git(Box::new(stream)));
            }
            Action::Push {} => {
                let stream = git::open(&grant, bytes, git::Direction::Push).await?;
                return Ok(Reply::Git(Box::new(stream)));
            }
        }?;
        Ok::<_, Failure>(Reply::Data(data))
    };
    let response = tokio::select! {
        biased;
        end=own.ended()=>return Err(end),
        result=operation=>result?,
    };
    own.before_send().await?;
    Ok(response)
}

/// A git result is relayed to the controller as it arrives.
impl git::Stream {
    pub(super) fn relay(
        self,
        state: AppState,
        name: DelegateName,
        entry: Entry,
        permit: BodyReservation,
    ) -> Response {
        let (sender, receiver) = mpsc::channel(2);
        let media = self.media.clone();
        let background = state.requests.background();
        let target = std::sync::Arc::new((state, name, entry));
        let delivery = target.clone();
        let expires = self.expires_at();
        // The HTTP receiver owns the transfer through sender.closed(). A
        // disconnect drops the upstream future but lets its audit finish.
        background.spawn(async move {
            let (state, name, entry) = target.as_ref();
            let own = DelegateUse {
                state,
                delegate: name,
                entry,
            };
            let grant = Use::Delegate(own);
            let result = tokio::select! {
                biased;
                end=own.ended()=>Err(end),
                ()=sender.closed()=>Err(Failure::Unavailable),
                r=self.pump(&grant,&sender)=>r,
            };
            drop(permit);
            if result.is_err() {
                let stopped = entry.intent.event(name, "stream_stopped");
                state.audit.append_late(stopped).await;
                return;
            }
            if state
                .audit
                .append(entry.intent.event(name, "stream_complete"))
                .await
                .is_ok()
            {
                tokio::select! {
                    _=own.ended()=>{},
                    _=sender.send(git::Frame::Complete)=>{},
                }
            }
        });
        // Only an audited completion frame permits EOF. A failed or canceled
        // producer closes the channel, even if the queue is full.
        let stream = ReceiverStream::new(receiver)
            .chain(tokio_stream::once(git::Frame::Interrupted))
            .then(move |frame| {
                let target = delivery.clone();
                async move {
                    let (state, delegate, entry) = target.as_ref();
                    let own = DelegateUse {
                        state,
                        delegate,
                        entry,
                    };
                    let error = || Some(Err(io::Error::other("stream stopped")));
                    if own.live().await.is_err() || state.clock.now() >= expires {
                        return error();
                    }
                    match frame {
                        git::Frame::Data(bytes) => Some(Ok(bytes)),
                        git::Frame::Interrupted => error(),
                        git::Frame::Complete => None,
                    }
                }
            })
            .map_while(std::convert::identity);
        let mut response = Response::new(Body::from_stream(stream));
        if let Ok(value) = header::HeaderValue::from_str(&media) {
            response.headers_mut().insert(header::CONTENT_TYPE, value);
        }
        response
    }
}
