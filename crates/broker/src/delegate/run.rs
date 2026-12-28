//! A controller may spend an approval on the immutable operation once.
//! The upstream call itself is made by [`crate::upstream`].
use super::{
    Failure,
    intent::Action,
    requests::{self, Entry},
};
use crate::upstream::{Use, api, aws, git, github, nomad, sign, ssh};
use crate::{AppState, load::BodyReservation};
use axum::{
    body::{Body, Bytes},
    response::Response,
};
use http::header;
use serde_json::Value;
use std::io;
use tokio::sync::mpsc;
use tokio_stream::{StreamExt as _, wrappers::ReceiverStream};
use warden_broker_proto::DelegateName;

pub(crate) enum Reply {
    Data(Value),
    Git(Box<git::Stream>),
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
            let launch =
                warden_broker_proto::Id::try_from(entry.intent.generation.replace('-', ""))
                    .map_err(|_| Failure::Invalid)?;
            (
                None,
                Some(slots.try_acquire(&launch).map_err(|_| Failure::Busy)?),
            )
        }
        super::profile::Admission::NoExtraSlot => (None, None),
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
        let expires = self.token.expires_at;
        // The HTTP receiver owns the transfer through sender.closed(). A
        // disconnect drops the upstream future but lets its audit finish.
        background.spawn(async move {
            let (state, name, entry) = target.as_ref();
            let grant = Use {
                state,
                delegate: name,
                entry,
            };
            let result = tokio::select! {
                biased;
                end=grant.ended()=>Err(end),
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
                    _=grant.ended()=>{},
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
                    let grant = Use {
                        state,
                        delegate,
                        entry,
                    };
                    let error = || Some(Err(io::Error::other("stream stopped")));
                    if grant.live().await.is_err() || state.clock.now() >= expires {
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
