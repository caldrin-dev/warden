//! Broker-only experiment. A trusted listener would attach the channel to
//! requests from a private connection. Tests supply that transport boundary
//! in process. No session identifier or header from the caller grants access.

use std::future::Future;
use std::sync::{Arc, OnceLock};

use tokio::sync::watch;
use warden_broker_proto::{AgentName, Id, ProxyRequest};

use crate::proxy::CallEnd;

struct Read {
    agent: AgentName,
    grant: Id,
    url: String,
}

#[derive(Clone)]
pub(crate) struct Channel {
    read: Arc<Read>,
    // The launcher owns the sole sender. Closing it retires this session
    // and all its in-flight requests, including clones on old connections.
    lifetime: watch::Receiver<()>,
}

#[derive(Clone, Default)]
pub(crate) struct Sessions {
    // Shared across every router built from this broker. No policy means
    // the experiment is disabled for that broker.
    managed: Arc<OnceLock<Arc<Read>>>,
    channel: Option<Channel>,
}

impl Sessions {
    pub(crate) fn bind(&mut self, channel: Option<Channel>) {
        self.channel = channel;
    }

    pub(crate) fn allows(&self, agent: &AgentName, grant: &Id, request: &ProxyRequest) -> bool {
        let Some(read) = self.managed.get().filter(|read| read.agent == *agent) else {
            return self.channel.is_none();
        };
        self.channel.as_ref().is_some_and(|channel| {
            Arc::ptr_eq(&channel.read, read)
                && channel.lifetime.has_changed().is_ok()
                && read.grant == *grant
                && request.method == "GET"
                && request.url == read.url
                && request.headers.is_empty()
                && request.body_b64.is_none()
        })
    }

    pub(crate) async fn until_end(&self, grant_end: impl Future<Output = CallEnd>) -> CallEnd {
        let Some(channel) = &self.channel else {
            return grant_end.await;
        };
        let mut lifetime = channel.lifetime.clone();
        tokio::select! {
            _ = lifetime.changed() => CallEnd::Revoked,
            end = grant_end => end,
        }
    }
}

impl Read {
    fn open(self: &Arc<Self>) -> (watch::Sender<()>, Channel) {
        let (owner, lifetime) = watch::channel(());
        (
            owner,
            Channel {
                read: self.clone(),
                lifetime,
            },
        )
    }
}

mod tests;
