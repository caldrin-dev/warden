//! Broker-local, volatile reuse of already audited device mints.

use std::collections::VecDeque;
use std::sync::Arc;

use tokio::sync::{Mutex, broadcast};
use warden_broker_proto::github_permissions::PermissionSet;
use warden_broker_proto::github_token::GrantRepository;
use warden_broker_proto::{AgentName, Id};

use crate::github_app::Minted;

const MAX_ENTRIES: usize = 256;
const MAX_PENDING: usize = 32;
const MAX_WAITERS: usize = 32;
const MIN_REMAINING: i64 = 300;

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Scope {
    pub agent: AgentName,
    pub identity: String,
    pub grant: Id,
    pub destination: String,
    pub repository: GrantRepository,
    pub default: bool,
    pub permissions: PermissionSet,
}

pub(crate) struct Reservation {
    scope: Scope,
    sender: broadcast::Sender<Arc<Minted>>,
}

pub(crate) enum Lookup {
    Hit(Arc<Minted>),
    Miss(Box<Reservation>),
}

#[derive(Default)]
struct Entries {
    ready: VecDeque<(Scope, Arc<Minted>)>,
    pending: Vec<(Scope, broadcast::WeakSender<Arc<Minted>>)>,
}

#[derive(Default)]
pub(crate) struct Cache(Mutex<Entries>);

impl Cache {
    /// Only the caller holding the reservation can mint. If it fails or exits,
    /// dropping the sole sender wakes waiters without starting another mint.
    pub async fn lookup(&self, scope: Scope, now: i64, refresh: bool) -> Option<Lookup> {
        let mut entries = self.0.lock().await;
        entries.pending.retain(|(_, weak)| weak.strong_count() > 0);
        if let Some(sender) = entries
            .pending
            .iter()
            .find(|(key, _)| key == &scope)
            .and_then(|(_, weak)| weak.upgrade())
        {
            if refresh || sender.receiver_count() >= MAX_WAITERS {
                return None;
            }
            let mut receiver = sender.subscribe();
            drop(sender);
            drop(entries);
            return receiver.recv().await.ok().map(Lookup::Hit);
        }
        if !refresh && let Some(index) = entries.ready.iter().position(|(key, _)| key == &scope) {
            let (_, token) = entries.ready.remove(index)?;
            if reusable(&token, now) {
                entries.ready.push_back((scope, token.clone()));
                return Some(Lookup::Hit(token));
            }
        }
        if entries.pending.len() >= MAX_PENDING {
            return None;
        }
        let sender = broadcast::Sender::new(1);
        entries.pending.push((scope.clone(), sender.downgrade()));
        Some(Lookup::Miss(Box::new(Reservation { scope, sender })))
    }

    /// Publish only after audit and authorization succeed. A failure cannot
    /// evict a usable token even when the cache is full.
    pub async fn publish(&self, reservation: Reservation, token: Arc<Minted>) {
        let mut entries = self.0.lock().await;
        entries.pending.retain(|(key, _)| key != &reservation.scope);
        entries.ready.retain(|(key, _)| key != &reservation.scope);
        if entries.ready.len() == MAX_ENTRIES {
            entries.ready.pop_front();
        }
        entries.ready.push_back((reservation.scope, token.clone()));
        // No receiver is normal when no one else asked during the mint.
        let _ = reservation.sender.send(token);
    }

    pub async fn sweep(&self, now: i64) {
        let mut entries = self.0.lock().await;
        entries.ready.retain(|(_, token)| reusable(token, now));
        entries.pending.retain(|(_, weak)| weak.strong_count() > 0);
    }
}

pub(crate) fn reusable(token: &Minted, now: i64) -> bool {
    token.token.expires_at.saturating_sub(now) >= MIN_REMAINING
}
