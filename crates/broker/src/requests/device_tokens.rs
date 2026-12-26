//! Broker-local, volatile reuse of already audited device mints.

use std::collections::VecDeque;
use std::sync::Arc;

use axum::http::StatusCode;
use tokio::sync::{Mutex, broadcast};
use warden_broker_proto::github_permissions::PermissionSet;
use warden_broker_proto::github_token::GrantRepository;
use warden_broker_proto::{AgentName, Id};

use super::Clock;
use crate::github_app::Minted;

const MAX_ENTRIES: usize = 256;
const MAX_PENDING: usize = 32;
const MAX_WAITERS: usize = 32;
const MIN_REMAINING: i64 = 300;

/// Whom a mint is for and what it gives. Tokens and refusals are only ever shared
/// between calls for which all of it is the same.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Scope {
    pub agent: AgentName,
    pub identity: String,
    pub grant: Id,
    pub destination: String,
    pub repository: GrantRepository,
    pub permissions: PermissionSet,
    /// Whether the call named no permissions. Such a token can have less than
    /// `permissions`, once the App lost some, where a call that names them all is refused.
    pub names_nothing: bool,
}

/// What an agent was told when its mint was refused. Holds nothing the agent's own
/// answer did not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub status: StatusCode,
    pub message: String,
}

/// How a mint ended.
type Outcome = Result<Arc<Minted>, Refusal>;

pub(crate) struct Reservation {
    scope: Scope,
    sender: broadcast::Sender<Outcome>,
}

pub(crate) enum Lookup {
    /// A token already minted for this scope.
    Hit(Arc<Minted>),
    /// None: the caller mints, and says how that ended with [`Cache::settle`].
    Miss(Box<Reservation>),
    /// The mint this call waited for was refused.
    Refused(Refusal),
    /// Another mint is in the way of a refresh, or too many calls wait already.
    Busy,
}

#[derive(Default)]
struct Entries {
    ready: VecDeque<(Scope, Arc<Minted>)>,
    pending: Vec<(Scope, broadcast::WeakSender<Outcome>)>,
}

impl Entries {
    /// The token held for `scope`, if it is still good for long enough.
    fn usable(&mut self, scope: &Scope, now: i64) -> Option<Arc<Minted>> {
        let index = self.ready.iter().position(|(key, _)| key == scope)?;
        let (key, token) = self.ready.remove(index)?;
        if !reusable(&token, now) {
            return None;
        }
        self.ready.push_back((key, token.clone()));
        Some(token)
    }
}

#[derive(Default)]
pub(crate) struct Cache(Mutex<Entries>);

impl Cache {
    /// Only the caller holding the reservation can mint. The others for `scope` wait
    /// and share how it ended, without starting another mint. If it exits without
    /// saying, one of them takes its place.
    pub(crate) async fn lookup(&self, scope: Scope, clock: &dyn Clock, refresh: bool) -> Lookup {
        loop {
            let mut receiver = {
                let mut entries = self.0.lock().await;
                entries.pending.retain(|(_, weak)| weak.strong_count() > 0);
                let minting = entries
                    .pending
                    .iter()
                    .find(|(key, _)| key == &scope)
                    .and_then(|(_, weak)| weak.upgrade());
                let Some(sender) = minting else {
                    if !refresh && let Some(token) = entries.usable(&scope, clock.now()) {
                        return Lookup::Hit(token);
                    }
                    if entries.pending.len() >= MAX_PENDING {
                        return Lookup::Busy;
                    }
                    let sender = broadcast::Sender::new(1);
                    entries.pending.push((scope.clone(), sender.downgrade()));
                    return Lookup::Miss(Box::new(Reservation { scope, sender }));
                };
                if refresh || sender.receiver_count() >= MAX_WAITERS {
                    return Lookup::Busy;
                }
                sender.subscribe()
            };
            match receiver.recv().await {
                Ok(Ok(token)) => return Lookup::Hit(token),
                // A refresh that was refused leaves the token already held as it was.
                Ok(Err(refusal)) => {
                    let held = self.0.lock().await.usable(&scope, clock.now());
                    return held.map_or(Lookup::Refused(refusal), Lookup::Hit);
                }
                Err(_) => {}
            }
        }
    }

    /// Say how the mint of `reservation` ended: with a token only after audit and
    /// authorization succeed. A refusal is not kept, and cannot evict a usable token
    /// even when the cache is full.
    pub(crate) async fn settle(&self, reservation: Reservation, outcome: Outcome) {
        let mut entries = self.0.lock().await;
        entries.pending.retain(|(key, _)| key != &reservation.scope);
        if let Ok(token) = &outcome {
            entries.ready.retain(|(key, _)| key != &reservation.scope);
            if entries.ready.len() == MAX_ENTRIES {
                entries.ready.pop_front();
            }
            entries.ready.push_back((reservation.scope, token.clone()));
        }
        // No receiver is normal when no one else asked during the mint.
        let _ = reservation.sender.send(outcome);
    }

    /// How many callers wait for a mint in progress.
    #[cfg(any(test, feature = "testkit"))]
    pub(crate) async fn waiting(&self) -> usize {
        let entries = self.0.lock().await;
        let senders = entries
            .pending
            .iter()
            .filter_map(|(_, weak)| weak.upgrade());
        senders.map(|sender| sender.receiver_count()).sum()
    }

    pub(crate) async fn sweep(&self, now: i64) {
        let mut entries = self.0.lock().await;
        entries.ready.retain(|(_, token)| reusable(token, now));
        entries.pending.retain(|(_, weak)| weak.strong_count() > 0);
    }
}

pub(crate) fn reusable(token: &Minted, now: i64) -> bool {
    token.token.expires_at.saturating_sub(now) >= MIN_REMAINING
}

#[cfg(test)]
mod tests;
