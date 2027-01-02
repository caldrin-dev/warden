//! Waiting for the owner's decisions on the requests of a set.
//!
//! Whoever waits for one request of a set keeps all of it, and an agent may have only so many
//! waits at once. So the set takes one wait, for the first request without a decision, and the
//! others are asked about now and then: the owner can decide one of them alone.

use std::time::{Duration, Instant};

use futures_util::stream::{self, Stream};
use warden_broker_proto::{Id, StatusAnswer};

use super::Asking;
use crate::client::MAX_WAIT_SECS;
use crate::request::wait::{GaveUp, wait_for_decision};
use crate::request::{first_retry_delay, terminal_exit_code};

/// How often the requests that no wait is for are asked about.
const LOOK_EVERY: Duration = Duration::from_secs(5);

/// A request whose decision is waited for.
pub(super) struct Wait {
    /// Its place among the members.
    pub member: usize,
    pub id: Id,
    /// Whether this command's request created the grant, if there will be one.
    pub created_here: bool,
    pub deadline: Instant,
}

/// The end of a wait.
pub(super) type Decided<'w> = (&'w Wait, Result<StatusAnswer, GaveUp>);

impl Asking<'_> {
    /// Wait for the decision on one request.
    pub(super) async fn decision<'w>(&self, wait: &'w Wait) -> Decided<'w> {
        let poll = || self.client.status(&wait.id, MAX_WAIT_SECS);
        let decision = wait_for_decision(poll, wait.deadline, first_retry_delay()).await;
        (wait, decision)
    }

    /// The decision on each of `waits`, which are for requests of one set, as it is made.
    pub(super) fn decisions_of_set<'w>(
        &self,
        waits: &'w [Wait],
    ) -> impl Stream<Item = Decided<'w>> {
        let undecided: Vec<&Wait> = waits.iter().collect();
        stream::unfold(undecided, async |mut undecided| {
            let (first, others) = undecided.split_first()?;
            let (at, decision) = tokio::select! {
                (_, decision) = self.decision(first) => (0, decision),
                (at, answer) = self.look_at(others) => (at + 1, Ok(answer)),
            };
            let decided = (undecided.remove(at), decision);
            Some((decided, undecided))
        })
    }

    /// Ask about `waits` every [`LOOK_EVERY`] until one has a decision, and return its place
    /// among them. A failure is left to the wait beside this, which reports it.
    async fn look_at(&self, waits: &[&Wait]) -> (usize, StatusAnswer) {
        loop {
            tokio::time::sleep(LOOK_EVERY).await;
            for (at, wait) in waits.iter().enumerate() {
                if let Ok(answer) = self.client.status(&wait.id, 0).await
                    && terminal_exit_code(&answer.status).is_some()
                {
                    return (at, answer);
                }
            }
        }
    }
}
