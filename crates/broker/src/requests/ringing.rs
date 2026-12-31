//! Who rings for a call of a trusted app that waits (`docs/approver-devices.md`). While an approval
//! screen of the app reads the stream of its asks, the broker gives it [`ACK_WITHIN_SECS`] to say that
//! it has an ask, and rings only if it does not, or once the app is no approval screen any more. Without
//! one it rings at once, and also for an ask that is over soon. A screen that says nothing never stops
//! the ring. The broker takes the word of one that says it has an ask, whether or not the stream sent it.

use warden_broker_proto::approver::asks::AckedEvent;
use warden_broker_proto::{AppName, AppRole, Id};

#[cfg(doc)]
use crate::approver::asks::ACK_WITHIN_SECS;
use crate::approver::asks::{self, DEFERS_FROM_SECS, NotAcked};
use crate::audit::{AskAcknowledged, AuditEvent};
use crate::identity::is_held;

use super::transition::detached;
use super::{RequestError, Requests};

impl Requests {
    /// Whether the ring for an ask of `app` that waits until `waits_until` is left to an approval screen
    /// first: one reads the asks of the app now, and a ring after that still leaves the owner time to
    /// answer. A stream that is open counts only while the app has the role, as one ends only some
    /// seconds after the role does.
    ///
    /// # Errors
    /// Storage failures.
    pub(super) async fn is_screened(
        &self,
        app: &Id,
        waits_until: i64,
    ) -> Result<bool, RequestError> {
        let Some(now) = self.clock.usable_now() else {
            return Ok(false);
        };
        let is_over_soon = waits_until.saturating_sub(now) < DEFERS_FROM_SECS;
        if is_over_soon || !self.ask_streams.is_open(app) {
            return Ok(false);
        }
        Ok(is_held(&self.pool, app, AppRole::ApprovalScreen, now).await?)
    }

    /// Ring for every ask that is due at the clock's time and that no approval screen shows: nobody
    /// acknowledged it, or its app lost the role since. Returns for how many. By a clock that cannot be
    /// used nobody can tell what is due or who has the role, and each stream ends, so it rings for all
    /// that wait. The sweep calls it each time it runs.
    ///
    /// # Errors
    /// Storage failures. What did not ring by then rings the next time.
    pub async fn ring_unacknowledged(&self) -> Result<usize, RequestError> {
        let usable = self.clock.usable_now();
        let now = usable.unwrap_or_else(|| self.clock.now());
        let due = asks::due(&self.pool, now, usable.is_none()).await?;
        let mut count = 0;
        let mut rung = Vec::with_capacity(due.len());
        for request in due {
            let Some(held) = self.reviews.app_call(&request) else {
                // It cannot be approved, and is about to end.
                tracing::warn!(%request, "an ask that is not held is not rung for");
                continue;
            };
            // Its bell is what makes it ring once. The row is written only after that, so that a
            // failure there loses no ring: without a bell this only writes the row again.
            if let Some(bell) = held.take_bell() {
                self.spawn_notify(vec![request.clone()], bell);
                count += 1;
            }
            rung.push(request);
        }
        if !rung.is_empty() {
            asks::mark_rung(&self.pool, &rung, now).await?;
        }
        Ok(count)
    }

    /// Store that the approval screen of `app` has the `event` of its ask `request`, and record it if
    /// that is why the owner is not rung. It approves and denies nothing.
    ///
    /// # Errors
    /// Storage failures.
    pub(crate) async fn acknowledge_ask(
        &self,
        (app, name): (Id, AppName),
        request: Id,
        event: AckedEvent,
    ) -> Result<Result<(), NotAcked>, RequestError> {
        let (pool, audit, now) = (self.pool.clone(), self.audit.clone(), self.clock.now());
        // Detached, so that a caller that leaves does not lose the entry.
        detached(&self.background, async move {
            let silences = match asks::acknowledge(&pool, (&app, &request), event, now).await? {
                Ok(silences) => silences,
                Err(refused) => return Ok(Err(refused)),
            };
            if silences {
                let entry = AskAcknowledged {
                    id: request,
                    app: name,
                };
                audit.append_late(AuditEvent::AskAcknowledged(entry)).await;
            }
            Ok(Ok(()))
        })
        .await
    }
}
