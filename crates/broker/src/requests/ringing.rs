//! Who rings for a call of a trusted app that waits (`docs/approver-devices.md`). While an approval
//! screen of the app reads the stream of its asks, the broker gives it [`ACK_WITHIN_SECS`] to say that
//! it has an ask, and rings only if it does not. Without one it rings at once. A screen that says
//! nothing, or that is told nothing as the ask cannot be shown, never stops the ring.

use warden_broker_proto::approver::asks::AckedEvent;
use warden_broker_proto::{AppName, AppRole, Id};

use crate::api::launch::AppCall;
#[cfg(doc)]
use crate::approver::asks::ACK_WITHIN_SECS;
use crate::approver::asks::{self, NotAcked};
use crate::audit::{AskAcknowledged, AuditEvent};
use crate::identity::is_held;

use super::transition::detached;
use super::{RequestError, Requests};

impl Requests {
    /// Whether an approval screen of `app` reads its asks now. A stream that is open counts only while
    /// the app has the role, as one ends only some seconds after the role does.
    ///
    /// # Errors
    /// Storage failures.
    pub(super) async fn has_screen(&self, app: &Id) -> Result<bool, RequestError> {
        let Some(now) = self.clock.usable_now() else {
            return Ok(false);
        };
        if !self.ask_streams.is_open(app) {
            return Ok(false);
        }
        Ok(is_held(&self.pool, app, AppRole::ApprovalScreen, now).await?)
    }

    /// Ring for every ask that is due at the clock's time and not acknowledged, and return for how
    /// many. By a clock that cannot be used nobody can tell what is due, so all of them are. The sweep
    /// calls it each time it runs.
    ///
    /// # Errors
    /// Storage failures.
    pub async fn ring_unacknowledged(&self) -> Result<usize, RequestError> {
        let usable = self.clock.usable_now();
        let now = usable.unwrap_or_else(|| self.clock.now());
        // Each is claimed before it rings, so that it rings once.
        let due = asks::claim_due(&self.pool, now, usable.is_none()).await?;
        let mut rung = 0;
        for request in due {
            let held = self.reviews.app_call(&request);
            if let Some(bell) = held.as_deref().and_then(AppCall::bell) {
                self.spawn_notify(vec![request], bell.clone());
                rung += 1;
            } else {
                // One that is not held cannot be approved, and is about to end.
                tracing::warn!(%request, "an ask that is not held is not rung for");
            }
        }
        Ok(rung)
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
