//! What became of a call that a trusted app asked for. The app names the call by its operation, and
//! its launch by the credential.
//!
//! Every query here goes by the ID of the app and the generation of the launch. So a call of another
//! app, of another launch or of an agent is not found, like one that never was.

use std::time::Duration;

use sqlx::Row as _;
use warden_broker_proto::launch;
use warden_broker_proto::launch::call::CallStatus;
use warden_broker_proto::operation::Principal;
use warden_broker_proto::{Ended, Id};

use super::grants::access_field;
use super::operation::{slot, status_unless_approved};
use super::revocation::{commit_ending, end_access};
use super::transition::detached;
use super::{ActingApp, MAX_PENDING_SECS, RequestError, Requests, Scope, begin, over_by, parse};
use crate::audit::{AuditEvent, Log};
use crate::operation::{EndedBy, principal, status_of_request, stop_unsent_call};

/// The request for the operation in slot `$3`, by the launch `$2` of the app `$1`. No call is older
/// than its launch, which keeps the lookup short. `$4` allows for a clock set back.
const CALL: &str = concat!(
    "SELECT r.id, r.status, r.expires_at, o.live_until \
     FROM requests r LEFT JOIN proxy_operations o ON o.request_id = r.id \
     WHERE r.launcher_app = $1 AND r.dedupe_key = $3 \
       AND r.created_at > (SELECT started FROM proxy_launches \
                           WHERE principal = 'launcher:' || $1 AND generation = $2) - $4 AND ",
    access_field!("r.body", "generation"),
    " = $2"
);

/// A call as its app names it. That there is one, only the database says.
pub(crate) struct NamedCall {
    pub(crate) app: Id,
    /// Of the launch whose credential was shown.
    pub(crate) generation: Id,
    pub(crate) operation: Id,
}

impl NamedCall {
    /// How the ledger and the column `agent` name its app.
    fn asker(&self) -> String {
        principal(&Principal::Launcher(self.app.clone()))
    }
}

/// The row of a call.
struct Found {
    request: Id,
    status: String,
    expires_at: i64,
    /// Until when it may be sent, if it was approved.
    live_until: Option<i64>,
}

impl Requests {
    /// The request of `call`.
    ///
    /// # Errors
    /// [`RequestError::NotFound`] if its launch asked for no such call; storage failures.
    pub(crate) async fn request_of_call(&self, call: &NamedCall) -> Result<Id, RequestError> {
        Ok(self.find_call(call).await?.request)
    }

    async fn find_call(&self, call: &NamedCall) -> Result<Found, RequestError> {
        let row = sqlx::query(CALL)
            .bind(call.app.as_str())
            .bind(call.generation.as_str())
            .bind(slot(&call.asker(), &call.operation))
            .bind(i64::from(MAX_PENDING_SECS))
            .fetch_optional(&self.pool)
            .await?
            .ok_or(RequestError::NotFound)?;
        Ok(Found {
            request: parse(&row, "id")?,
            status: row.try_get("status")?,
            expires_at: row.try_get("expires_at")?,
            live_until: row.try_get("live_until")?,
        })
    }

    /// Where `call` stands: at once if it does not wait for the owner, else after a change or after
    /// `wait`, at most 30 s. Asking counts as listening, also without a wait: see
    /// [`Self::listen`].
    ///
    /// # Errors
    /// Those of [`Self::request_of_call`].
    pub(crate) async fn call_status(
        &self,
        call: &NamedCall,
        wait: Duration,
    ) -> Result<CallStatus, RequestError> {
        let mut found = self.find_call(call).await?;
        if found.status == "pending" {
            if wait.is_zero() {
                drop(self.listen(&found.request).await);
            } else {
                self.status_of(&call.asker(), &found.request, wait).await?;
            }
            found = self.find_call(call).await?;
        }
        if found.status == "pending" && found.expires_at <= self.clock.now() {
            let request = Scope::Request(found.request);
            self.expire_due(request).await?;
            found = self.find_call(call).await?;
        }
        self.told_app(call, found).await
    }

    /// Withdraw `call`, which `app` names, if it waits for the owner, or if it was approved and not
    /// sent. Does nothing to one that was denied, sent or ended.
    ///
    /// # Errors
    /// Those of [`Self::request_of_call`].
    pub(crate) async fn withdraw_call(
        &self,
        call: &NamedCall,
        app: ActingApp,
    ) -> Result<(), RequestError> {
        let found = self.find_call(call).await?;
        if !matches!(found.status.as_str(), "pending" | "approved") {
            return Ok(());
        }
        let (this, launch) = (self.clone(), call.generation.clone());
        detached(&self.background, async move {
            let change = |log| this.withdraw_call_once(log, (&app, &launch), &found.request);
            end_access(&this.audit, change).await
        })
        .await
    }

    /// The owner can approve the call until the transaction has the write lock, so it ends either.
    async fn withdraw_call_once(
        &self,
        log: Log,
        (app, launch): (&ActingApp, &Id),
        request: &Id,
    ) -> Result<(), RequestError> {
        let now = self.clock.now();
        let mut tx = begin(&self.pool).await?;
        let cancelled = sqlx::query(
            "UPDATE requests SET status = 'cancelled', ended_by = $1, decided_at = $2 \
             WHERE id = $3 AND launcher_app = $4 AND status = 'pending' AND expires_at > $5",
        )
        .bind(EndedBy::Agent.as_str())
        .bind(now)
        .bind(request.as_str())
        .bind(app.id.as_str())
        .bind(over_by(now))
        .execute(&mut *tx)
        .await?;
        let event = if cancelled.rows_affected() == 1 {
            AuditEvent::RequestCancelled {
                id: request.clone(),
                agent: app.name.signer(),
                app_id: Some(app.id.clone()),
            }
        } else {
            let of = (&Principal::Launcher(app.id.clone()), launch);
            let Some(stopped) = stop_unsent_call(&mut tx, request, of, now).await? else {
                return Ok(());
            };
            stopped
        };
        let entries = commit_ending(&log, tx, vec![event], now).await?;
        self.settle_entries(&entries).await;
        self.publish_ended(request);
        Ok(())
    }

    /// What the app of `call` is told of it, whose row is `found`.
    async fn told_app(&self, call: &NamedCall, found: Found) -> Result<CallStatus, RequestError> {
        let corrupt = |why: &str| RequestError::Corrupt(why.to_owned());
        let status = if found.status == "approved" {
            let status = status_of_request(&self.pool, &*self.clock, &found.request).await?;
            status
                .ok_or_else(|| corrupt("an approved call has no record"))?
                .into()
        } else {
            status_unless_approved(&found.status)
                .ok_or_else(|| corrupt("unknown state of a request"))?
        };
        let ended = self.ending_told_app(&call.app, &found.request).await?;
        // An app that withdrew its call is told so, whether the owner had answered or not.
        let withdrew = |ended: &Ended| ended.by == EndedBy::Agent.as_str();
        let status = if status == launch::Status::Revoked && ended.as_ref().is_some_and(withdrew) {
            launch::Status::Cancelled
        } else {
            status
        };
        Ok(CallStatus {
            status,
            request: found.request,
            rule: None,
            ended,
            use_before: found
                .live_until
                .filter(|_| status == launch::Status::Approved),
        })
    }
}
