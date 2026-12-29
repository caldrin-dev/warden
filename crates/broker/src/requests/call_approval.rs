//! The owner's approval of a call that a trusted app asks for.
//!
//! It gives exactly what the owner was shown, once: the operation that commits to every line of it.
//! All that let the app ask is read again in the transaction that approves: the launch, the role of
//! its app, what the project may ask for, and the GitHub App that would make the call.

use std::sync::Arc;

use sqlx::{PgConnection, Row as _};
use warden_broker_proto::launch::call::CallAccess;
use warden_broker_proto::{Access, CreateRequest, Id};

use super::call::is_used;
use super::launches::ended_events;
use super::operation::slot;
use super::transition::detached;
use super::{LinkHash, RequestError, Requests, WriteTx, commit_recorded, parse};
use crate::AppState;
use crate::api::launch::AppCall;
use crate::approver::Proof;
use crate::launcher::call::Bound;
use crate::launcher::enrolment;
use crate::launcher::lookups::in_time;
use crate::operation::{EndedBy, Ledger, Origin, approved_event, live_app_lease, principal};
use crate::policy::{GithubTokenPolicy, PolicyError};

/// What the owner is told of a call whose launch is not live.
pub(crate) const LAUNCH_OVER: &str = "the launch that asked for this call is over, or its app is \
                                      no launcher any more, so nothing was approved";

/// What the owner is told once the operator changed what the project may ask for.
pub(crate) const NOT_ENROLLED: &str = "what this project may ask for changed since the app asked \
                                       for this call, so nothing was approved";

/// What the owner is told once the GitHub App is another one, or is gone.
pub(crate) const OTHER_DESTINATION: &str = "the GitHub App that would make this call changed since \
                                            the app asked for it, so nothing was approved";

/// What the owner is told of a call that no approval can be stored for.
pub(crate) const NONCE_USED: &str = "another call has the nonce of this one and was approved, so \
                                     this one cannot be: the app has to ask again with a new nonce";

fn refused(why: &str) -> RequestError {
    RequestError::Rejected(why.to_owned())
}

/// The GitHub App that would make the call `access` now. Read before the write lock is taken, as
/// the backend can be slow.
async fn github_app(
    state: &AppState,
    access: &CallAccess,
) -> Result<GithubTokenPolicy, RequestError> {
    let reading = state.requests.backend.github_app(access.repository.owner());
    match in_time(reading).await {
        Ok(app) => Ok(app.policy()),
        Err(PolicyError::NoGithubApp) => Err(refused(OTHER_DESTINATION)),
        Err(e) => Err(e.into()),
    }
}

/// The revision of what lets the project ask for `held`, which its request stores as `access`, if
/// all that let the app ask still holds at `now` and `github` is the App that it was asked for.
///
/// # Errors
/// [`RequestError::Rejected`] if not, with what the owner is told; storage failures.
async fn standing(
    conn: &mut PgConnection,
    state: &AppState,
    (held, access): (&AppCall, &CallAccess),
    github: &GithubTokenPolicy,
    now: i64,
) -> Result<i64, RequestError> {
    let lease = live_app_lease(conn, &access.app, &access.generation, now).await?;
    if lease.is_none() {
        return Err(refused(LAUNCH_OVER));
    }
    let enrolment = enrolment::read(conn, &access.app, &access.project).await?;
    let row = enrolment
        .as_ref()
        .and_then(|enrolment| enrolment.covers(&access.repository, &access.action).ok())
        .ok_or_else(|| refused(NOT_ENROLLED))?;
    let (fresh, asked) = (
        Bound::new(state.github.base(), github, row, &access.action),
        held.op.scope(),
    );
    // It has the ID of the repository and the revision of the row, so one that was withdrawn and
    // given again is another.
    if fresh.authority != asked.authority {
        return Err(refused(NOT_ENROLLED));
    }
    if fresh.destination != asked.destination || fresh.output != asked.output {
        return Err(refused(OTHER_DESTINATION));
    }
    // Apps choose their nonces, and two can wait for the owner with the same one.
    if is_used(conn, &asked.nonce).await? {
        return Err(refused(NONCE_USED));
    }
    Ok(row.revision)
}

/// Mark the request `id` behind the link hashed as `hash` approved in `tx`, at `now`, if it is the
/// one of `held`. Returns what it stores of the call. History names the approver device `device`,
/// if one approved it.
///
/// # Errors
/// [`RequestError::AlreadyDecided`] if it does not wait any more, and [`RequestError::Corrupt`] if
/// it is for another call.
async fn approve_row(
    tx: &mut WriteTx,
    (id, hash): (&Id, &str),
    held: &AppCall,
    device: Option<&Id>,
    now: i64,
) -> Result<CallAccess, RequestError> {
    let row = sqlx::query(
        "UPDATE requests SET status = 'approved', decided_at = $1, approver_device_id = $4
         WHERE id = $2 AND approval_token_hash = $3 AND status = 'pending' AND expires_at > $1
         RETURNING launcher_app, dedupe_key, call_nonce, body",
    )
    .bind(now)
    .bind(id.as_str())
    .bind(hash)
    .bind(device.map(Id::as_str))
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(RequestError::AlreadyDecided)?;
    let request: CreateRequest = serde_json::from_str(row.try_get("body")?)?;
    let Access::Call(access) = request.access else {
        return Err(RequestError::Internal("a request for another kind"));
    };
    let scope = held.op.scope();
    let slot = slot(&principal(&scope.principal), &scope.operation);
    // The digest in the operation covers all of `access` and all that was shown. The columns are
    // what finds the request again, for its app and for the ledger.
    let is_its_own = held.is_stored_as(&access)
        && row.try_get::<Option<&str>, _>("launcher_app")? == Some(access.app.as_str())
        && row.try_get::<&str, _>("dedupe_key")? == slot
        && row.try_get::<Option<&str>, _>("call_nonce")? == Some(scope.nonce.as_str());
    if is_its_own {
        Ok(*access)
    } else {
        Err(RequestError::Corrupt(
            "a request does not match its call".to_owned(),
        ))
    }
}

/// Cancel in `tx`, at `now`, the calls of other apps that wait by `nonce`, which a call that was
/// approved in `tx` has: the ledger takes no second one. Returns them. One whose time is over is left
/// to expire.
async fn end_overtaken(tx: &mut WriteTx, nonce: &Id, now: i64) -> Result<Vec<Id>, RequestError> {
    let rows = sqlx::query(
        "UPDATE requests SET status = 'cancelled', ended_by = $1, decided_at = $2
         WHERE status = 'pending' AND call_nonce = $3 AND expires_at > $2 RETURNING id",
    )
    .bind(EndedBy::NonceUsed.as_str())
    .bind(now)
    .bind(nonce.as_str())
    .fetch_all(&mut **tx)
    .await?;
    // Nobody waits for a request whose id is damaged.
    Ok(rows
        .iter()
        .filter_map(|row| parse(row, "id").ok())
        .collect())
}

impl Requests {
    /// Refuse the call `held`, which its request stores as `access`, if it could not be approved
    /// now. [`Self::approve_call`] asks the same again.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] with what the owner is told; failures of the backend and of
    /// storage.
    pub(crate) async fn check_call(
        &self,
        state: &AppState,
        held: &AppCall,
        access: &CallAccess,
    ) -> Result<(), RequestError> {
        let github = github_app(state, access).await?;
        let mut conn = self.pool.acquire().await?;
        let now = self.clock.now();
        standing(&mut conn, state, (held, access), &github, now).await?;
        Ok(())
    }

    /// Approve the pending request `id` behind `link` for `held`, the call that the owner was
    /// shown and which the request stores as `access`: the request, its row in the ledger and the
    /// audit entry are one commit, made only if whoever gave `proof` is still enrolled. No rule
    /// gives one, so none reaches it. That an approver device decided about this request, and
    /// showed all of the call, is for the caller to check.
    ///
    /// The same commit cancels the calls of other apps that wait by the nonce of this one.
    ///
    /// The broker does not hold the call after that: whoever sends it hands over its bytes, and the
    /// ledger has what they must be.
    ///
    /// # Errors
    /// Those of [`Requests::mark_approved`]; [`RequestError::Rejected`] if what let the app ask
    /// does not hold any more. Nothing changes then.
    pub(crate) async fn approve_call(
        &self,
        state: &AppState,
        (link, id): (&LinkHash, &Id),
        held: Arc<AppCall>,
        access: &CallAccess,
        proof: Proof,
    ) -> Result<(), RequestError> {
        let (this, state) = (self.clone(), state.clone());
        let (link, id) = (link.clone(), id.clone());
        let github = github_app(&state, access).await?;
        detached(&self.background, async move {
            let _change = this.recorded_change.lock().await;
            let (mut tx, enrolled, mut events) = proof
                .begin_recorded((&this.audit, &this.pool), &*this.clock, |approver| {
                    vec![approved_event(&held.op, &id, approver)]
                })
                .await?;
            // Read after the wait for the write lock: every end of a launch, of a role and of an
            // enrolment takes it, so what holds now holds until the commit.
            let now = this.clock.now();
            let (hash, device) = (link.as_str(), enrolled.approver().device_id());
            let access = approve_row(&mut tx, (&id, hash), &held, device, now).await?;
            let revision = standing(&mut tx, &state, (&held, &access), &github, now).await?;
            let origin = Origin::Call {
                request: &id,
                revision,
            };
            Ledger::new(&state)
                .approve_call_in(&mut tx, &held.op, origin, enrolled.approver())
                .await?;
            let overtaken = end_overtaken(&mut tx, &held.op.scope().nonce, now).await?;
            events.extend(ended_events(&overtaken, EndedBy::NonceUsed.as_str()));
            commit_recorded(&this.audit, tx, events).await?;
            for ended in overtaken.iter().chain([&id]) {
                this.publish_ended(ended);
            }
            Ok(())
        })
        .await
    }
}
