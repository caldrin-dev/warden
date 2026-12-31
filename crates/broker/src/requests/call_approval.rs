//! The owner's approval of a call that a trusted app asks for.
//!
//! It gives exactly what the owner was shown, once: the operation that commits to every line of it.
//! All that let the app ask is read again in the transaction that approves: the launch, the role of
//! its app, what the project may ask for, and the GitHub App that would make the call.

use std::sync::Arc;

use sqlx::{PgConnection, Row as _};
use warden_broker_proto::launch::call::{CallAccess, CallAction};
use warden_broker_proto::operation::{Digest, Operation};
use warden_broker_proto::{Access, CreateRequest, Id};

use super::automatic::{PreparedRules, REVIEWED_RULE_CHANGED, RulePlan, StoppedRules};
use super::call::is_used;
use super::launches::Cancelled;
use super::operation::slot;
use super::passes::{keep_pass_kind, stop_left_approval};
use super::transition::detached;
use super::{LinkHash, RequestError, Requests, WriteTx, commit_recorded};
use crate::AppState;
use crate::api::launch::AppCall;
use crate::approver::Proof;
use crate::launcher::call::Bound;
use crate::launcher::call::destination::{NoDestination, Sent, destination_to_ask};
use crate::launcher::enrolment;
use crate::launcher::words::LEFT_SINCE;
use crate::operation::{EndedBy, Ledger, Origin, approved_event, live_app_lease, principal};

/// What the owner is told of a call whose launch is not live.
pub(crate) const LAUNCH_OVER: &str = "the launch that asked for this call is over, or its app is \
                                      no launcher any more, so nothing was approved";

/// What the owner is told once the operator changed what the project may ask for.
pub(crate) const NOT_ENROLLED: &str = "what this project may ask for changed since the app asked \
                                       for this call, so nothing was approved";

/// What the owner is told once the GitHub App or the service is another one, or is gone.
const fn other_destination(action: &CallAction) -> &'static str {
    match action {
        CallAction::Github { .. }
        | CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Push { .. } => {
            "the GitHub App that would make this call changed since the app asked for it, so \
             nothing was approved"
        }
        CallAction::Api { .. } => {
            "the service that this call goes to, or what it takes, changed since the app asked for \
             it, so nothing was approved"
        }
        CallAction::Ssh { .. } => {
            "the target that this command runs on, or who can log in there, changed since the app \
             asked for it, so nothing was approved"
        }
        CallAction::Commit {} => {
            "the key that warden signs commits with changed since the app asked for this signature, \
             so nothing was approved"
        }
    }
}

/// What the owner is told of a call that no approval can be stored for.
pub(crate) const NONCE_USED: &str = "another call has the nonce of this one and was approved, so \
                                     this one cannot be: the app has to ask again with a new nonce";

fn refused(why: &str) -> RequestError {
    RequestError::Rejected(why.to_owned())
}

/// Where the call `held`, which its request stores as `access`, would go now. Read before the write
/// lock is taken, as the backend can be slow.
pub(super) async fn destination_of(
    state: &AppState,
    held: &AppCall,
    access: &CallAccess,
) -> Result<Digest, RequestError> {
    let sent = Sent::of(held.call());
    match destination_to_ask(state, &access.repository, &access.action, sent).await {
        Ok(destination) => Ok(destination.digest),
        Err(NoDestination::Failed(e)) => Err(e.into()),
        Err(
            NoDestination::NoApp
            | NoDestination::NoService
            | NoDestination::NoTarget
            | NoDestination::NoKey
            | NoDestination::Refused(_),
        ) => Err(refused(other_destination(&access.action))),
    }
}

/// The revision of what lets the project ask for `held`, which its request stores as `access`, if
/// all that let the app ask still holds at `now` and it goes to `destination`, as when it was asked
/// for.
///
/// # Errors
/// [`RequestError::Rejected`] if not, with what the owner is told; storage failures.
pub(super) async fn standing(
    conn: &mut PgConnection,
    (op, access): (&Operation, &CallAccess),
    destination: &Digest,
    now: i64,
) -> Result<i64, RequestError> {
    let revision = still_lets(conn, (op, access), destination, now).await?;
    // Apps choose their nonces, and two can wait for the owner with the same one.
    if is_used(conn, &op.scope().nonce).await? {
        return Err(refused(NONCE_USED));
    }
    Ok(revision)
}

/// As [`standing`], whether or not a call with the nonce of `op` was approved.
///
/// # Errors
/// Those of [`standing`].
pub(super) async fn still_lets(
    conn: &mut PgConnection,
    (op, access): (&Operation, &CallAccess),
    destination: &Digest,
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
    let fresh = Bound::at(destination.clone(), row, &access.action);
    let asked = op.scope();
    // It has the ID of the repository and the revision of the row, so one that was withdrawn and
    // given again is another.
    if fresh.authority != asked.authority {
        return Err(refused(NOT_ENROLLED));
    }
    if fresh.destination != asked.destination || fresh.output != asked.output {
        return Err(refused(other_destination(&access.action)));
    }
    Ok(row.revision)
}

/// Mark the request `id` behind the link hashed as `hash` approved in `tx`, at `now`, if it is the
/// one of `held`. Returns what it stores of the call, and whether its command had left. History names
/// the approver device `device`, if one approved it.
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
) -> Result<(CallAccess, bool), RequestError> {
    let row = sqlx::query(
        "UPDATE requests SET status = 'approved', decided_at = $1, approver_device_id = $4
         WHERE id = $2 AND approval_token_hash = $3 AND status = 'pending' AND expires_at > $1
         RETURNING launcher_app, dedupe_key, call_nonce, body, left_at IS NOT NULL AS is_left",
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
        Ok((*access, row.try_get("is_left")?))
    } else {
        Err(RequestError::Corrupt(
            "a request does not match its call".to_owned(),
        ))
    }
}

/// Cancel in `tx`, at `now`, the calls of other apps that wait by `nonce`, which a call that was
/// approved in `tx` has: the ledger takes no second one. One whose time is over is left to expire.
pub(super) async fn end_overtaken(
    tx: &mut WriteTx,
    nonce: &Id,
    now: i64,
) -> Result<Cancelled, RequestError> {
    let by = EndedBy::NonceUsed.as_str();
    let rows = sqlx::query(
        "UPDATE requests SET status = 'cancelled', ended_by = $1, decided_at = $2
         WHERE status = 'pending' AND call_nonce = $3 AND expires_at > $2 RETURNING id",
    )
    .bind(by)
    .bind(now)
    .bind(nonce.as_str())
    .fetch_all(&mut **tx)
    .await?;
    Ok(Cancelled::read(&rows, by, "approval"))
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
        let destination = destination_of(state, held, access).await?;
        let mut conn = self.pool.acquire().await?;
        let now = self.clock.now();
        standing(&mut conn, (&held.op, access), &destination, now).await?;
        Ok(())
    }

    /// Approve the pending request `id` behind `link` for `held`, the call that the owner was
    /// shown and which the request stores as `access`: the request, its row in the ledger and the
    /// audit entry are one commit, made only if whoever gave `proof` is still enrolled. The
    /// same commit saves the plan of `rules`, if the owner made a rule of the call, and this returns
    /// the ID of that. The owner is told of a rule that an approver device saved. That it decided
    /// about this request, and showed all of the call and the rule, is for the caller to check.
    ///
    /// The same commit cancels the calls of other apps that wait by the nonce of this one.
    ///
    /// If the command behind the call stopped waiting, which the owner was shown if it `was_left`, no
    /// command can use the approval: the same commit [ends it](stop_left_approval), and it covers the
    /// next same call instead.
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
        (link, id, was_left): (&LinkHash, &Id, bool),
        held: Arc<AppCall>,
        access: &CallAccess,
        proof: Proof,
        rules: Option<RulePlan>,
    ) -> Result<Option<Id>, RequestError> {
        let (this, state) = (self.clone(), state.clone());
        let (link, id) = (link.clone(), id.clone());
        let destination = destination_of(&state, &held, access).await?;
        detached(&self.background, async move {
            let _change = this.recorded_change.lock().await;
            let prepared = rules.as_ref().map(PreparedRules::new).transpose()?;
            let rule = prepared.as_ref().map(PreparedRules::rule).transpose()?;
            let (mut tx, enrolled, mut events) = proof
                .begin_recorded((&this.audit, &this.pool), &*this.clock, |approver| {
                    let rules = prepared.iter().flat_map(|rules| rules.events(approver));
                    std::iter::once(approved_event(&held.op, &id, approver))
                        .chain(rules)
                        .collect()
                })
                .await?;
            // Read after the wait for the write lock: every end of a launch, of a role and of an
            // enrolment takes it, so what holds now holds until the commit.
            let now = this.clock.now();
            let (hash, device) = (link.as_str(), enrolled.approver().device_id());
            let (access, is_left) = approve_row(&mut tx, (&id, hash), &held, device, now).await?;
            // The text of a device says whether the command still waits, which decides what the
            // approval is worth.
            if is_left != was_left {
                return Err(RequestError::Rejected(LEFT_SINCE.to_owned()));
            }
            let revision = standing(&mut tx, (&held.op, &access), &destination, now).await?;
            let origin = Origin::Call {
                request: &id,
                revision,
            };
            Ledger::new(&state)
                .approve_call_in(&mut tx, &held.op, origin, enrolled.approver())
                .await?;
            let mut ended_grants = Vec::new();
            if let (Some(prepared), Some(plan)) = (&prepared, &rules) {
                // A rule may have been stopped since a device was shown this one. The passkey can
                // bring a stopped rule back.
                if device.is_some() {
                    let stopped = StoppedRules::of(&mut tx, &access.app).await?;
                    if stopped.overlap(plan) {
                        return Err(RequestError::Rejected(REVIEWED_RULE_CHANGED.to_owned()));
                    }
                }
                ended_grants = prepared
                    .replace(&mut tx, &enrolled, now, &mut events)
                    .await?;
                let operation = &held.op.scope().operation;
                prepared.link_operation(&mut tx, &id, operation).await?;
            }
            // A rule covers the next call, so only an approval for one time becomes a pass.
            if rules.is_none() {
                keep_pass_kind(&mut tx, &id, (&held, &access)).await?;
            }
            if is_left {
                let of = (&access.app, &access.generation);
                let stopped = stop_left_approval(&mut tx, &id, of, now).await?;
                if stopped.is_empty() {
                    return Err(RequestError::Internal(
                        "the approval of a left call goes on",
                    ));
                }
                events.extend(stopped);
            }
            let overtaken = end_overtaken(&mut tx, &held.op.scope().nonce, now).await?;
            events.extend(overtaken.events);
            let committed = commit_recorded(&this.audit, tx, events).await;
            // Here and not where the decision is answered: an app that hangs up does not stop it.
            if let Some(plan) = &rules {
                this.tell_owner_of_saving(plan, enrolled.approver(), &committed);
            }
            committed?;
            this.end_rule_activity(ended_grants);
            for ended in overtaken.requests.iter().chain([&id]) {
                this.publish_ended(ended);
            }
            Ok(rule)
        })
        .await
    }
}
