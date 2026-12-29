//! Spending the approval of a call that a trusted app asked for.
//!
//! The row of such a call has the revision of what let the project ask for it, and no withdrawal
//! ends the row. So whatever acts on it reads what the project may ask for now, and compares.

use sqlx::{PgConnection, Row as _};
use warden_broker_proto::operation::{Operation, Principal, Scope};
use warden_broker_proto::{Access, CreateRequest, Id};

use super::{
    Budget, Dispatch, Error, Ledger, Tx, approver_over, by_rule, event, live_app_lease, principal,
    was_never_sent,
};
use crate::launcher::call::authority;
use crate::launcher::enrolment;
use crate::requests::begin;

/// Why the approval of an app's call was not spent. Nothing was sent, and what was approved and not
/// used yet stays so. None of it says anything of the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Unspent {
    /// The call is of another launch, whoever has it.
    #[error("the call is not of this launch")]
    NotThisLaunch,
    /// The launch ended or was not renewed, or its app is no launcher any more.
    #[error("the launch is over")]
    LaunchOver,
    #[error("the call is not approved")]
    NotApproved,
    /// The approval was spent before. The call may have been sent.
    #[error("the approval was used")]
    Used,
    /// The owner, the app or the end of its launch took the approval back, or the approver device or
    /// passkey that gave it was removed.
    #[error("the approval was taken back")]
    Ended,
    #[error("the time to send the call is over")]
    Late,
    /// What the project may ask for changed since: also if it was withdrawn and given again.
    #[error("the project may not ask for the call any more")]
    NotEnrolled,
    /// The bytes or what they are sent for are not what was approved.
    #[error("this is not the call that was approved")]
    Changed,
    /// The app used its calls for now. The same approval can be used later, while it lasts.
    #[error("the limit on uses is reached")]
    Busy,
}

/// What the ledger has of a call that can be sent now.
struct Approved {
    revision: i64,
    live_until: i64,
}

/// The revision of what lets the app of `op` ask for it now, or `None` if nothing does that is what
/// it was when the owner was asked: the same row, for the same repository, by its ID, and the same
/// permissions.
pub(super) async fn enrolled(
    db: &mut PgConnection,
    op: &Operation,
    app: &Id,
) -> Result<Option<i64>, Error> {
    let scope = op.scope();
    let body: Option<String> = sqlx::query_scalar(
        "SELECT r.body FROM proxy_operations o JOIN requests r ON r.id = o.request_id
         WHERE o.operation = $1 AND r.launcher_app = $2",
    )
    .bind(scope.operation.as_str())
    .bind(app.as_str())
    .fetch_optional(&mut *db)
    .await?;
    let Some(body) = body else {
        return Ok(None);
    };
    // What serde says can have a part of the request in it.
    let request: CreateRequest = serde_json::from_str(&body).map_err(|_| Error::Unavailable)?;
    let Access::Call(access) = request.access else {
        return Err(Error::Unavailable);
    };
    let enrolment = enrolment::read(db, app, &scope.project).await?;
    Ok(enrolment
        .as_ref()
        .and_then(|enrolment| enrolment.covers(&scope.repository, &access.action).ok())
        // The approval commits to this, so what the request stores cannot say something else.
        .filter(|row| authority(row, &access.action) == scope.authority)
        .map(|row| row.revision))
}

/// What the ledger has of `op`, if it is approved and can be sent at `now`.
async fn approved(tx: &mut Tx, op: &Operation, now: i64) -> Result<Approved, Error> {
    let scope = op.scope();
    let row = sqlx::query(concat!(
        "SELECT phase, stopped, ended_by, revision, live_until, ",
        approver_over!(),
        " AS approver_over FROM proxy_operations o
         WHERE operation = $1 AND principal = $2 AND generation = $3 AND nonce = $4
             AND envelope = $5 AND digest = $6",
    ))
    .bind(scope.operation.as_str())
    .bind(principal(&scope.principal))
    .bind(scope.generation.as_str())
    .bind(scope.nonce.as_str())
    .bind(op.encode())
    .bind(op.digest().as_str())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Unspent::NotApproved)?;
    match row.try_get("phase")? {
        "approved" if !row.try_get::<bool, _>("stopped")? => {}
        "consumed" | "completed" => return Err(Unspent::Used.into()),
        // Its approval was used, and then warden's own login failed or the call was not prepared.
        "revoked" if was_never_sent(row.try_get("ended_by")?) => {
            return Err(Unspent::Used.into());
        }
        "approved" | "revoked" => return Err(Unspent::Ended.into()),
        _ => return Err(Error::Unavailable),
    }
    let live_until = row.try_get("live_until")?;
    if now < scope.issued || now >= scope.dispatch_before.min(live_until) {
        return Err(Unspent::Late.into());
    }
    if row.try_get("approver_over")? {
        return Err(Unspent::Ended.into());
    }
    Ok(Approved {
        revision: row.try_get("revision")?,
        live_until,
    })
}

impl<'a> Ledger<'a> {
    /// As [`Ledger::consume`], for the call `op` that a trusted app asked for: spend its approval,
    /// for one use of `budget`, before `bytes` are sent. Only this gives a [`Dispatch`] of such a
    /// call, and gives one once.
    ///
    /// `live` is the scope made again from the launch whose credential was shown, from what its
    /// project may ask for now and from the call that `bytes` were found to make. Its `call` comes
    /// from [`CallAccess::live_commitment`]. It is never the scope of `op`, which agrees with itself.
    ///
    /// All that the approval rests on in the database is read in the transaction that spends it, so
    /// none of it ends in between. Whether the GitHub App is still the same is for the caller.
    ///
    /// [`CallAccess::live_commitment`]: warden_broker_proto::launch::call::CallAccess::live_commitment
    ///
    /// # Errors
    /// [`Error::Unspent`] if nothing was spent. After any other, it is not known, and the call is
    /// not sent either.
    pub async fn consume_bytes(
        self,
        op: &Operation,
        live: &Scope,
        bytes: &[u8],
        budget: Budget,
    ) -> Result<Dispatch<'a>, Error> {
        let scope = op.scope();
        let Principal::Launcher(app) = &live.principal else {
            return Err(Unspent::NotThisLaunch.into());
        };
        if scope.principal != live.principal || scope.generation != live.generation {
            return Err(Unspent::NotThisLaunch.into());
        }
        // Hashed before the wait for the write lock, and so apart from the time, which is judged
        // after it.
        let is_the_call =
            scope.audience == self.0.audience && op.verify_bytes(live, bytes, scope.issued).is_ok();

        // Every end of a launch, of a role, of an approval and of an enrolment takes the write lock
        // too, so what holds now holds until the commit.
        let mut tx = begin(&self.0.pool).await?;
        let now = self.now()?;
        if live_app_lease(&mut tx, app, &live.generation, now)
            .await?
            .is_none()
        {
            return Err(Unspent::LaunchOver.into());
        }
        let approved = approved(&mut tx, op, now).await?;
        if enrolled(&mut tx, op, app).await? != Some(approved.revision) {
            return Err(Unspent::NotEnrolled.into());
        }
        if !is_the_call {
            return Err(Unspent::Changed.into());
        }
        let who = principal(&scope.principal);
        let budget = budget.admit(&mut tx, &self.0.requests, &who, now).await?;
        let spent = sqlx::query(
            "UPDATE proxy_operations
             SET phase = 'consumed', changed = $1, used_at = $1, budget = $2
             WHERE operation = $3 AND principal = $4 AND phase = 'approved' AND NOT stopped",
        )
        .bind(now)
        .bind(budget)
        .bind(scope.operation.as_str())
        .bind(&who)
        .execute(&mut *tx)
        .await?;
        if spent.rows_affected() != 1 {
            return Err(Error::Unavailable);
        }
        let consumed = event(op, "consumed", None);
        let consumed = match by_rule::approver(&mut tx, &scope.operation).await? {
            Some((rule, revision)) => by_rule::with_rule(consumed, (&rule, revision)),
            None => consumed,
        };
        self.record(tx, consumed).await?;
        Ok(Dispatch {
            ledger: self,
            op: op.clone(),
            live_until: approved.live_until,
        })
    }
}
