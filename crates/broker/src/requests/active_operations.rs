//! The approved calls, of `warden launch` and of trusted apps, that can still do something, for the
//! owner to see and end.

use sqlx::Row as _;
use sqlx::postgres::PgRow;
use warden_broker_proto::launch::call::CallAccess;
use warden_broker_proto::operation::{Operation, OperationAccess};
use warden_broker_proto::{Access, AgentName, CreateRequest, Fingerprint, Goal, Id};

use super::app_call::asker;
use super::passes::take_back;
use super::revocation::{commit_ending, end_access};
use super::transition::detached;
use super::{
    LISTED_BY_WRONG_CLOCK, LinkedRule, OpenPass, RequestError, Requests, begin, is_unusable,
    over_by, parse,
};
use crate::audit::Log;
use crate::operation::{EndedBy, is_over, stop_operation};

/// The calls that are not over at `$1`, the last to end first, and at most `$2`. The conditions
/// after `is_over` follow from it. They let two small indexes find the calls, as the pages of
/// the owner ask for this every few seconds and there can be a million calls that are over.
pub(super) const ACTIVE: &str = concat!(
    "SELECT r.id, ",
    asker!("r"),
    " AS agent, r.launcher_app IS NOT NULL AS is_app, r.fingerprint, r.body,
            o.phase, o.envelope, o.live_until,
            d.rule_id, d.revision,
            r.approval_token_hash LIKE 'automatic:%' AS auto_approved
     FROM proxy_operations o JOIN requests r ON r.id = o.request_id
     LEFT JOIN automatic_decisions d ON d.request_id = r.id
     WHERE NOT ",
    is_over!("$1"),
    "  AND o.live_until > $1 AND NOT o.stopped
       AND (o.phase IN ('approved','consumed') OR o.deployment)
     ORDER BY o.live_until DESC, r.id DESC LIMIT $2",
);

/// How far an approved call is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationState {
    /// It can be sent, and was not yet.
    Ready,
    /// It was sent and is not known to be over, or it is a deployment that has begun and
    /// can still take its next steps.
    Running,
}

/// What is stored of an approved call.
#[derive(Debug, Clone)]
pub enum ApprovedCall {
    /// Through `warden launch`.
    Launch(Box<OperationAccess>),
    /// That a trusted app asked for.
    App(Box<CallAccess>),
}

/// An approved call that can still do something.
#[derive(Debug, Clone)]
pub struct ActiveOperation {
    /// The id of its request.
    pub request: Id,
    /// The agent or the trusted app that asked for it, by its name.
    pub agent: AgentName,
    /// Fingerprint of the approved request.
    pub fingerprint: Fingerprint,
    /// Why it was asked for.
    pub goal: Goal,
    /// What is stored of the call.
    pub access: ApprovedCall,
    /// How far it is.
    pub state: OperationState,
    /// When it ends by itself, Unix seconds.
    pub live_until: i64,
    /// Whether a rule approved it, without asking the owner.
    pub(crate) auto_approved: bool,
    /// The rule that approved it, or that the owner saved with it.
    pub(crate) automatic_rule: Option<LinkedRule>,
}

/// An approved call whose request cannot be read, because the database is damaged. It can
/// still be sent, so it holds what is needed to end it, each `None` if that is damaged too.
#[derive(Debug, Clone)]
pub struct UnreadableOperation {
    /// The id of its request.
    pub request: Option<Id>,
    /// The agent or the trusted app that asked for it, by its name.
    pub agent: Option<AgentName>,
    /// Whether a trusted app asked for it.
    pub is_app: bool,
    /// How far it is.
    pub state: OperationState,
    /// When it ends by itself, Unix seconds.
    pub live_until: i64,
}

/// The approved calls the owner can end.
#[derive(Debug, Clone, Default)]
pub struct ActiveOperations {
    /// Those whose request can be read.
    pub readable: Vec<ActiveOperation>,
    /// The others, and the passes that cannot be read.
    pub unreadable: Vec<UnreadableOperation>,
    /// The approvals that cover the next same call of a session.
    pub passes: Vec<OpenPass>,
}

/// What a revocation ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stopped {
    /// The approved call, or the steps that a deployment has left. Also a later call that the
    /// approval let through, before it is sent or as it is.
    Call,
    /// The pass that the approval of the call had become.
    Pass,
    /// Nothing: all was over.
    Nothing,
}

impl ActiveOperations {
    /// How many there are.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.readable.len() + self.unreadable.len() + self.passes.len()
    }

    /// The request and state of every one whose request has an id that can be read, and what is known
    /// of the call.
    pub fn states(&self) -> impl Iterator<Item = (&Id, OperationState, KnownCall<'_>)> {
        let unreadable = self.unreadable.iter();
        self.readable
            .iter()
            .map(|call| (&call.request, call.state, KnownCall::Read(&call.access)))
            .chain(unreadable.filter_map(|call| {
                let request = call.request.as_ref()?;
                Some((request, call.state, call.known()))
            }))
    }
}

/// What is known of what an approved call does.
#[derive(Debug, Clone, Copy)]
pub enum KnownCall<'a> {
    /// All that is stored of it.
    Read(&'a ApprovedCall),
    /// It is of an agent's launch, which only sends calls, and no more of it can be read.
    OfAgent,
    /// A trusted app asked for it, and nothing says whether it is to be sent, run or signed.
    OfApp,
}

impl UnreadableOperation {
    /// What is still known of it.
    #[must_use]
    pub const fn known(&self) -> KnownCall<'static> {
        if self.is_app {
            KnownCall::OfApp
        } else {
            KnownCall::OfAgent
        }
    }
}

/// How far the call in `row` is, or `None` if it can do nothing more.
fn state_of(row: &PgRow) -> Result<Option<OperationState>, RequestError> {
    let envelope: Vec<u8> = row.try_get("envelope")?;
    // The ledger compares the whole record before it sends anything, so it refuses the call,
    // and each step after it, if the record is damaged.
    if Operation::decode(&envelope).is_err() {
        return Ok(None);
    }
    Ok(Some(match row.try_get("phase")? {
        "approved" => OperationState::Ready,
        // Sent, or the answered plan of a deployment, whose approval covers the steps after it.
        _ => OperationState::Running,
    }))
}

fn read(
    row: &PgRow,
    state: OperationState,
    live_until: i64,
) -> Result<ActiveOperation, RequestError> {
    let body: String = row.try_get("body")?;
    let request: CreateRequest = serde_json::from_str(&body)?;
    let access = match request.access {
        Access::Operation(access) => ApprovedCall::Launch(access),
        Access::Call(access) => ApprovedCall::App(access),
        _ => return Err(RequestError::Corrupt("not a call".to_owned())),
    };
    Ok(ActiveOperation {
        request: parse(row, "id")?,
        agent: parse(row, "agent")?,
        fingerprint: parse(row, "fingerprint")?,
        goal: request.goal,
        access,
        state,
        live_until,
        auto_approved: row.try_get("auto_approved")?,
        automatic_rule: LinkedRule::of(row)?,
    })
}

impl Requests {
    /// The approved calls that can still be sent, are being sent or have steps left, the
    /// first to end first. One that cannot be read must not hide the others, so it is
    /// listed apart. Nothing that gives access goes by this list.
    ///
    /// As in [`Requests::active_grants`], an unusable clock cannot tell which are over:
    /// these are then those not stopped, the last to end first, and at most 100 of them.
    ///
    /// # Errors
    /// Storage failures.
    pub async fn active_operations(&self) -> Result<ActiveOperations, RequestError> {
        let now = self.clock.now();
        let wrong = is_unusable(now);
        // PostgreSQL treats a NULL limit as unbounded.
        let limit = wrong.then_some(i64::from(LISTED_BY_WRONG_CLOCK));
        let mut rows = sqlx::query(ACTIVE)
            .bind(over_by(now))
            .bind(limit)
            .fetch_all(&self.pool)
            .await?;
        if !wrong {
            rows.reverse();
        }
        let mut calls = ActiveOperations::default();
        for row in &rows {
            let Some(state) = state_of(row)? else {
                continue;
            };
            let live_until = row.try_get("live_until")?;
            match read(row, state, live_until) {
                Ok(call) => calls.readable.push(call),
                Err(_) => calls.unreadable.push(UnreadableOperation {
                    request: parse(row, "id").ok(),
                    agent: parse(row, "agent").ok(),
                    is_app: row.try_get("is_app")?,
                    state,
                    live_until,
                }),
            }
        }
        Ok(calls)
    }

    /// What a trusted app asked for with request `id`. `None` if no app did, or if that cannot be
    /// read.
    pub(crate) async fn app_call_access(&self, id: &Id) -> Option<Box<CallAccess>> {
        match self.access_of(id).await {
            Ok(Access::Call(access)) => Some(access),
            _ => None,
        }
    }

    /// End the approved call of request `id` now, and the steps that a deployment has left,
    /// whatever state the audit log is in. What was already sent may still take effect. If the
    /// approval became a pass, end that, or the later call that used it if that is not over.
    /// Returns what ended.
    ///
    /// # Errors
    /// [`RequestError::NotFound`] if no call was approved under that id; [`RequestError::Corrupt`] if
    /// its record is damaged and nothing else ended; storage failures, which mean that nothing ended
    /// unless the error says that it is not known.
    pub(crate) async fn revoke_operation(&self, id: &Id) -> Result<Stopped, RequestError> {
        let envelope: Vec<u8> =
            sqlx::query_scalar("SELECT envelope FROM proxy_operations WHERE request_id = $1")
                .bind(id.as_str())
                .fetch_optional(&self.pool)
                .await?
                .ok_or(RequestError::NotFound)?;
        let op = Operation::decode(&envelope).ok();
        let (this, id) = (self.clone(), id.clone());
        detached(&self.background, async move {
            let change = |log| this.revoke_once(log, &id, op.as_ref());
            end_access(&this.audit, change).await
        })
        .await
    }

    /// `op` is the call of `id`, unless its record is damaged. All that the approval can still do ends
    /// in one transaction: its command may leave meanwhile, and a later call may use the pass.
    async fn revoke_once(
        &self,
        log: Log,
        id: &Id,
        op: Option<&Operation>,
    ) -> Result<Stopped, RequestError> {
        let now = self.clock.now();
        let mut tx = begin(&self.pool).await?;
        let mut events = match op {
            Some(op) => stop_operation(&mut tx, op, EndedBy::Owner, now).await?,
            None => Vec::new(),
        };
        let taken = take_back(&mut tx, id, now).await?;
        let stopped = if !events.is_empty() || taken.later.is_some() {
            Stopped::Call
        } else if !taken.events.is_empty() {
            Stopped::Pass
        } else if op.is_some() {
            return Ok(Stopped::Nothing);
        } else {
            return Err(RequestError::Corrupt(
                "a call's record is damaged".to_owned(),
            ));
        };
        events.extend(taken.events);
        let entries = commit_ending(&log, tx, events, now).await?;
        self.settle_entries(&entries).await;
        if let Some(later) = &taken.later {
            self.publish_ended(later);
        }
        Ok(stopped)
    }
}
