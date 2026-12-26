//! The approved calls of `warden launch` that can still do something, for the owner to see
//! and end.

use sqlx::Row as _;
use sqlx::postgres::PgRow;
use warden_broker_proto::operation::{Operation, OperationAccess};
use warden_broker_proto::{Access, AgentName, CreateRequest, Fingerprint, Goal, Id};

use super::transition::detached;
use super::{LISTED_BY_WRONG_CLOCK, RequestError, Requests, WriteTx, is_unusable, over_by, parse};
use crate::AppState;
use crate::audit::AuditError;
use crate::operation::{Error, Ledger};

/// How far an approved call is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationState {
    /// It can be sent, and was not yet.
    Ready,
    /// It was sent and is not known to be over, or it is a deployment that has begun and
    /// can still take its next steps.
    Running,
}

/// An approved call that can still do something.
#[derive(Debug, Clone)]
pub struct ActiveOperation {
    /// The id of its request.
    pub request: Id,
    /// The agent that asked for it.
    pub agent: AgentName,
    /// Fingerprint of the approved request.
    pub fingerprint: Fingerprint,
    /// Why the agent asked for it.
    pub goal: Goal,
    /// What is stored of the call.
    pub access: OperationAccess,
    /// How far it is.
    pub state: OperationState,
    /// When it ends by itself, Unix seconds.
    pub live_until: i64,
}

/// An approved call whose request cannot be read, because the database is damaged. It can
/// still be sent, so it holds what is needed to end it, each `None` if that is damaged too.
#[derive(Debug, Clone)]
pub struct UnreadableOperation {
    /// The id of its request.
    pub request: Option<Id>,
    /// The agent that asked for it.
    pub agent: Option<AgentName>,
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
    /// The others.
    pub unreadable: Vec<UnreadableOperation>,
}

impl ActiveOperations {
    /// How many there are.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.readable.len() + self.unreadable.len()
    }

    /// The request and state of every one whose request has an id that can be read.
    pub fn states(&self) -> impl Iterator<Item = (&Id, OperationState)> {
        let unreadable = self.unreadable.iter();
        self.readable
            .iter()
            .map(|call| (&call.request, call.state))
            .chain(unreadable.filter_map(|call| Some((call.request.as_ref()?, call.state))))
    }
}

/// How far the call in `row` is, or `None` if it can do nothing more.
fn state_of(row: &PgRow) -> Result<Option<OperationState>, RequestError> {
    let envelope: Vec<u8> = row.try_get("envelope")?;
    // The ledger compares the whole record before it sends anything, so it refuses the call,
    // and each step after it, if the record is damaged.
    let Ok(op) = Operation::decode(&envelope) else {
        return Ok(None);
    };
    Ok(match row.try_get("phase")? {
        "approved" => Some(OperationState::Ready),
        "consumed" => Some(OperationState::Running),
        // The plan of a deployment, whose approval covers the steps after it.
        _ if op.scope().deployment.is_some() => Some(OperationState::Running),
        _ => None,
    })
}

fn read(
    row: &PgRow,
    state: OperationState,
    live_until: i64,
) -> Result<ActiveOperation, RequestError> {
    let body: String = row.try_get("body")?;
    let request: CreateRequest = serde_json::from_str(&body)?;
    let Access::Operation(access) = request.access else {
        return Err(RequestError::Corrupt("not a call".to_owned()));
    };
    Ok(ActiveOperation {
        request: parse(row, "id")?,
        agent: parse(row, "agent")?,
        fingerprint: parse(row, "fingerprint")?,
        goal: request.goal,
        access: *access,
        state,
        live_until,
    })
}

/// Record for History, in the transaction that revoked them, who or what revoked the
/// approved calls of `launch` (its principal and generation), or of every launch. The first
/// one stays. A call that was sent is not revoked, whatever stopped it.
///
/// # Errors
/// Storage failures.
pub(crate) async fn note_revoker(
    tx: &mut WriteTx,
    by: &str,
    launch: Option<(&str, &Id)>,
) -> Result<(), RequestError> {
    sqlx::query(
        "UPDATE requests r SET error = $1 FROM proxy_operations o
         WHERE o.request_id = r.id AND o.phase = 'revoked' AND r.error IS NULL
           AND ($2 IS NULL OR (o.principal = $2 AND o.generation = $3))",
    )
    .bind(by)
    .bind(launch.map(|(principal, _)| principal))
    .bind(launch.map(|(_, generation)| generation.as_str()))
    .execute(&mut **tx)
    .await?;
    Ok(())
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
        let mut rows = sqlx::query(
            "SELECT r.id, r.agent, r.fingerprint, r.body, o.phase, o.envelope, o.live_until
             FROM proxy_operations o JOIN requests r ON r.id = o.request_id
             WHERE o.phase IN ('approved', 'consumed', 'completed') AND NOT o.stopped
               AND o.live_until > $1
               AND NOT EXISTS (SELECT 1 FROM proxy_closed c
                               WHERE (c.principal, c.generation) = (o.principal, o.generation))
               AND NOT EXISTS (SELECT 1 FROM agents a
                               WHERE 'agent:' || a.name = o.principal AND a.revoked_at IS NOT NULL)
             ORDER BY o.live_until DESC, r.id DESC LIMIT $2",
        )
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
                    state,
                    live_until,
                }),
            }
        }
        Ok(calls)
    }

    /// End the approved call of request `id` now, and the steps that a deployment has left,
    /// whatever state the audit log is in. What was already sent may still take effect.
    /// Returns whether there was something to end.
    ///
    /// # Errors
    /// [`RequestError::NotFound`] if no call was approved under that id; storage failures,
    /// which mean that nothing ended unless the error says that it is not known.
    pub(crate) async fn revoke_operation(
        &self,
        state: &AppState,
        id: &Id,
    ) -> Result<bool, RequestError> {
        let (pool, state, id) = (self.pool.clone(), state.clone(), id.clone());
        detached(&self.background, async move {
            let envelope: Vec<u8> =
                sqlx::query_scalar("SELECT envelope FROM proxy_operations WHERE request_id = $1")
                    .bind(id.as_str())
                    .fetch_optional(&pool)
                    .await?
                    .ok_or(RequestError::NotFound)?;
            let op = Operation::decode(&envelope)
                .map_err(|_| RequestError::Corrupt("a call's record is damaged".to_owned()))?;
            match Ledger::new(&state).revoke(&op).await {
                Ok(()) => Ok(true),
                Err(Error::Refused) => Ok(false),
                Err(Error::Unconfirmed) => Err(AuditError::CommitUnknown.into()),
                Err(e) => Err(e.into()),
            }
        })
        .await
    }
}
