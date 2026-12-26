//! Broker-only authorization for one exact proxy operation. No bearer grants.
//!
//! The owner decides on an ordinary request, whose status is the only record of the
//! decision. Its approval makes the ledger row, in the same transaction, and from then on
//! the row says whether the call may be sent, was sent and is over.

use crate::{
    AppState,
    api::launch::{Review, Step},
    audit::{AuditError, AuditEvent, Log},
    requests::{
        Clock, FAR_FUTURE, RequestError, begin, commit_recorded,
        operation::cancel_launch,
        over_by,
        revocation::{commit_ending, end_access},
    },
};
use sqlx::{PgConnection, PgPool, Row as _, postgres::PgRow};
use warden_broker_proto::{
    Id,
    operation::{Operation, Principal},
};

mod dispatch;
pub mod nomad;
pub mod permission;
pub use dispatch::{Dispatch, Guard};

type Tx = crate::requests::WriteTx;

/// What became of an operation since it was approved. A consumed operation stays
/// uncertain after an interrupted send. Only a confirmed upstream response can move it to
/// completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Approved,
    Expired,
    Revoked,
    Uncertain,
    Completed,
}

/// A refusal never includes request bytes, credentials or database contents.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("operation refused")]
    Refused,
    #[error("operation state unavailable")]
    Unavailable,
    #[error("operation outcome unknown")]
    Uncertain,
    /// The database did not confirm a change to the operation's record. Whether it was sent
    /// is another matter: that is [`Error::Uncertain`].
    #[error("{}", AuditError::CommitUnknown)]
    Unconfirmed,
}

impl From<sqlx::Error> for Error {
    fn from(e: sqlx::Error) -> Self {
        tracing::error!(error = %e, "the database did not serve an operation's record");
        Self::Unavailable
    }
}

impl From<AuditError> for Error {
    fn from(e: AuditError) -> Self {
        if e.is_unconfirmed() {
            Self::Unconfirmed
        } else {
            Self::Unavailable
        }
    }
}

impl From<RequestError> for Error {
    fn from(e: RequestError) -> Self {
        match e {
            RequestError::Db(e) => e.into(),
            RequestError::Audit(e) => e.into(),
            _ => Self::Unavailable,
        }
    }
}

/// What the owner is told of a call that cannot be approved any more.
pub(crate) const CHANGED: &str =
    "the launch, its policy or its destination changed, so nothing was approved";

/// For the ledger's part of a change to a request, in the request's transaction.
impl From<Error> for RequestError {
    fn from(e: Error) -> Self {
        match e {
            Error::Refused => Self::Rejected(CHANGED.to_owned()),
            _ => Self::Internal("operation state unavailable"),
        }
    }
}

/// Access to the authenticated broker's operation records.
#[derive(Clone, Copy)]
pub struct Ledger<'a>(&'a AppState);

fn principal(who: &Principal) -> String {
    match who {
        Principal::Agent(name) => format!("agent:{name}"),
        Principal::Delegate(name) => format!("delegate:{name}"),
    }
}

// A principal's two namespaces remain separate even when names coincide.
// Enrollment, policy replacement and revocation share the broker write lock.
async fn revision(db: &mut PgConnection, who: &Principal) -> Result<i64, Error> {
    let value = match who {
        Principal::Agent(name) => sqlx::query_scalar("SELECT 0::bigint FROM agents WHERE name=$1 AND revoked_at IS NULL")
            .bind(name.as_str()).fetch_optional(db).await?,
        Principal::Delegate(name) => sqlx::query_scalar("SELECT COALESCE(l.revision,0) FROM delegates d LEFT JOIN delegate_limits l ON l.delegate=d.name WHERE d.name=$1 AND d.revoked IS NULL")
            .bind(name.as_str()).fetch_optional(db).await?,
    };
    value.ok_or(Error::Refused)
}

/// Who or what stopped an operation, in the words of the ledger, the audit log and History.
#[derive(Clone, Copy, PartialEq, Eq)]
enum EndedBy {
    Owner,
    Agent,
    LaunchClosed,
    BrokerRestarted,
    /// The automatic approval rule behind it was paused, removed, changed or put in review.
    Rule,
}

impl EndedBy {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Agent => "agent",
            Self::LaunchClosed => "launch closed",
            Self::BrokerRestarted => "broker restarted",
            Self::Rule => "automatic approval rule stopped",
        }
    }
}

/// SQL that stops the operations for which `$which` holds and returns them. `$1` is the time,
/// `$2` that time as [`over_by`] has it and `$3` an [`EndedBy`].
///
/// One that was not sent before its time was over ended by that, so it is left alone.
macro_rules! stop_those {
    ($which:literal) => {
        concat!(
            "UPDATE proxy_operations SET stopped=true, changed=$1, ended_by=$3,
                phase=CASE WHEN phase='consumed' THEN phase ELSE 'revoked' END
             WHERE NOT stopped AND (phase='consumed' OR live_until>$2) AND ",
            $which,
            " RETURNING phase,envelope"
        )
    };
}

// After the macro, which it uses.
mod by_rule;
pub(crate) use by_rule::{approved_by_rule, stop_of_rule};

/// The entry for the operation in `row`, which [`stop_those`] returned. One that was perhaps
/// sent was stopped, and only one that was not, or a deployment with steps left, was revoked.
fn stopped_event(row: &PgRow, by: EndedBy) -> Result<AuditEvent, RequestError> {
    let outcome = match row.try_get("phase")? {
        "consumed" => "stopped",
        _ => "revoked",
    };
    let Ok(op) = Operation::decode(row.try_get("envelope")?) else {
        return Ok(AuditEvent::Error {
            context: "operation".to_owned(),
            message: format!(
                "an operation was {outcome} by {}, but its record is damaged",
                by.as_str()
            ),
        });
    };
    Ok(entry(&op, outcome, None, None, Some(by)))
}

fn event(op: &Operation, outcome: &str, passkey_id: Option<String>) -> AuditEvent {
    entry(op, outcome, passkey_id, None, None)
}

/// The entry for the owner's approval of `request`, which asks for `op`.
pub(crate) fn approved_event(op: &Operation, request: &Id, passkey_id: &str) -> AuditEvent {
    let passkey = Some(passkey_id.to_owned());
    entry(op, "approved", passkey, Some(request.clone()), None)
}

fn entry(
    op: &Operation,
    outcome: &str,
    passkey_id: Option<String>,
    request_id: Option<Id>,
    by: Option<EndedBy>,
) -> AuditEvent {
    let scope = op.scope();
    AuditEvent::ProxyOperation {
        principal: scope.principal.clone(),
        generation: scope.generation.clone(),
        operation: scope.operation.clone(),
        digest: op.digest(),
        outcome: outcome.to_owned(),
        passkey_id,
        request_id,
        by: by.map(|by| by.as_str().to_owned()),
        rule_id: None,
        revision: None,
    }
}

fn usable_now(clock: &dyn Clock) -> Result<i64, Error> {
    clock.usable_now().ok_or(Error::Unavailable)
}

/// What became of the call that the owner approved as `request`, or `None` if the ledger has
/// no row for it.
///
/// # Errors
/// Those of [`Ledger::status`].
pub(crate) async fn status_of_request(
    pool: &PgPool,
    clock: &dyn Clock,
    request: &Id,
) -> Result<Option<Status>, Error> {
    let envelope: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT envelope FROM proxy_operations WHERE request_id=$1")
            .bind(request.as_str())
            .fetch_optional(pool)
            .await?;
    let Some(envelope) = envelope else {
        return Ok(None);
    };
    let op = Operation::decode(&envelope).map_err(|_| Error::Unavailable)?;
    status_of(pool, clock, &op).await
}

/// As [`Ledger::status`].
async fn status_of(
    pool: &PgPool,
    clock: &dyn Clock,
    op: &Operation,
) -> Result<Option<Status>, Error> {
    let scope = op.scope();
    let Some(row) = sqlx::query(
        "SELECT o.phase,o.live_until,o.stopped OR c.generation IS NOT NULL AS closed
         FROM proxy_operations o
         LEFT JOIN proxy_closed c ON (c.principal,c.generation)=(o.principal,o.generation)
         WHERE o.operation=$1 AND o.digest=$2 AND o.envelope=$3",
    )
    .bind(scope.operation.as_str())
    .bind(op.digest().as_str())
    .bind(op.encode())
    .fetch_optional(pool)
    .await?
    else {
        return Ok(None);
    };
    let ends = scope.dispatch_before.min(row.try_get("live_until")?);
    Ok(Some(match row.try_get::<&str, _>("phase")? {
        "approved" if usable_now(clock)? >= ends => Status::Expired,
        "approved" if !row.try_get::<bool, _>("closed")? => Status::Approved,
        "approved" | "revoked" => Status::Revoked,
        "consumed" => Status::Uncertain,
        "completed" => Status::Completed,
        _ => return Err(Error::Unavailable),
    }))
}

/// Where the authority of a ledger row comes from.
#[derive(Clone, Copy)]
pub(crate) enum Origin<'a> {
    /// The owner approved this request.
    Request(&'a Id),
    /// It is a step of this approved deployment.
    Deployment(&'a Id),
}

impl<'a> Ledger<'a> {
    #[must_use]
    pub const fn new(state: &'a AppState) -> Self {
        Self(state)
    }

    fn now(self) -> Result<i64, Error> {
        usable_now(&*self.0.clock)
    }

    async fn record(self, tx: Tx, change: AuditEvent) -> Result<(), Error> {
        commit_recorded(&self.0.audit, tx, vec![change])
            .await
            .map_err(Error::from)
    }

    /// Record in `tx` that `op` may be sent once, before `live_until`, by the authority of
    /// `origin` and of the passkey `passkey_id`.
    ///
    /// # Errors
    /// Refuses a used, expired or closed identity. The caller must not commit `tx` then.
    pub(crate) async fn insert_approved(
        self,
        tx: &mut Tx,
        op: &Operation,
        origin: Origin<'_>,
        passkey_id: &str,
        live_until: i64,
    ) -> Result<(), Error> {
        let scope = op.scope();
        let now = self.now()?;
        if scope.audience != self.0.audience
            || scope.end_before >= FAR_FUTURE
            || live_until > scope.end_before
            || now < scope.issued
            || now >= scope.dispatch_before.min(live_until)
        {
            return Err(Error::Refused);
        }
        let rev = revision(tx, &scope.principal).await?;
        let (request, parent) = match origin {
            Origin::Request(id) => (Some(id.as_str()), None),
            Origin::Deployment(id) => (None, Some(id.as_str())),
        };
        let inserted = sqlx::query(
            "INSERT INTO proxy_operations (operation,nonce,principal,generation,revision,envelope,
                                           digest,phase,changed,passkey_id,request_id,parent,live_until)
            SELECT $1,$2,$3,$4,$5,$6,$7,'approved',$8,$9,$10,$11,$12
            WHERE NOT EXISTS (SELECT 1 FROM proxy_closed WHERE principal=$3 AND generation=$4)
            ON CONFLICT DO NOTHING",
        )
        .bind(scope.operation.as_str())
        .bind(scope.nonce.as_str())
        .bind(principal(&scope.principal))
        .bind(scope.generation.as_str())
        .bind(rev)
        .bind(op.encode())
        .bind(op.digest().as_str())
        .bind(now)
        .bind(passkey_id)
        .bind(request)
        .bind(parent)
        .bind(live_until)
        .execute(&mut **tx)
        .await?;
        if inserted.rows_affected() == 1 {
            Ok(())
        } else {
            Err(Error::Refused)
        }
    }

    /// Record in `tx`, which approves `request`, that the call in `review` may be sent.
    /// `passkey_id` is of a passkey that `tx` found enrolled, or the one that saved the rule
    /// which approves the call and ends at `rule_ends`, if it ends.
    ///
    /// # Errors
    /// Those of [`Ledger::insert_approved`].
    pub(crate) async fn approve_in(
        self,
        tx: &mut Tx,
        request: &Id,
        review: &Review,
        passkey_id: &str,
        rule_ends: Option<i64>,
    ) -> Result<(), Error> {
        let end = review.op.scope().end_before;
        let live_until = rule_ends.map_or(end, |rule| rule.min(end));
        let origin = Origin::Request(request);
        self.insert_approved(tx, &review.op, origin, passkey_id, live_until)
            .await
    }

    /// What became of this exact operation since it was approved, or `None` if it was not.
    /// A closed or expired launch never erases evidence of an uncertain dispatch.
    ///
    /// # Errors
    /// Inconsistent records and database failures.
    pub async fn status(self, op: &Operation) -> Result<Option<Status>, Error> {
        status_of(&self.0.pool, &*self.0.clock, op).await
    }

    async fn check(self, db: &mut PgConnection, op: &Operation, phase: &str) -> Result<(), Error> {
        let scope = op.scope();
        let rev = revision(db, &scope.principal).await?;
        let row = sqlx::query(
            "SELECT revision,envelope,digest,nonce,principal,generation,live_until
             FROM proxy_operations o WHERE operation=$1 AND phase=$2 AND NOT stopped
               AND NOT EXISTS (SELECT 1 FROM proxy_closed c
                               WHERE (c.principal,c.generation)=(o.principal,o.generation))",
        )
        .bind(scope.operation.as_str())
        .bind(phase)
        .fetch_optional(db)
        .await?
        .ok_or(Error::Refused)?;
        if scope.audience != self.0.audience
            || row.try_get::<i64, _>("revision")? != rev
            || row.try_get::<Vec<u8>, _>("envelope")? != op.encode()
            || row.try_get::<String, _>("digest")? != op.digest().as_str()
            || row.try_get::<String, _>("nonce")? != scope.nonce.as_str()
            || row.try_get::<String, _>("principal")? != principal(&scope.principal)
            || row.try_get::<String, _>("generation")? != scope.generation.as_str()
        {
            return Err(Error::Refused);
        }
        let now = self.now()?;
        if now < scope.issued
            || now >= scope.end_before.min(row.try_get("live_until")?)
            || (phase != "consumed" && now >= scope.dispatch_before)
        {
            return Err(Error::Refused);
        }
        Ok(())
    }

    pub(crate) async fn workflow_live(self, step: &Step) -> Result<(), Error> {
        let mut db = self.0.pool.acquire().await?;
        self.check(&mut db, step.root(), "completed").await
    }

    // Only the broker's reviewed plan can construct a Step. Losing the
    // in-memory provenance on restart makes continuation impossible.
    pub(crate) async fn approve_step(self, op: &Operation, step: &Step) -> Result<(), Error> {
        let scope = op.scope();
        let root = step.root().scope();
        if root.deployment.is_none()
            || scope.deployment != Some(step.root().digest())
            || scope.generation != root.generation
            || scope.session != root.session
            || scope.project != root.project
            || scope.repository != root.repository
            || scope.principal != root.principal
            || scope.target != root.target
            || scope.provider != root.provider
            || scope.destination != root.destination
            || scope.issued < root.issued
            || scope.end_before > root.end_before
        {
            return Err(Error::Refused);
        }
        let mut tx = begin(&self.0.pool).await?;
        self.check(&mut tx, step.root(), "completed").await?;
        let (key, live_until): (String, i64) =
            sqlx::query_as("SELECT passkey_id,live_until FROM proxy_operations WHERE operation=$1")
                .bind(root.operation.as_str())
                .fetch_one(&mut *tx)
                .await?;
        let origin = Origin::Deployment(&root.operation);
        let live_until = live_until.min(scope.end_before);
        self.insert_approved(&mut tx, op, origin, &key, live_until)
            .await?;
        let outcome = format!("deployment-approved/{}", step.root().digest());
        let approved = match by_rule::approver(&mut tx, &root.operation).await? {
            Some((rule, revision)) => {
                by_rule::with_rule(event(op, &outcome, None), (&rule, revision))
            }
            None => event(op, &outcome, Some(key)),
        };
        self.record(tx, approved).await
    }

    async fn advance(self, op: &Operation, from: &str, to: &str) -> Result<(), Error> {
        let mut tx = begin(&self.0.pool).await?;
        self.step_to(&mut tx, op, from, to).await?;
        self.record(tx, event(op, to, None)).await
    }

    /// Move `op` from phase `from` to phase `to` in `tx`. Returns the time of that.
    async fn step_to(
        self,
        tx: &mut Tx,
        op: &Operation,
        from: &str,
        to: &str,
    ) -> Result<i64, Error> {
        self.check(tx, op, from).await?;
        let now = self.now()?;
        let updated = sqlx::query(
            "UPDATE proxy_operations SET phase=$1, changed=$2, answered=($1='completed')
                WHERE operation=$3 AND phase=$4 AND NOT stopped",
        )
        .bind(to)
        .bind(now)
        .bind(op.scope().operation.as_str())
        .bind(from)
        .execute(&mut **tx)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(Error::Refused);
        }
        Ok(now)
    }

    /// Record that `op`, which was sent, is over. It gives nothing more, so this does not
    /// depend on the audit log.
    async fn complete(self, op: &Operation) -> Result<(), Error> {
        end_access(&self.0.audit, |log| self.complete_once(log, op))
            .await
            .unwrap_or(Err(Error::Unavailable))
    }

    async fn complete_once(
        self,
        log: Log,
        op: &Operation,
    ) -> Result<Result<(), Error>, RequestError> {
        let mut tx = begin(&self.0.pool).await?;
        let now = match self.step_to(&mut tx, op, "consumed", "completed").await {
            Ok(now) => now,
            Err(refused) => return Ok(Err(refused)),
        };
        commit_ending(&log, tx, vec![event(op, "completed", None)], now).await?;
        Ok(Ok(()))
    }

    /// End this caller's approved or active operation.
    ///
    /// # Errors
    /// The operation cannot be stopped or storage failed.
    pub async fn cancel(self, op: &Operation) -> Result<(), Error> {
        self.stop(op, EndedBy::Agent).await
    }

    /// End approved or active use on the owner channel, and the later steps of a
    /// deployment.
    ///
    /// # Errors
    /// The operation cannot be stopped or storage failed.
    pub async fn revoke(self, op: &Operation) -> Result<(), Error> {
        self.stop(op, EndedBy::Owner).await
    }

    async fn stop(self, op: &Operation, by: EndedBy) -> Result<(), Error> {
        let change = |log| self.stop_once(log, op, by);
        match end_access(&self.0.audit, change).await {
            Ok(true) => Ok(()),
            Ok(false) => Err(Error::Refused),
            Err(e) => Err(e.into()),
        }
    }

    /// Whether there was something to stop. When the owner revokes a deployment, a completed
    /// plan is stopped too, and with it the steps it allowed.
    async fn stop_once(self, log: Log, op: &Operation, by: EndedBy) -> Result<bool, RequestError> {
        let steps = by == EndedBy::Owner && op.scope().deployment.is_some();
        let mut tx = begin(&self.0.pool).await?;
        let now = self.0.clock.now();
        let stopped = sqlx::query(stop_those!(
            "operation=$4 AND digest=$5 AND envelope=$6
                AND (phase IN ('approved','consumed') OR ($7 AND phase='completed'))"
        ))
        .bind(now)
        .bind(over_by(now))
        .bind(by.as_str())
        .bind(op.scope().operation.as_str())
        .bind(op.digest().as_str())
        .bind(op.encode())
        .bind(steps)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(stopped) = stopped else {
            return Ok(false);
        };
        let mut events = vec![stopped_event(&stopped, by)?];
        // The same schema write lock protects approve_step and every
        // advance. Either the new child is stopped by this transaction,
        // or it finds a stopped root and is not made.
        if steps {
            let stopped = sqlx::query(stop_those!(
                "parent=$4 AND phase IN ('approved','consumed')"
            ))
            .bind(now)
            .bind(over_by(now))
            .bind(by.as_str())
            .bind(op.scope().operation.as_str())
            .fetch_all(&mut *tx)
            .await?;
            for step in &stopped {
                events.push(stopped_event(step, by)?);
            }
        }
        commit_ending(&log, tx, events, now).await?;
        Ok(true)
    }

    /// Retire a generation permanently: cancel its waiting requests, revoke what was
    /// approved, and refuse whatever races its closure.
    ///
    /// # Errors
    /// A storage failure prevents confirmation of closure.
    pub async fn close(self, who: &Principal, generation: &Id) -> Result<(), Error> {
        let cancelled =
            end_access(&self.0.audit, |log| self.close_once(log, who, generation)).await?;
        self.0.requests.reviews.end_launch(who, generation);
        for request in &cancelled {
            self.0.requests.bus().publish(request);
        }
        Ok(())
    }

    /// Returns the requests that this cancelled.
    async fn close_once(
        self,
        log: Log,
        who: &Principal,
        generation: &Id,
    ) -> Result<Vec<Id>, RequestError> {
        let mut tx = begin(&self.0.pool).await?;
        let now = self.0.clock.now();
        let actor = principal(who);
        let inserted = sqlx::query(
            "INSERT INTO proxy_closed (principal,generation) VALUES ($1,$2) ON CONFLICT DO NOTHING",
        )
        .bind(&actor)
        .bind(generation.as_str())
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() == 0 {
            return Ok(Vec::new());
        }
        let mut events = Vec::new();
        let mut cancelled = Vec::new();
        if let Principal::Agent(agent) = who {
            cancelled = cancel_launch(&mut tx, agent, generation, now).await?;
            events.extend(cancelled.iter().map(|id| AuditEvent::RequestCancelled {
                id: id.clone(),
                agent: agent.clone(),
            }));
        }
        let by = EndedBy::LaunchClosed;
        let stopped = sqlx::query(stop_those!(
            "principal=$4 AND generation=$5 AND phase IN ('approved','consumed')"
        ))
        .bind(now)
        .bind(over_by(now))
        .bind(by.as_str())
        .bind(&actor)
        .bind(generation.as_str())
        .fetch_all(&mut *tx)
        .await?;
        for operation in &stopped {
            events.push(stopped_event(operation, by)?);
        }
        events.push(AuditEvent::ProxyLaunchClosed {
            principal: who.clone(),
            generation: generation.clone(),
        });
        commit_ending(&log, tx, events, now).await?;
        Ok(cancelled)
    }

    /// End, as the broker starts, the calls that waited or were approved when its last run
    /// ended: their bytes were in its memory. Requests are cancelled and approved calls
    /// revoked.
    ///
    /// # Errors
    /// Storage failures.
    pub async fn end_lost_calls(self) -> Result<(), RequestError> {
        let cancelled = self.0.requests.cancel_lost_operations().await?;
        let revoked = end_access(&self.0.audit, |log| self.revoke_unsent_once(log)).await?;
        if cancelled + revoked > 0 {
            tracing::info!(cancelled, revoked, "ended the calls of the last run");
        }
        Ok(())
    }

    async fn revoke_unsent_once(self, log: Log) -> Result<usize, RequestError> {
        let mut tx = begin(&self.0.pool).await?;
        let now = self.0.clock.now();
        let by = EndedBy::BrokerRestarted;
        let revoked = sqlx::query(stop_those!("phase='approved'"))
            .bind(now)
            .bind(over_by(now))
            .bind(by.as_str())
            .fetch_all(&mut *tx)
            .await?;
        if revoked.is_empty() {
            return Ok(0);
        }
        let events = revoked.iter().map(|row| stopped_event(row, by));
        let events = events.collect::<Result<_, _>>()?;
        commit_ending(&log, tx, events, now).await?;
        Ok(revoked.len())
    }
}
