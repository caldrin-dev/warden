//! Broker-only authorization for one exact proxy operation. No bearer grants.
//!
//! The owner decides on an ordinary request, whose status is the only record of the
//! decision. Its approval makes the ledger row, in the same transaction, and from then on
//! the row says whether the call may be sent, was sent and is over.

use crate::{
    AppState,
    api::launch::{Review, Step},
    approver::proof::Approver,
    audit::{AuditError, AuditEvent, Log, ProxyOperation},
    identity::is_held,
    requests::{
        Clock, FAR_FUTURE, RequestError, begin, commit_recorded, is_unusable, over_by,
        revocation::{commit_ending, end_access},
    },
};
use sha2::{Digest as _, Sha256};
use sqlx::{PgConnection, PgPool, Row as _};
use warden_broker_proto::{
    AppRole, Id,
    launch::{self, LIVE_SECS},
    operation::{Digest, Operation, Principal},
};

mod by_rule;
mod dispatch;
mod ending;
mod names;
pub mod nomad;
pub mod permission;
pub mod tailscale;
pub(crate) use by_rule::approved_by_rule;
pub use dispatch::{Answer, Dispatch, Guard, Reply, Sent};
pub(crate) use ending::{
    EndedBy, ending_of, keeps_causes, stop_agent, stop_launch, stop_of_changed_key, stop_of_rule,
    stop_unsent_call,
};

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
    /// Its approval was used, and it was never sent. With the status of warden's refused
    /// login, if the provider gave one.
    NeverSent(Option<u16>),
}

/// As a launcher is told it.
impl From<Status> for launch::Status {
    fn from(status: Status) -> Self {
        match status {
            Status::Approved => Self::Approved,
            Status::Expired => Self::Expired,
            Status::Revoked => Self::Revoked,
            Status::Uncertain => Self::Uncertain,
            Status::Completed => Self::Completed,
            Status::NeverSent(status) => Self::NeverSent { status },
        }
    }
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
    #[error("operation never sent")]
    NeverSent(Option<u16>),
}

/// Why a call is refused, before the owner is asked, whose URL would not be sent as it is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "warden cannot send this URL exactly as it is written: percent-encode characters such as ' \
     (%27), and leave out the path segments . and .."
)]
pub struct Rewritten;

/// The URL of `path`, which can have a query, at `origin`, which has no slash at its end.
///
/// # Errors
/// If it would not be exactly the two together: the HTTP client takes only URLs in their normal
/// form, in which some characters are escaped.
fn address(origin: &str, path: &str) -> Result<url::Url, Rewritten> {
    let address = format!("{origin}{path}");
    url::Url::parse(&address)
        .ok()
        .filter(|url| {
            url.as_str() == address
                && url.origin().ascii_serialization() == origin
                && url.fragment().is_none()
        })
        .ok_or(Rewritten)
}

/// The digest of an adapter's policy, whose text starts with its name and version.
fn digest(policy: &str) -> Result<Digest, Error> {
    hex::encode(Sha256::digest(policy.as_bytes()))
        .parse()
        .map_err(|_| Error::Refused)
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

/// SQL for whether the lease of the launch `$generation` of `$principal` is over at `$now`.
/// Nothing of such a launch is sent, and it cannot be renewed. Agents and trusted apps have
/// launches, and no delegate has one.
macro_rules! lease_over {
    ($principal:literal, $generation:literal, $now:literal) => {
        concat!(
            "EXISTS (SELECT 1 FROM proxy_launches l WHERE l.principal = ",
            $principal,
            " AND l.generation = ",
            $generation,
            " AND l.confirmed_before <= ",
            $now,
            ")"
        )
    };
}
pub(crate) use lease_over;

/// SQL for whether the launch that the row `$row` names by `principal` and `generation` was ended
/// for good. Nothing of it is sent, whatever its lease says.
macro_rules! is_closed {
    ($row:literal) => {
        concat!(
            "EXISTS (SELECT 1 FROM proxy_closed c WHERE (c.principal, c.generation) = (",
            $row,
            ".principal, ",
            $row,
            ".generation))"
        )
    };
}
pub(crate) use is_closed;

/// SQL for whether the trusted app with the ID `$app` is a launcher at `$now`: it was not removed,
/// and it holds the role. Without that it has no live launch. As [`is_held`] has it.
macro_rules! is_launcher {
    ($app:literal, $now:literal) => {
        concat!(
            "EXISTS (SELECT 1 FROM trusted_apps app JOIN trusted_app_roles held ON held.app_id = app.id
                     WHERE app.id = ",
            $app,
            " AND app.removed_at IS NULL AND held.role = 'launcher'
                       AND held.removed_at IS NULL AND held.ends_at > ",
            $now,
            ")"
        )
    };
}
pub(crate) use is_launcher;

/// SQL for whether the row `o` of `proxy_operations` is of a trusted app that is no launcher at
/// `$now`.
macro_rules! role_over {
    ($now:literal) => {
        concat!(
            "(starts_with(o.principal, 'launcher:') AND NOT ",
            $crate::operation::is_launcher!("substr(o.principal, 10)", $now),
            ")"
        )
    };
}
pub(crate) use role_over;

/// SQL for whether the answered row `o` of `proxy_operations` is a deployment that can still
/// take steps. The provider accepted its plan, and its registration was neither refused nor
/// left unsent: no other step follows such a one, so that one is then the only step.
macro_rules! steps_left {
    () => {
        "(o.deployment AND o.http_status = 200 AND NOT
           (SELECT count(*) = 1 AND count(*) FILTER (
                WHERE c.http_status <> 200 OR c.ended_by = 'login refused') = 1
            FROM proxy_operations c WHERE c.parent = o.operation))"
    };
}
pub(crate) use steps_left;

/// SQL for whether nothing more can happen at `$now` by the approval in the row `o` of
/// `proxy_operations`: it was answered and has no steps left, it was ended, its time is over,
/// or its launch, its agent or the role of its app is. The ledger, Access and History all go by
/// this. What is left of the name of a delegate or an app without six characters is no agent's.
macro_rules! is_over {
    ($now:literal) => {
        concat!(
            "(o.stopped OR (o.phase = 'completed' AND NOT ",
            $crate::operation::steps_left!(),
            ") OR o.live_until <= ",
            $now,
            " OR ",
            $crate::operation::is_closed!("o"),
            " OR EXISTS (SELECT 1 FROM agents a
                         WHERE a.name = substr(o.principal, 7) AND a.revoked_at IS NOT NULL)
              OR ",
            $crate::operation::lease_over!("o.principal", "o.generation", $now),
            " OR ",
            $crate::operation::role_over!($now),
            ")"
        )
    };
}
pub(crate) use is_over;

/// How the tables of operations name `who`.
pub(crate) fn principal(who: &Principal) -> String {
    match who {
        Principal::Agent(name) => format!("agent:{name}"),
        Principal::Delegate(name) => format!("delegate:{name}"),
        Principal::Launcher(app) => format!("launcher:{app}"),
    }
}

// The namespaces of principals remain separate even when names coincide.
// Enrollment, policy replacement and revocation share the broker write lock.
// An app counts only while it is a launcher at `now`.
async fn revision(db: &mut PgConnection, who: &Principal, now: i64) -> Result<i64, Error> {
    let value = match who {
        Principal::Agent(name) => sqlx::query_scalar("SELECT 0::bigint FROM agents WHERE name=$1 AND revoked_at IS NULL")
            .bind(name.as_str()).fetch_optional(db).await?,
        Principal::Delegate(name) => sqlx::query_scalar("SELECT COALESCE(l.revision,0) FROM delegates d LEFT JOIN delegate_limits l ON l.delegate=d.name WHERE d.name=$1 AND d.revoked IS NULL")
            .bind(name.as_str()).fetch_optional(db).await?,
        Principal::Launcher(app) => is_held(db, app, AppRole::Launcher, now).await?.then_some(0),
    };
    value.ok_or(Error::Refused)
}

/// When the lease of the launch `generation` of the trusted app `app` ends, if the launch is live at
/// `now`: it is in the records, began, was not closed, its lease goes on, and the app is a
/// launcher. Whatever gives something by an app's launch asks this in its own write transaction, as
/// the end of the launch or of the role then waits for it. An unusable `now` gives `None`.
///
/// # Errors
/// Storage failures.
pub(crate) async fn live_app_lease(
    db: &mut PgConnection,
    app: &Id,
    generation: &Id,
    now: i64,
) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar(concat!(
        "SELECT l.confirmed_before FROM proxy_launches l
         WHERE l.principal = 'launcher:' || $1 AND l.generation = $2
             AND l.started <= $3 AND l.confirmed_before > $3 AND NOT ",
        is_closed!("l"),
        " AND ",
        is_launcher!("$1", "$3"),
    ))
    .bind(app.as_str())
    .bind(generation.as_str())
    .bind(now)
    .fetch_optional(db)
    .await
}

fn event(op: &Operation, outcome: &str, approver: Option<&Approver>) -> AuditEvent {
    entry(op, outcome, approver, None, None)
}

/// The entry for the provider's answer to `op`, with the HTTP status `answered`.
fn answered_event(op: &Operation, answered: u16) -> AuditEvent {
    let mut event = event(op, "completed", None);
    if let AuditEvent::ProxyOperation(changed) = &mut event {
        changed.http_status = Some(answered);
    }
    event
}

/// The entry for the owner's approval of `request`, which asks for `op`.
pub(crate) fn approved_event(op: &Operation, request: &Id, approver: &Approver) -> AuditEvent {
    entry(op, "approved", Some(approver), Some(request.clone()), None)
}

fn entry(
    op: &Operation,
    outcome: &str,
    approver: Option<&Approver>,
    request_id: Option<Id>,
    by: Option<EndedBy>,
) -> AuditEvent {
    let scope = op.scope();
    AuditEvent::ProxyOperation(ProxyOperation {
        principal: scope.principal.clone(),
        generation: scope.generation.clone(),
        operation: scope.operation.clone(),
        digest: op.digest(),
        outcome: outcome.to_owned(),
        passkey_id: approver.and_then(Approver::passkey_id).map(str::to_owned),
        approver_device_id: approver.and_then(Approver::device_id).cloned(),
        request_id,
        by: by.map(|by| by.as_str().to_owned()),
        rule_id: None,
        revision: None,
        http_status: None,
    })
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
    let now = clock.now();
    let Some(row) = sqlx::query(concat!(
        "SELECT o.phase, o.ended_by, o.login_status, o.live_until <= $4 AS expired, ",
        is_over!("$4"),
        " AS is_over FROM proxy_operations o
         WHERE o.operation=$1 AND o.digest=$2 AND o.envelope=$3",
    ))
    .bind(scope.operation.as_str())
    .bind(op.digest().as_str())
    .bind(op.encode())
    .bind(over_by(now))
    .fetch_optional(pool)
    .await?
    else {
        return Ok(None);
    };
    Ok(Some(match row.try_get::<&str, _>("phase")? {
        // An unusable clock cannot tell whether its time is over.
        "approved" if is_unusable(now) => return Err(Error::Unavailable),
        "approved" if row.try_get("expired")? => Status::Expired,
        "approved" if row.try_get("is_over")? => Status::Revoked,
        "approved" => Status::Approved,
        "revoked" if row.try_get::<Option<&str>, _>("ended_by")? == Some("login refused") => {
            let status: Option<i64> = row.try_get("login_status")?;
            let status = status.map(u16::try_from).transpose();
            Status::NeverSent(status.map_err(|_| Error::Unavailable)?)
        }
        "revoked" => Status::Revoked,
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
    /// The owner approved this request of a trusted app, whose project may ask for the call by the
    /// enrolment with this revision. The caller found both in the transaction of the row.
    Call { request: &'a Id, revision: i64 },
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
    /// `origin` and of `approver`.
    ///
    /// # Errors
    /// Refuses a used or expired identity, one whose launch was closed or not renewed, and one of
    /// an app whose launch is not live.
    /// The caller must not commit `tx` then.
    pub(crate) async fn insert_approved(
        self,
        tx: &mut Tx,
        op: &Operation,
        origin: Origin<'_>,
        approver: &Approver,
        live_until: i64,
    ) -> Result<(), Error> {
        let scope = op.scope();
        let now = self.now()?;
        if scope.audience != self.0.audience
            || scope.end_before >= FAR_FUTURE
            // From here on, `live_until` alone says when the operation is over.
            || live_until > scope.end_before
            || now < scope.issued
            || now >= scope.dispatch_before.min(live_until)
        {
            return Err(Error::Refused);
        }
        let rev = revision(tx, &scope.principal, now).await?;
        let is_live = match &scope.principal {
            Principal::Launcher(app) => live_app_lease(tx, app, &scope.generation, now)
                .await?
                .is_some(),
            // The routes of `warden launch` look up its launch, and the statement below refuses
            // one that ended since. A delegate has no launch.
            Principal::Agent(_) | Principal::Delegate(_) => true,
        };
        if !is_live {
            return Err(Error::Refused);
        }
        let (request, parent, rev) = match origin {
            Origin::Request(id) => (Some(id.as_str()), None, rev),
            // [`Ledger::check`] knows no revision of an app, so it refuses to send such a row.
            Origin::Call { request, revision } => (Some(request.as_str()), None, revision),
            Origin::Deployment(id) => (None, Some(id.as_str()), rev),
        };
        let inserted = sqlx::query(concat!(
            "INSERT INTO proxy_operations (operation,nonce,principal,generation,revision,envelope,
                                           digest,phase,changed,passkey_id,approver_device_id,
                                           request_id,parent,live_until,deployment)
            SELECT $1,$2,$3,$4,$5,$6,$7,'approved',$8,$9,$10,$11,$12,$13,$14
            WHERE NOT EXISTS (SELECT 1 FROM proxy_closed WHERE principal=$3 AND generation=$4)
            AND NOT ",
            lease_over!("$3", "$4", "$8"),
            " ON CONFLICT DO NOTHING",
        ))
        .bind(scope.operation.as_str())
        .bind(scope.nonce.as_str())
        .bind(principal(&scope.principal))
        .bind(scope.generation.as_str())
        .bind(rev)
        .bind(op.encode())
        .bind(op.digest().as_str())
        .bind(now)
        .bind(approver.passkey_id())
        .bind(approver.device_id().map(Id::as_str))
        .bind(request)
        .bind(parent)
        .bind(live_until)
        .bind(request.is_some() && scope.deployment.is_some())
        .execute(&mut **tx)
        .await?;
        if inserted.rows_affected() == 1 {
            Ok(())
        } else {
            Err(Error::Refused)
        }
    }

    /// Record in `tx`, which approves `request`, that the call in `review` may be sent within
    /// [`LIVE_SECS`]. `approver` is one that `tx` found enrolled, or the one that saved the rule
    /// which approves the call and ends at `rule_ends`, if it ends. Returns when the call is over.
    ///
    /// # Errors
    /// Those of [`Ledger::insert_approved`].
    pub(crate) async fn approve_in(
        self,
        tx: &mut Tx,
        request: &Id,
        review: &Review,
        approver: &Approver,
        rule_ends: Option<i64>,
    ) -> Result<i64, Error> {
        let live_until = self
            .now()?
            .saturating_add(LIVE_SECS)
            .min(review.op.scope().end_before)
            .min(rule_ends.unwrap_or(i64::MAX));
        let origin = Origin::Request(request);
        self.insert_approved(tx, &review.op, origin, approver, live_until)
            .await?;
        Ok(live_until)
    }

    /// As [`Ledger::approve_in`], for the call `op` that a trusted app asks for by `origin`.
    ///
    /// # Errors
    /// Those of [`Ledger::insert_approved`].
    pub(crate) async fn approve_call_in(
        self,
        tx: &mut Tx,
        op: &Operation,
        origin: Origin<'_>,
        approver: &Approver,
    ) -> Result<(), Error> {
        let live_until = self.now()?.saturating_add(LIVE_SECS);
        let live_until = live_until.min(op.scope().end_before);
        self.insert_approved(tx, op, origin, approver, live_until)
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

    /// Refuse `op` unless it is in `phase`, its agent and its launch are live and its time is
    /// not over. Returns when that is.
    async fn check(self, db: &mut PgConnection, op: &Operation, phase: &str) -> Result<i64, Error> {
        let scope = op.scope();
        let rev = revision(db, &scope.principal, self.now()?).await?;
        let row = sqlx::query(concat!(
            "SELECT revision,envelope,digest,nonce,principal,generation,live_until
             FROM proxy_operations o WHERE operation=$1 AND phase=$2 AND NOT ",
            is_over!("$3"),
        ))
        .bind(scope.operation.as_str())
        .bind(phase)
        .bind(self.now()?)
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
        let live_until = row.try_get("live_until")?;
        // One that was sent goes on to its end. The broker sets no earlier `dispatch_before`.
        if now < scope.issued
            || now >= live_until
            || (phase != "consumed" && now >= scope.dispatch_before)
        {
            return Err(Error::Refused);
        }
        Ok(live_until)
    }

    pub(crate) async fn workflow_live(self, step: &Step) -> Result<(), Error> {
        let mut db = self.0.pool.acquire().await?;
        self.check(&mut db, step.root(), "completed").await?;
        Ok(())
    }

    // Only the broker's reviewed plan can construct a Step. Losing the
    // in-memory provenance on restart makes continuation impossible.
    pub(crate) async fn approve_step(self, op: &Operation, step: &Step) -> Result<(), Error> {
        let scope = op.scope();
        let root = step.root().scope();
        // A step is on a target, as its deployment is.
        let on_target = scope.on_target().ok_or(Error::Refused)?;
        if root.deployment.is_none()
            || scope.deployment != Some(step.root().digest())
            || scope.generation != root.generation
            || scope.session != root.session
            || scope.project != root.project
            || scope.repository != root.repository
            || scope.principal != root.principal
            || root.on_target() != Some(on_target)
            || scope.destination != root.destination
            || scope.issued < root.issued
            || scope.end_before > root.end_before
        {
            return Err(Error::Refused);
        }
        let mut tx = begin(&self.0.pool).await?;
        let live_until = self.check(&mut tx, step.root(), "completed").await?;
        let signer = sqlx::query(
            "SELECT passkey_id, approver_device_id FROM proxy_operations WHERE operation=$1",
        )
        .bind(root.operation.as_str())
        .fetch_one(&mut *tx)
        .await?;
        let signer = Approver::stored(&signer)?;
        let origin = Origin::Deployment(&root.operation);
        let live_until = live_until.min(scope.end_before);
        self.insert_approved(&mut tx, op, origin, &signer, live_until)
            .await?;
        let outcome = format!("deployment-approved/{}", step.root().digest());
        let approved = match by_rule::approver(&mut tx, &root.operation).await? {
            Some((rule, revision)) => {
                by_rule::with_rule(event(op, &outcome, None), (&rule, revision))
            }
            None => event(op, &outcome, Some(&signer)),
        };
        self.record(tx, approved).await
    }

    /// Spend the approval of `op`. Returns when its time is over.
    async fn spend(self, op: &Operation) -> Result<i64, Error> {
        let mut tx = begin(&self.0.pool).await?;
        let live_until = self.advance(&mut tx, op, None).await?;
        self.record(tx, event(op, "consumed", None)).await?;
        Ok(live_until)
    }

    /// Move `op` on in `tx`: from approved to consumed, or from consumed to completed if the
    /// provider `answered` it with this HTTP status. Returns when its time is over.
    async fn advance(
        self,
        tx: &mut Tx,
        op: &Operation,
        answered: Option<u16>,
    ) -> Result<i64, Error> {
        let (from, to) = match answered {
            None => ("approved", "consumed"),
            Some(_) => ("consumed", "completed"),
        };
        let live_until = self.check(tx, op, from).await?;
        let updated = sqlx::query(
            "UPDATE proxy_operations SET phase=$1, changed=$2, http_status=$3
                WHERE operation=$4 AND phase=$5 AND NOT stopped",
        )
        .bind(to)
        .bind(self.now()?)
        .bind(answered.map(i64::from))
        .bind(op.scope().operation.as_str())
        .bind(from)
        .execute(&mut **tx)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(Error::Refused);
        }
        Ok(live_until)
    }

    /// Record that `op`, which was sent, is over, and the HTTP status that the provider
    /// `answered`. It gives nothing more, so this does not depend on the audit log.
    async fn complete(self, op: &Operation, answered: u16) -> Result<(), Error> {
        end_access(&self.0.audit, |log| self.complete_once(log, op, answered))
            .await
            .unwrap_or(Err(Error::Unavailable))
    }

    async fn complete_once(
        self,
        log: Log,
        op: &Operation,
        answered: u16,
    ) -> Result<Result<(), Error>, RequestError> {
        let mut tx = begin(&self.0.pool).await?;
        if let Err(refused) = self.advance(&mut tx, op, Some(answered)).await {
            return Ok(Err(refused));
        }
        let now = self.0.clock.now();
        commit_ending(&log, tx, vec![answered_event(op, answered)], now).await?;
        Ok(Ok(()))
    }

    /// Record that the spent `op` was never sent, as warden's own login failed. `status` is
    /// that of the provider's refusal, if it gave one.
    async fn never_sent(self, op: &Operation, status: Option<u16>) -> Result<(), Error> {
        end_access(&self.0.audit, |log| self.never_sent_once(log, op, status))
            .await
            .unwrap_or(Err(Error::Unavailable))
    }

    async fn never_sent_once(
        self,
        log: Log,
        op: &Operation,
        status: Option<u16>,
    ) -> Result<Result<(), Error>, RequestError> {
        let mut tx = begin(&self.0.pool).await?;
        let now = self.0.clock.now();
        let by = EndedBy::LoginRefused;
        // One that was stopped meanwhile keeps what stopped it.
        let ended = sqlx::query(
            "UPDATE proxy_operations SET phase='revoked', stopped=true, changed=$1,
                 ended_by=$2, login_status=$3
             WHERE operation=$4 AND digest=$5 AND envelope=$6 AND phase='consumed'
                 AND NOT stopped",
        )
        .bind(now)
        .bind(by.as_str())
        .bind(status.map(i64::from))
        .bind(op.scope().operation.as_str())
        .bind(op.digest().as_str())
        .bind(op.encode())
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if ended != 1 {
            return Ok(Err(Error::Refused));
        }
        let mut event = entry(op, "never-sent", None, None, Some(by));
        if let AuditEvent::ProxyOperation(changed) = &mut event {
            changed.http_status = status;
        }
        commit_ending(&log, tx, vec![event], now).await?;
        Ok(Ok(()))
    }
}
