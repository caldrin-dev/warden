//! Broker-only authorization for one exact proxy operation. No bearer grants.
//!
//! Handlers must authenticate the launch before constructing a scope. Only
//! the owner's listener may call the decision methods. An approval ceremony
//! cannot be substituted for a grant, automatic rule or controller decision.

use crate::{
    AppState,
    approval::passkeys::PasskeyError,
    audit::AuditEvent,
    requests::{AuditOutcome, FAR_FUTURE, begin, revocation::commit_with_entries},
};
use sqlx::{PgConnection, Postgres, Row as _, Transaction};
use warden_broker_proto::{
    Id,
    operation::{Operation, Principal, Request, Scope},
};
use webauthn_rs::prelude::{PublicKeyCredential, RequestChallengeResponse};

mod dispatch;
pub mod nomad;
pub use dispatch::{Dispatch, Guard};

type Tx = Transaction<'static, Postgres>;

/// A consumed operation stays uncertain after an interrupted send. Only a
/// confirmed upstream response can move it to completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pending,
    Approved,
    Expired,
    Denied,
    Cancelled,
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
    #[error("owner authentication failed")]
    Authentication(#[from] PasskeyError),
}

impl From<sqlx::Error> for Error {
    fn from(_: sqlx::Error) -> Self {
        Self::Unavailable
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

fn event(op: &Operation, outcome: &str, passkey_id: Option<String>) -> AuditEvent {
    let scope = op.scope();
    AuditEvent::ProxyOperation {
        principal: scope.principal.clone(),
        generation: scope.generation.clone(),
        operation: scope.operation.clone(),
        digest: op.digest(),
        outcome: outcome.to_owned(),
        passkey_id,
    }
}

impl<'a> Ledger<'a> {
    #[must_use]
    pub const fn new(state: &'a AppState) -> Self {
        Self(state)
    }

    fn now(self) -> Result<i64, Error> {
        self.0.clock.usable_now().ok_or(Error::Unavailable)
    }

    async fn record(
        self,
        tx: Tx,
        change: AuditEvent,
        now: i64,
        granting: bool,
    ) -> Result<(), Error> {
        let entries = commit_with_entries(tx, vec![change], now)
            .await
            .map_err(|_| Error::Unavailable)?;
        // Revocation must never depend on a responsive audit volume. A send must.
        if granting
            && (self.0.requests.settle_entries(&entries).await != AuditOutcome::Recorded
                || self.0.requests.outcome_of(&entries).await != AuditOutcome::Recorded)
        {
            return Err(Error::Unavailable);
        }
        Ok(())
    }

    /// Create a pending operation from trusted launch and policy state.
    ///
    /// # Errors
    /// Refuses invalid, reused, unregistered or closed identities.
    pub async fn create(self, scope: &Scope, request: Request<'_>) -> Result<Operation, Error> {
        if scope.audience != self.0.audience || scope.end_before >= FAR_FUTURE {
            return Err(Error::Refused);
        }
        let mut tx = begin(&self.0.pool).await?;
        let rev = revision(&mut tx, &scope.principal).await?;
        let now = self.now()?;
        let op = Operation::bind(scope, request, now).map_err(|_| Error::Refused)?;
        let inserted = sqlx::query(
            "INSERT INTO proxy_operations (operation,nonce,principal,generation,revision,envelope,digest,phase,changed)
            SELECT $1,$2,$3,$4,$5,$6,$7,'pending',$8
            WHERE NOT EXISTS (SELECT 1 FROM proxy_closed WHERE principal=$3 AND generation=$4)
            ON CONFLICT DO NOTHING")
            .bind(scope.operation.as_str()).bind(scope.nonce.as_str())
            .bind(principal(&scope.principal)).bind(scope.generation.as_str())
            .bind(rev).bind(op.encode()).bind(op.digest().as_str()).bind(now)
            .execute(&mut *tx).await?;
        if inserted.rows_affected() != 1 {
            return Err(Error::Refused);
        }
        self.record(tx, event(&op, "pending", None), now, true)
            .await?;
        Ok(op)
    }

    /// Return durable state for this exact commitment. A closed or expired
    /// launch never erases evidence of an uncertain dispatch.
    ///
    /// # Errors
    /// Unknown or inconsistent records and database failures.
    pub async fn status(self, op: &Operation) -> Result<Status, Error> {
        let scope = op.scope();
        let phase: String = sqlx::query_scalar(
            "SELECT phase FROM proxy_operations WHERE operation=$1 AND digest=$2 AND envelope=$3",
        )
        .bind(scope.operation.as_str())
        .bind(op.digest().as_str())
        .bind(op.encode())
        .fetch_optional(&self.0.pool)
        .await?
        .ok_or(Error::Refused)?;
        match phase.as_str() {
            "pending" | "approving" | "approved" if self.now()? >= scope.dispatch_before => {
                Ok(Status::Expired)
            }
            "pending" | "approving" => Ok(Status::Pending),
            "approved" => Ok(Status::Approved),
            "consumed" => Ok(Status::Uncertain),
            "completed" => Ok(Status::Completed),
            "denied" => Ok(Status::Denied),
            "cancelled" => Ok(Status::Cancelled),
            "revoked" => Ok(Status::Revoked),
            _ => Err(Error::Unavailable),
        }
    }

    async fn check(self, db: &mut PgConnection, op: &Operation, phase: &str) -> Result<(), Error> {
        let scope = op.scope();
        let rev = revision(db, &scope.principal).await?;
        let row = sqlx::query(
            "SELECT revision,envelope,digest,nonce,principal,generation FROM proxy_operations
            WHERE operation=$1 AND phase=$2 AND NOT stopped",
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
            || now >= scope.end_before
            || (phase != "consumed" && now >= scope.dispatch_before)
        {
            return Err(Error::Refused);
        }
        Ok(())
    }

    pub(crate) async fn workflow_live(self, step: &crate::api::launch::Step) -> Result<(), Error> {
        let mut db = self.0.pool.acquire().await?;
        self.check(&mut db, step.root(), "completed").await
    }

    // Only the broker's reviewed plan can construct a Step. Losing the
    // in-memory provenance on restart makes continuation impossible.
    pub(crate) async fn approve_step(
        self,
        op: &Operation,
        step: &crate::api::launch::Step,
    ) -> Result<(), Error> {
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
        self.check(&mut tx, op, "pending").await?;
        let now = self.now()?;
        let key: String = sqlx::query_scalar(
            "UPDATE proxy_operations child
            SET phase='approving',changed=$1,passkey_id=parent.passkey_id,parent=parent.operation
            FROM proxy_operations parent
            WHERE child.operation=$2 AND child.phase='pending' AND NOT child.stopped
            AND parent.operation=$3 AND parent.phase='completed' AND NOT parent.stopped
            RETURNING child.passkey_id",
        )
        .bind(now)
        .bind(scope.operation.as_str())
        .bind(root.operation.as_str())
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error::Refused)?;
        let outcome = format!("deployment-approved/{}", step.root().digest());
        self.record(tx, event(op, &outcome, Some(key)), now, true)
            .await?;
        self.advance(op, "approving", "approved", None).await
    }

    /// Start an owner ceremony for the exact operation reviewed.
    ///
    /// # Errors
    /// Refuses stale or replaced operations and unavailable passkeys.
    pub async fn begin(self, op: &Operation) -> Result<(Id, RequestChallengeResponse), Error> {
        let mut db = self.0.pool.acquire().await?;
        self.check(&mut db, op, "pending").await?;
        drop(db);
        Ok(self.0.passkeys.begin_operation(op.digest()).await?)
    }

    /// Finish once. Only the passkey verified by this broker can approve.
    ///
    /// # Errors
    /// A changed operation, expired ceremony or competing decision is refused.
    pub async fn approve(
        self,
        op: &Operation,
        id: &Id,
        credential: &PublicKeyCredential,
    ) -> Result<(), Error> {
        let passkey = self
            .0
            .passkeys
            .finish_operation(id, &op.digest(), credential)
            .await?;
        // Never publish spendable authority until the passkey decision is
        // durable in the independent audit log. A crash leaves it inert.
        self.advance(op, "pending", "approving", Some(passkey))
            .await?;
        self.advance(op, "approving", "approved", None).await
    }

    async fn advance(
        self,
        op: &Operation,
        from: &str,
        to: &str,
        key: Option<String>,
    ) -> Result<(), Error> {
        let mut tx = begin(&self.0.pool).await?;
        self.check(&mut tx, op, from).await?;
        let now = self.now()?;
        let updated = sqlx::query(
            "UPDATE proxy_operations SET phase=$1, changed=$2, passkey_id=COALESCE($3,passkey_id)
            WHERE operation=$4 AND phase=$5 AND NOT stopped",
        )
        .bind(to)
        .bind(now)
        .bind(&key)
        .bind(op.scope().operation.as_str())
        .bind(from)
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(Error::Refused);
        }
        if to == "approved" {
            tx.commit().await?;
            return Ok(());
        }
        let outcome = if to == "approving" { "approved" } else { to };
        self.record(tx, event(op, outcome, key), now, to != "completed")
            .await
    }

    /// Refuse a pending operation on the owner channel.
    ///
    /// # Errors
    /// The exact operation is no longer pending or storage failed.
    pub async fn deny(self, op: &Operation) -> Result<(), Error> {
        self.stop(op, "denied").await
    }

    /// Cancel this caller's operation on disconnect.
    ///
    /// # Errors
    /// The operation cannot be stopped or storage failed.
    pub async fn cancel(self, op: &Operation) -> Result<(), Error> {
        self.stop(op, "cancelled").await
    }

    /// End pending, approved or active use on the owner channel.
    ///
    /// # Errors
    /// The operation cannot be stopped or storage failed.
    pub async fn revoke(self, op: &Operation) -> Result<(), Error> {
        self.stop(op, "revoked").await
    }

    async fn stop(self, op: &Operation, reason: &str) -> Result<(), Error> {
        let mut tx = begin(&self.0.pool).await?;
        let now = self.0.clock.now();
        let updated = sqlx::query(
            "UPDATE proxy_operations SET stopped=true, changed=$1,
            phase=CASE WHEN phase='consumed' THEN phase ELSE $2 END
            WHERE operation=$3 AND digest=$4 AND envelope=$5 AND NOT stopped
            AND (phase IN ('pending','approving') OR ($2!='denied' AND phase IN ('approved','consumed'))
            OR ($6 AND $2='revoked' AND phase='completed'))",
        )
        .bind(now)
        .bind(reason)
        .bind(op.scope().operation.as_str())
        .bind(op.digest().as_str())
        .bind(op.encode())
        .bind(op.scope().deployment.is_some())
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(Error::Refused);
        }
        // The same schema write lock protects approve_step and every
        // advance. Either the new child is stopped by this transaction,
        // or it sees a stopped root before it can enter approving.
        if reason == "revoked" && op.scope().deployment.is_some() {
            sqlx::query(
                "UPDATE proxy_operations SET stopped=true, changed=$1,
                phase=CASE WHEN phase='consumed' THEN phase ELSE 'revoked' END
                WHERE parent=$2 AND NOT stopped AND phase IN ('approving','approved','consumed')",
            )
            .bind(now)
            .bind(op.scope().operation.as_str())
            .execute(&mut *tx)
            .await?;
        }
        self.record(tx, event(op, reason, None), now, false).await
    }

    /// Retire a generation permanently, including requests racing its closure.
    ///
    /// # Errors
    /// A storage failure prevents confirmation of closure.
    pub async fn close(self, who: &Principal, generation: &Id) -> Result<(), Error> {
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
            return Ok(());
        }
        sqlx::query("UPDATE proxy_operations SET stopped=true, changed=$1,
            phase=CASE WHEN phase='consumed' THEN phase ELSE 'revoked' END
            WHERE principal=$2 AND generation=$3 AND NOT stopped AND phase IN ('pending','approving','approved','consumed')")
            .bind(now).bind(actor).bind(generation.as_str()).execute(&mut *tx).await?;
        self.record(
            tx,
            AuditEvent::ProxyLaunchClosed {
                principal: who.clone(),
                generation: generation.clone(),
            },
            now,
            false,
        )
        .await
    }
}
