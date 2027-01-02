//! How a state change is made: on its own task, in a write transaction that
//! [`begin`] opens.
//!
//! A change that gives access commits with its audit entries, in one transaction that
//! [`commit_recorded`] ends: neither can exist without the other. An
//! [`AuditLog::append`] never runs while its caller has a write transaction open: it
//! takes the write lock too, so it would wait for that caller until it gives up after
//! 5 s. A change that ends access does not depend on the log: see
//! [`super::revocation`].
//!
//! The write lock is the database's, so whatever holds it holds up every other writer,
//! a revocation included. Nothing slow is awaited in a write transaction: no network
//! call, no read of the secret backend and no notification.

use std::ops::{Deref, DerefMut};
use std::time::Duration;

use sqlx::postgres::{PgDatabaseError, PgSeverity};
use sqlx::{PgConnection, PgPool};

use super::RequestError;
use crate::audit::{AuditError, AuditEvent, AuditLog, Checkout, GRACE, STATEMENT_WAIT};
use crate::background::Background;
use crate::limit::Limit;

/// Run `work`, a state transition or a read whose answer is kept, to completion on
/// its own task among those of `background`, so neither dropping the caller (for example
/// a disconnected HTTP client) nor a clean stop of the broker ends it halfway.
pub(crate) async fn detached<T>(
    background: &Background,
    work: impl Future<Output = Result<T, RequestError>> + Send + 'static,
) -> Result<T, RequestError>
where
    T: Send + 'static,
{
    background
        .spawn(work)
        .await
        .map_err(|_| RequestError::Internal("detached task failed"))?
}

/// A write transaction, which holds the write lock until it ends.
///
/// Its connection goes back to the pool only once the database has said that the
/// transaction is over. Otherwise it is closed, which has the database roll back and let
/// go of the lock.
///
/// sqlx does not know of this transaction. A savepoint in it is made with the statement
/// `SAVEPOINT`, never with [`sqlx::Connection::begin`], which would end all of it.
pub(crate) struct WriteTx {
    /// `None` only once the transaction is being ended.
    conn: Option<Checkout>,
}

/// Why a commit failed. This alone decides whether it is known that nothing was changed:
/// the errors made from it keep that apart as [`AuditError::CommitUnknown`].
#[derive(Debug, thiserror::Error)]
pub(crate) enum CommitError {
    /// The database answered that it did not commit, so nothing was changed.
    #[error("database error: {0}")]
    Refused(#[source] sqlx::Error),
    /// The database did not say what became of it, so the change may have been made.
    #[error("{}", AuditError::CommitUnknown)]
    Unknown,
}

impl From<sqlx::Error> for CommitError {
    /// `e` is what came back for a commit that was sent.
    fn from(e: sqlx::Error) -> Self {
        // Any other severity is of a server that ends the session or fails, perhaps once the
        // commit was on its disk.
        let is_refusal = e
            .as_database_error()
            .and_then(|answer| answer.try_downcast_ref::<PgDatabaseError>())
            .is_some_and(|answer| matches!(answer.severity(), PgSeverity::Error));
        if is_refusal {
            Self::Refused(e)
        } else {
            tracing::error!(error = %e, "the database did not confirm a commit");
            Self::Unknown
        }
    }
}

impl From<CommitError> for AuditError {
    fn from(e: CommitError) -> Self {
        match e {
            CommitError::Refused(e) => e.into(),
            CommitError::Unknown => Self::CommitUnknown,
        }
    }
}

impl From<CommitError> for RequestError {
    fn from(e: CommitError) -> Self {
        match e {
            CommitError::Refused(e) => e.into(),
            CommitError::Unknown => AuditError::CommitUnknown.into(),
        }
    }
}

/// Ends a transaction. The limit on statements goes first: a server that ends its wait for a
/// standby reports a commit that the standby may lack. In a transaction where a statement
/// failed, that first statement is an error, where a commit alone would roll back and
/// report success.
const COMMIT: &str = "SET LOCAL statement_timeout = 0; COMMIT";

impl WriteTx {
    /// Commit, and return the connection to its pool. See [`WriteTx::commit_within`].
    ///
    /// # Errors
    /// Those of [`WriteTx::commit_within`].
    pub(crate) async fn commit(self) -> Result<(), CommitError> {
        self.commit_within(STATEMENT_WAIT).await
    }

    /// Commit, and return the connection to its pool. Give up a little after `wait`: the
    /// connection is then closed, but a server that waits for a standby goes on with the
    /// commit, and keeps the write lock until it is done.
    ///
    /// # Errors
    /// [`CommitError`] says whether it is known that nothing was changed. The connection is
    /// closed.
    pub(crate) async fn commit_within(self, wait: Duration) -> Result<(), CommitError> {
        let committing = tokio::time::timeout(wait + GRACE, self.end(COMMIT));
        let late = |_| sqlx::Error::Io(std::io::ErrorKind::TimedOut.into());
        // Outside the limit: the change is made by now.
        if let Some(conn) = committing.await.map_err(late)?? {
            conn.give_back().await;
        }
        Ok(())
    }

    /// Roll back now, and not a little later as when this is dropped.
    ///
    /// # Errors
    /// The database failed. The connection is closed, which rolls back too.
    pub(crate) async fn rollback(self) -> Result<(), sqlx::Error> {
        if let Some(conn) = self.end("ROLLBACK").await? {
            conn.give_back().await;
        }
        Ok(())
    }

    /// Close the connection. This is all that can be done with one that did not answer.
    pub(crate) fn close(mut self) {
        drop(self.conn.take());
    }

    /// End the transaction with `statement`. Returns the connection, which is idle.
    async fn end(mut self, statement: &'static str) -> Result<Option<Checkout>, sqlx::Error> {
        match self.conn.take() {
            Some(conn) => finish(conn, statement).await.map(Some),
            None => Ok(None),
        }
    }
}

/// End the transaction on `conn` with `statement`. A failure, or dropping the returned
/// future, closes the connection.
async fn finish(mut conn: Checkout, statement: &'static str) -> Result<Checkout, sqlx::Error> {
    sqlx::raw_sql(statement).execute(&mut *conn).await?;
    Ok(conn)
}

impl Deref for WriteTx {
    type Target = PgConnection;

    #[expect(
        clippy::expect_used,
        reason = "only what consumes or drops this takes the connection"
    )]
    fn deref(&self) -> &PgConnection {
        self.conn.as_ref().expect("the transaction is open")
    }
}

impl DerefMut for WriteTx {
    #[expect(
        clippy::expect_used,
        reason = "only what consumes or drops this takes the connection"
    )]
    fn deref_mut(&mut self) -> &mut PgConnection {
        self.conn.as_mut().expect("the transaction is open")
    }
}

impl Drop for WriteTx {
    /// Roll back in the background, so that a change that was refused does not cost a
    /// connection. Outside a runtime the connection is closed: see [`Checkout`].
    fn drop(&mut self) {
        let Some(conn) = self.conn.take() else { return };
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                match tokio::time::timeout(LOCK_WAIT, finish(conn, "ROLLBACK")).await {
                    Ok(Ok(conn)) => conn.give_back().await,
                    Ok(Err(e)) => {
                        tracing::warn!(error = %e, "a rollback failed; connection closed");
                    }
                    Err(_) => tracing::warn!("a rollback hung; connection closed"),
                }
            });
        }
    }
}

/// Start a write transaction that takes the write lock up front, so
/// concurrent writers queue. Waiting over 5 s for a connection or for any lock is an
/// error, so that a writer that is stuck does not hang the others. The database also ends
/// it if one statement, or the time between two, takes over [`HOLD_WAIT`].
pub(crate) async fn begin(pool: &PgPool) -> Result<WriteTx, sqlx::Error> {
    let mut tx = WriteTx {
        conn: Some(Checkout::new(pool).await?),
    };
    let hold = HOLD_WAIT.as_millis();
    let start = format!(
        "BEGIN; SET LOCAL statement_timeout = {hold}; \
         SET LOCAL idle_in_transaction_session_timeout = {hold}"
    );
    let opening = async {
        // A number is all that is put in it.
        sqlx::raw_sql(sqlx::AssertSqlSafe(start))
            .execute(&mut *tx)
            .await?;
        lock_writes(&mut tx).await
    };
    // The database ends the wait for the lock itself, unless it does not answer at all.
    match tokio::time::timeout(LOCK_WAIT * 2, opening).await {
        Ok(Ok(())) => Ok(tx),
        Ok(Err(e)) => Err(e),
        Err(_) => {
            tx.close();
            Err(sqlx::Error::Io(std::io::ErrorKind::TimedOut.into()))
        }
    }
}

/// How long a write transaction waits for a connection, and then for any lock.
pub(crate) const LOCK_WAIT: Duration = Duration::from_secs(5);

/// Longest one statement of a write transaction may take, and longest it may wait for the
/// next one: it holds the write lock, which a revocation needs. A change reads and writes a
/// few rows and awaits nothing slow, so both take milliseconds. This is over [`LOCK_WAIT`],
/// so that a wait for a lock fails as one, and leaves room for a busy machine. The entries of
/// the audit log have a shorter limit of their own.
pub(crate) const HOLD_WAIT: Duration = Duration::from_secs(10);

/// [`LOCK_WAIT`] as the database is told it for a lock, in milliseconds. A test in which
/// another writer keeps the lock lowers this, and not how long a connection is waited for.
pub(crate) static LOCK_TIMEOUT_MS: Limit = Limit::new(LOCK_WAIT.as_secs() * 1000);

/// Take the write lock in the transaction on `conn`, as [`begin`] does. The database ends
/// the wait for this lock, and for any later one, after [`LOCK_WAIT`].
pub(crate) async fn lock_writes(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    let wait = LOCK_TIMEOUT_MS.get();
    let lock = format!(
        "SET LOCAL lock_timeout = {wait}; \
         SELECT pg_advisory_xact_lock(hashtextextended(current_schema(), 0))"
    );
    // A number is all that is put in it.
    sqlx::raw_sql(sqlx::AssertSqlSafe(lock))
        .execute(conn)
        .await?;
    Ok(())
}

/// Start the write transaction of a change that gives access, which [`commit_recorded`]
/// will end with `events`. A log that is refused takes no entry, so the change is refused
/// here, before it waits for the write lock.
///
/// # Errors
/// Nothing was changed: the log is refused, or [`begin`] failed.
pub(crate) async fn begin_recorded(
    audit: &AuditLog,
    pool: &PgPool,
    events: &[AuditEvent],
) -> Result<WriteTx, AuditError> {
    #[cfg(feature = "testkit")]
    audit.stalled(events).await;
    #[cfg(not(feature = "testkit"))]
    let _ = events;
    audit.refuse_if_broken()?;
    Ok(begin(pool).await?)
}

/// Append `events` in `tx` and commit. For a change that gives access: the change and its
/// entries are both on record when this returns, and the caller acts on the change only
/// then.
///
/// Dropping the returned future does not interrupt the commit once it has begun.
///
/// # Errors
/// The caller must not act on the change, nor hand out what it made. Nearly always
/// neither the change nor an entry exists. Only after [`AuditError::CommitUnknown`] can
/// both exist, and never one alone. So a retry starts from what is stored, as every
/// change does, and finds either nothing done, or all of it: the request decided, the name
/// or the key taken, the passkey enrolled or gone. A key or code that only this call knew
/// is then lost, and what was stored for it opens nothing: the owner revokes the agent, or
/// lets the code expire, and makes another.
pub(crate) async fn commit_recorded(
    audit: &AuditLog,
    tx: WriteTx,
    events: Vec<AuditEvent>,
) -> Result<(), AuditError> {
    audit.commit(tx, events).await
}

#[cfg(test)]
mod tests;
