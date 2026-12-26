//! How long the database may take for one step of an append or of a short read. Without a
//! limit, one that hangs holds its turn, and so every later entry, for good.
//!
//! The database ends a statement that takes too long. Warden stops waiting by itself a
//! little later: for a commit, which the database does not end, and for a connection that
//! died without an error.

use std::ops::{Deref, DerefMut};
use std::time::Duration;

use sqlx::pool::PoolConnection;
use sqlx::{PgConnection, PgPool, Postgres};

use super::AuditError;
use crate::requests::LOCK_WAIT;

/// Longest one statement on the log may take, and one commit. Reading the whole log is one
/// statement with no such limit: it waits this long at most for the log to start, and a
/// bounded time for each entry.
pub(super) const STATEMENT_WAIT: Duration = Duration::from_secs(30);

/// How much longer than the database warden waits, so that the database's own error comes
/// first where there is one.
const GRACE: Duration = Duration::from_secs(2);

/// Have the database end each later statement of the transaction on `conn` after `wait`,
/// or, with a `wait` of zero, let it take as long as it needs.
pub(super) async fn limit_statements(
    conn: &mut PgConnection,
    wait: Duration,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_catalog.set_config('statement_timeout', $1, true)")
        .bind(wait.as_millis().to_string())
        .execute(conn)
        .await?;
    Ok(())
}

/// The result of `step`, which the database ends after `wait` if it can, or
/// [`AuditError::Late`] once [`GRACE`] has passed too. The connection is then in the middle
/// of something, and can only be closed.
pub(super) async fn within<T, E>(
    wait: Duration,
    step: impl Future<Output = Result<T, E>>,
) -> Result<T, AuditError>
where
    AuditError: From<E>,
{
    Ok(tokio::time::timeout(wait + GRACE, step)
        .await
        .map_err(|_| AuditError::Late)??)
}

/// A connection that is closed when this is dropped, unless it was given back to its pool:
/// whoever gives up on it does not know what it is in the middle of. Once it is closed, the
/// database rolls back and lets go of the write lock.
pub(crate) struct Checkout {
    conn: PoolConnection<Postgres>,
    is_idle: bool,
}

impl Checkout {
    /// Take a connection of `pool`, waiting for it as long as a write transaction does.
    pub(crate) async fn new(pool: &PgPool) -> Result<Self, sqlx::Error> {
        let conn = tokio::time::timeout(LOCK_WAIT, pool.acquire())
            .await
            .map_err(|_| sqlx::Error::PoolTimedOut)??;
        Ok(Self {
            conn,
            is_idle: false,
        })
    }

    /// Return the connection to its pool. Its transaction must have ended, and the database
    /// have said so.
    pub(crate) fn give_back(mut self) {
        self.is_idle = true;
    }
}

impl Deref for Checkout {
    type Target = PgConnection;

    fn deref(&self) -> &PgConnection {
        &self.conn
    }
}

impl DerefMut for Checkout {
    fn deref_mut(&mut self) -> &mut PgConnection {
        &mut self.conn
    }
}

impl Drop for Checkout {
    fn drop(&mut self) {
        if !self.is_idle {
            self.conn.close_on_drop();
        }
    }
}
