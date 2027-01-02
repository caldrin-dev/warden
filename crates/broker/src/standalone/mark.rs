//! What the service keeps about its database outside of it: the file `mark`, beside its keys, which
//! says how far the audit log had come when the service last looked, and which logs were given up
//! before it. A database that was restored from before that lacks some of it or has one of those,
//! and what was ended since would work again in it.

use std::io;
use std::path::Path;
use std::time::Duration;

use sqlx::PgPool;
use tokio::sync::Mutex;
use tokio::time::timeout;

use super::keys::files::StateDirectory;
use super::keys::{KeysError, blocking};
use crate::audit::{Checkout, Position};
use crate::store::Deployment;

/// How long one look at the database may take.
const LOOK_TAKES: Duration = Duration::from_secs(10);

/// Begin a transaction whose every statement sees the same moment. The lock comes before anything
/// is read, so no restore replaces a table between two statements.
const BEGIN: &str = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; \
                     LOCK TABLE audit_entries, unwritten_audit IN ACCESS SHARE MODE";

/// Held from reading the mark to replacing it.
static TURN: Mutex<()> = Mutex::const_new(());

/// Check that the database still holds the stored mark, then store how far the log has come, if
/// that changed. One caller at a time.
///
/// # Errors
/// [`KeysError::Restored`] if the database does not hold it, [`KeysError::Lost`] if the mark is
/// missing or damaged, and [`KeysError::Refused`] if it or its directory is not as a key must be:
/// then nothing was written. Any other can pass.
pub async fn advance(
    state_dir: &Path,
    deployment: &Deployment,
    pool: &PgPool,
) -> Result<(), KeysError> {
    let turn = TURN.lock().await;
    let (path, id) = (state_dir.to_owned(), deployment.id().clone());
    let (own, stored) = blocking(move || {
        let own = StateDirectory::open(&path)?.own(&id)?;
        let stored = own.mark()?;
        Ok((own, stored))
    })
    .await?;
    let now = in_time(async {
        let mut conn = begin(pool).await?;
        if !stored.is_in(&mut conn).await? {
            return Err(KeysError::Restored);
        }
        let now = Position::read(&mut conn).await?.after(&stored);
        end(conn).await?;
        Ok(now)
    })
    .await?;
    if now == stored {
        return Ok(());
    }
    blocking(move || {
        // A caller that is dropped does not stop this, so the next one waits for it.
        let _turn = turn;
        own.replace_mark(&now)
    })
    .await
}

/// How far the log of the database of `pool` has come.
pub(super) async fn position(pool: &PgPool) -> Result<Position, KeysError> {
    in_time(async {
        let mut conn = begin(pool).await?;
        let now = Position::read(&mut conn).await?;
        end(conn).await?;
        Ok(now)
    })
    .await
}

/// Whether the database of `pool` still holds `position`.
pub(super) async fn holds(pool: &PgPool, position: &Position) -> Result<bool, KeysError> {
    in_time(async {
        let mut conn = begin(pool).await?;
        let is_in = position.is_in(&mut conn).await?;
        end(conn).await?;
        Ok(is_in)
    })
    .await
}

/// A connection in the transaction of [`BEGIN`]. It is closed if this is dropped.
async fn begin(pool: &PgPool) -> Result<Checkout, sqlx::Error> {
    let mut conn = Checkout::new(pool).await?;
    sqlx::raw_sql(BEGIN).execute(&mut *conn).await?;
    Ok(conn)
}

async fn end(mut conn: Checkout) -> Result<(), sqlx::Error> {
    sqlx::raw_sql("ROLLBACK").execute(&mut *conn).await?;
    conn.give_back();
    Ok(())
}

async fn in_time<T>(look: impl Future<Output = Result<T, KeysError>>) -> Result<T, KeysError> {
    timeout(LOOK_TAKES, look).await.unwrap_or_else(|_| {
        Err(KeysError::Database(sqlx::Error::Io(
            io::ErrorKind::TimedOut.into(),
        )))
    })
}
