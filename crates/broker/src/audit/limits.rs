//! How long the database may take for one step of an append or of a short read. Without a
//! limit, one that hangs holds its turn, and so every later entry, for good.

use std::time::Duration;

use sqlx::PgConnection;

use super::AuditError;

/// Longest one statement on the log may take, and one commit. Reading the whole log is one
/// statement with no such limit: it waits this long at most for the log to start, and a
/// bounded time for each entry.
pub(super) const STATEMENT_WAIT: Duration = Duration::from_secs(30);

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

/// The result of `step`, or [`AuditError::Late`] after `wait`, for a step that the database
/// cannot end by itself.
pub(super) async fn within<T>(
    wait: Duration,
    step: impl Future<Output = Result<T, sqlx::Error>>,
) -> Result<T, AuditError> {
    Ok(tokio::time::timeout(wait, step)
        .await
        .map_err(|_| AuditError::Late)??)
}
