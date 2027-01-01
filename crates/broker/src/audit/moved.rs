//! Moving the whole log into the state schema of another deployment, as starting over does.

use sqlx::{PgConnection, PgPool};

use super::check::read_chain;
use super::limits::STATEMENT_WAIT;
use super::{Appended, AuditError, AuditEvent, AuditLog};
use crate::store::{Deployment, use_schema};

/// Check the whole log of `deployment` and change nothing. This names its tables with their
/// schema, so the search path need not have it. The caller holds the write lock of that schema, as
/// nothing may change the log between two statements. Later statements of the transaction on
/// `conn` have no time limit.
///
/// # Errors
/// The log does not verify if [`AuditError::is_refusal`]. Any other error says nothing of what
/// the log holds.
pub(crate) async fn check_log(
    conn: &mut PgConnection,
    deployment: &Deployment,
) -> Result<(), AuditError> {
    let prefix = format!("{}.", deployment.schema());
    read_chain(conn, &prefix, &mut tokio::io::sink(), STATEMENT_WAIT).await?;
    Ok(())
}

/// Check the whole log of `from`, move it into the empty state schema of `to`, and add `event`
/// there, all in the transaction on `conn`, which holds the write lock of `from` and owns both
/// schemas. The log is the entries, the last one recorded, those that wait, and what an earlier
/// `audit accept` kept. This leaves the search path of the transaction set to the schema of `to`.
///
/// `pool` is only what an [`AuditLog`] is made of: nothing goes through it.
///
/// # Errors
/// As for [`check_log`] and [`AuditLog::append_in`]. The transaction can only be rolled back.
pub(crate) async fn move_log(
    pool: &PgPool,
    conn: &mut PgConnection,
    from: &Deployment,
    to: &Deployment,
    event: &AuditEvent,
) -> Result<Appended, AuditError> {
    check_log(&mut *conn, from).await?;
    let (old, new) = (from.schema(), to.schema());
    let archives: Vec<String> = sqlx::query_scalar(
        "SELECT quote_ident(c.relname) FROM pg_catalog.pg_class c \
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = $1 AND c.relkind = 'r' \
             AND c.relname LIKE 'audit\\_entries\\_archive\\_%'",
    )
    .bind(old)
    .fetch_all(&mut *conn)
    .await?;
    // Each schema's name is a fixed prefix and an ID, so it needs no quoting.
    run(&mut *conn, format!("DROP TABLE {new}.audit_entries")).await?;
    for table in std::iter::once("audit_entries".to_owned()).chain(archives) {
        run(
            &mut *conn,
            format!("ALTER TABLE {old}.{table} SET SCHEMA {new}"),
        )
        .await?;
    }
    run(
        &mut *conn,
        format!(
            "INSERT INTO {new}.audit_head (id, seq, hash) \
                 SELECT id, seq, hash FROM {old}.audit_head; \
             INSERT INTO {new}.unwritten_audit (event, took_effect_at, counted) \
                 SELECT event, took_effect_at, counted FROM {old}.unwritten_audit ORDER BY id"
        ),
    )
    .await?;
    use_schema(&mut *conn, to).await?;
    AuditLog::unverified(pool).append_in(conn, event).await
}

async fn run(conn: &mut PgConnection, sql: String) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(conn)
        .await?;
    Ok(())
}
