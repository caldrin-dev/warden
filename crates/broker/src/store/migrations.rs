//! The state schema: its version, the migrations that make it, and making it.

use anyhow::Result;
use sqlx::PgConnection;
use warden_broker_proto::signing::Audience;

use super::Deployment;

/// The state version of this program.
pub(crate) const STATE_VERSION: i64 = 20;

const BASELINE: &str = include_str!("../../postgres/0001_state.sql");

/// What a new schema gets after its baseline, in order.
const MIGRATIONS: [&str; 26] = [
    include_str!("../../postgres/0003_operations.sql"),
    include_str!("../../postgres/0004_launches.sql"),
    include_str!("../../postgres/0005_review_limits.sql"),
    include_str!("../../postgres/0006_workflows.sql"),
    include_str!("../../postgres/0007_proxy_rules.sql"),
    include_str!("../../postgres/0008_audit_entries.sql"),
    include_str!("../../postgres/0009_audit_cutover.sql"),
    include_str!("../../postgres/0010_one_approval_path.sql"),
    include_str!("../../postgres/0011_request_sets.sql"),
    include_str!("../../postgres/0012_operation_not_sent.sql"),
    // For a catalog that an earlier version staged: this version applies it with 0002.
    include_str!("../../postgres/0013_federation_kinds.sql"),
    include_str!("../../postgres/0014_approvers.sql"),
    include_str!("../../postgres/0015_tailscale_children.sql"),
    include_str!("../../postgres/0016_approver_devices.sql"),
    include_str!("../../postgres/0017_approvals_by_device.sql"),
    include_str!("../../postgres/0018_launcher_enrolment.sql"),
    include_str!("../../postgres/0019_app_launches.sql"),
    include_str!("../../postgres/0020_launch_calls.sql"),
    include_str!("../../postgres/0021_launch_call_uses.sql"),
    include_str!("../../postgres/0022_launcher_rules.sql"),
    include_str!("../../postgres/0023_cloudflare_tokens.sql"),
    include_str!("../../postgres/0025_left_calls.sql"),
    include_str!("../../postgres/0026_launch_asks.sql"),
    include_str!("../../postgres/0027_dedupe_key_index.sql"),
    include_str!("../../postgres/0028_agent_launch_credentials.sql"),
    include_str!("../../postgres/0029_request_limits.sql"),
];

/// The files of the policy catalog, which has a schema of its own, in order. Each names that
/// schema.
pub(crate) const CATALOG: [&str; 3] = [
    include_str!("../../postgres/0002_catalog.sql"),
    include_str!("../../postgres/0013_federation_kinds.sql"),
    include_str!("../../postgres/0024_cloudflare_catalog.sql"),
];

/// Make the state schema of `deployment` in the transaction on `conn`, with every migration
/// and a new audience. The files name no schema, so this sets the search path of the
/// transaction to the new schema, and leaves it set.
///
/// # Errors
/// The schema exists already, or a statement fails.
pub(crate) async fn make_state(conn: &mut PgConnection, deployment: &Deployment) -> Result<()> {
    let schema = deployment.schema();
    // The identifier consists only of a fixed prefix and 32 random lowercase hex digits.
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&mut *conn)
        .await?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SET LOCAL search_path = {schema}, pg_catalog, pg_temp"
    )))
    .execute(&mut *conn)
    .await?;
    let baseline = BASELINE.replace(
        "pg_catalog, warden, pg_temp",
        &format!("pg_catalog, {schema}, pg_temp"),
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(baseline))
        .execute(&mut *conn)
        .await?;
    for migration in MIGRATIONS {
        sqlx::raw_sql(migration).execute(&mut *conn).await?;
    }
    sqlx::query("INSERT INTO broker_run_time (id,secs) VALUES(1,0)")
        .execute(&mut *conn)
        .await?;
    sqlx::query("INSERT INTO broker_identity (version,deployment,audience) VALUES($1,$2,$3)")
        .bind(STATE_VERSION)
        .bind(deployment.id().as_str())
        .bind(Audience::random().as_str())
        .execute(conn)
        .await?;
    Ok(())
}

#[cfg(test)]
#[cfg(feature = "testkit")]
mod tests {
    use super::STATE_VERSION;
    use crate::store::{fixture, missing_migration};

    #[tokio::test]
    async fn a_new_database_is_of_this_programs_version() {
        let dir = tempfile::tempdir().unwrap();
        let pool = fixture::initialize(&dir.path().join("warden.db"))
            .await
            .unwrap();
        let version: i64 = sqlx::query_scalar("SELECT version FROM broker_identity")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(version, STATE_VERSION);
        assert_eq!(missing_migration(&pool).await.unwrap(), None);
    }
}
