//! The state schema: its version, the migrations that make it, and making it.

use anyhow::Result;
use sqlx::PgConnection;
use warden_broker_proto::signing::Audience;

use super::Deployment;

/// The state version of this program.
pub(crate) const STATE_VERSION: i64 = 20;

const BASELINE: &str = include_str!("../../postgres/0001_state.sql");

/// One file of `crates/broker/postgres`, after the baseline.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Migration {
    /// "`0028_agent_launch_credentials.sql`", for the error when it fails.
    pub(crate) name: &'static str,
    pub(crate) sql: &'static str,
    /// The state version it makes. `None` for 0013, which changes the policy catalog alone.
    pub(crate) makes: Option<i64>,
}

macro_rules! migration {
    ($name:literal, $makes:expr) => {
        Migration {
            name: $name,
            sql: include_str!(concat!("../../postgres/", $name)),
            makes: $makes,
        }
    };
}

/// What [`make_state`] applies after the baseline, in order. 0024 stays out: it always alters
/// the catalog, which the owner of a hosted state schema may not own.
pub(crate) const MIGRATIONS: [Migration; 26] = [
    migration!("0003_operations.sql", Some(1)),
    migration!("0004_launches.sql", Some(1)),
    migration!("0005_review_limits.sql", Some(1)),
    migration!("0006_workflows.sql", Some(1)),
    migration!("0007_proxy_rules.sql", Some(1)),
    migration!("0008_audit_entries.sql", Some(1)),
    migration!("0009_audit_cutover.sql", Some(2)),
    migration!("0010_one_approval_path.sql", Some(3)),
    migration!("0011_request_sets.sql", Some(4)),
    migration!("0012_operation_not_sent.sql", Some(5)),
    // For a catalog that an earlier version staged: this version applies it with 0002.
    migration!("0013_federation_kinds.sql", None),
    migration!("0014_approvers.sql", Some(6)),
    migration!("0015_tailscale_children.sql", Some(7)),
    migration!("0016_approver_devices.sql", Some(8)),
    migration!("0017_approvals_by_device.sql", Some(9)),
    migration!("0018_launcher_enrolment.sql", Some(10)),
    migration!("0019_app_launches.sql", Some(11)),
    migration!("0020_launch_calls.sql", Some(12)),
    migration!("0021_launch_call_uses.sql", Some(13)),
    migration!("0022_launcher_rules.sql", Some(14)),
    migration!("0023_cloudflare_tokens.sql", Some(15)),
    migration!("0025_left_calls.sql", Some(16)),
    migration!("0026_launch_asks.sql", Some(17)),
    migration!("0027_dedupe_key_index.sql", Some(18)),
    migration!("0028_agent_launch_credentials.sql", Some(19)),
    migration!("0029_request_limits.sql", Some(20)),
];

/// The files of the policy catalog, which has a schema of its own, in order. Each names that
/// schema.
pub(crate) const CATALOG: [&str; 3] = [
    include_str!("../../postgres/0002_catalog.sql"),
    include_str!("../../postgres/0013_federation_kinds.sql"),
    include_str!("../../postgres/0024_cloudflare_catalog.sql"),
];

/// Put the state schema of `deployment` on the search path for the rest of the transaction on
/// `conn`, as the files of `crates/broker/postgres` ask: they name no schema.
///
/// # Errors
/// The statement fails.
pub(crate) async fn use_schema(
    conn: &mut PgConnection,
    deployment: &Deployment,
) -> Result<(), sqlx::Error> {
    // The identifier consists only of a fixed prefix and 32 random lowercase hex digits.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SET LOCAL search_path = {}, pg_catalog, pg_temp",
        deployment.schema()
    )))
    .execute(conn)
    .await?;
    Ok(())
}

/// Make the state schema of `deployment` in the transaction on `conn`, with `migrations`, which
/// lead to the state version `version`, and a new audience. This leaves the search path of the
/// transaction set to the new schema.
///
/// # Errors
/// The schema exists already, or a statement fails.
pub(crate) async fn make_state(
    conn: &mut PgConnection,
    deployment: &Deployment,
    migrations: &[Migration],
    version: i64,
) -> Result<()> {
    let schema = deployment.schema();
    // The identifier consists only of a fixed prefix and 32 random lowercase hex digits.
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&mut *conn)
        .await?;
    use_schema(&mut *conn, deployment).await?;
    let baseline = BASELINE.replace(
        "pg_catalog, warden, pg_temp",
        &format!("pg_catalog, {schema}, pg_temp"),
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(baseline))
        .execute(&mut *conn)
        .await?;
    for migration in migrations {
        sqlx::raw_sql(migration.sql).execute(&mut *conn).await?;
    }
    insert_identity(conn, deployment, version).await?;
    Ok(())
}

/// The rows that a new state schema has of its own: no run time yet, and the identity of
/// `deployment` with a new audience. The schema is on the search path of `conn`.
///
/// # Errors
/// A statement fails.
pub(super) async fn insert_identity(
    conn: &mut PgConnection,
    deployment: &Deployment,
    version: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO broker_run_time (id,secs) VALUES(1,0)")
        .execute(&mut *conn)
        .await?;
    sqlx::query("INSERT INTO broker_identity (version,deployment,audience) VALUES($1,$2,$3)")
        .bind(version)
        .bind(deployment.id().as_str())
        .bind(Audience::random().as_str())
        .execute(conn)
        .await?;
    Ok(())
}

#[cfg(test)]
#[cfg(feature = "testkit")]
mod tests {
    use super::{CATALOG, MIGRATIONS, STATE_VERSION};
    use crate::store::{fixture, missing_migration};

    #[test]
    fn every_file_is_in_the_list_once_and_in_order() {
        let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("postgres");
        let mut files: Vec<(String, String)> = std::fs::read_dir(&directory)
            .unwrap()
            .filter_map(|entry| {
                let name = entry.unwrap().file_name().into_string().unwrap();
                let (number, _) = name.split_once('_')?;
                let is_numbered = number.len() == 4
                    && number.bytes().all(|byte| byte.is_ascii_digit())
                    && std::path::Path::new(&name)
                        .extension()
                        .is_some_and(|extension| extension == "sql");
                (is_numbered && name != "0001_state.sql").then(|| {
                    let sql = std::fs::read_to_string(directory.join(&name)).unwrap();
                    (name, sql)
                })
            })
            .collect();
        files.sort();

        let names: Vec<&str> = MIGRATIONS.iter().map(|m| m.name).collect();
        assert!(names.is_sorted_by(|a, b| a < b), "{names:?}");
        for (name, sql) in &files {
            let in_migrations = MIGRATIONS
                .iter()
                .filter(|m| m.name == name && m.sql == sql)
                .count();
            let in_catalog = CATALOG.iter().filter(|file| *file == sql).count();
            let expected = match &name[..4] {
                "0002" | "0024" => (0, 1),
                "0013" => (1, 1),
                _ => (1, 0),
            };
            assert_eq!((in_migrations, in_catalog), expected, "{name}");
        }
        // Each list holds nothing but these files.
        assert_eq!(MIGRATIONS.len() + CATALOG.len(), files.len() + 1);

        for migration in MIGRATIONS {
            assert_eq!(
                migration.makes.is_none(),
                migration.name.starts_with("0013"),
                "{}",
                migration.name
            );
        }
        let versions: Vec<i64> = MIGRATIONS.iter().filter_map(|m| m.makes).collect();
        assert!(versions.is_sorted(), "{versions:?}");
        assert_eq!(versions.last(), Some(&STATE_VERSION));
    }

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
