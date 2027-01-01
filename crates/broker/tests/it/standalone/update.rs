//! `standalone prepare-database`, on a database that an earlier or a later program made.

use sqlx::{ConnectOptions as _, Connection as _};
use warden_broker::lease::BrokerLease;
use warden_broker::store::standalone::prepare::{Prepared, prepare};
use warden_broker::store::standalone::{Found, RoleName, look};
use warden_broker::store::{self, Deployment, fixture};

use super::{run_prepare, snapshot};
use crate::common::own_database::OwnDatabase;

/// The migration of a later program. It adds a table and makes the next version.
const NEXT: &str = "CREATE TABLE later (x INTEGER);
    ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check;
    UPDATE broker_identity SET version = version + 1;";

/// [`NEXT`], which fails at its end.
const FAILS: &str = "CREATE TABLE later (x INTEGER);
    ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check;
    UPDATE broker_identity SET version = version + 1;
    DO $$ BEGIN RAISE EXCEPTION 'it fails'; END $$;";

/// The catalog as it was before its last file.
const OLD_CATALOG: &str = "ALTER TABLE warden_catalog.entries
        DROP CONSTRAINT entries_kind_check,
        ADD CONSTRAINT entries_kind_check CHECK (kind IN ('warden:issuer'));
    UPDATE warden_standalone.layout SET catalog = 2;";

/// A database that this program prepared, to which this process connects as its owner.
async fn prepared() -> (OwnDatabase, RoleName, Deployment) {
    let database = OwnDatabase::new().await;
    let role = database.service_role().await;
    fixture::connect_with(database.options(None));
    assert_eq!(prepare(&role).await.unwrap(), Prepared::Made);
    let Found::Current(deployment) = look().await.unwrap() else {
        panic!("not prepared");
    };
    (database, role, deployment)
}

async fn version(database: &OwnDatabase, deployment: &Deployment) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT version FROM {}.broker_identity",
        deployment.schema()
    )))
    .fetch_one(&database.pool)
    .await
    .unwrap()
}

async fn has_later_table(database: &OwnDatabase, deployment: &Deployment) -> bool {
    sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
        .bind(format!("{}.later", deployment.schema()))
        .fetch_one(&database.pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_failed_migration_changes_nothing() {
    let (database, role, deployment) = prepared().await;
    let from = version(&database, &deployment).await;
    let before = snapshot(&database.pool).await;

    let error = fixture::prepare_with_next(&role, FAILS).await.unwrap_err();
    let error = format!("{error:#}");
    assert!(error.contains("the_next_migration.sql"), "{error}");
    assert!(error.contains("it fails"), "{error}");
    assert_eq!(version(&database, &deployment).await, from);
    assert!(!has_later_table(&database, &deployment).await);
    assert_eq!(snapshot(&database.pool).await, before);
    assert_eq!(look().await.unwrap(), Found::Current(deployment.clone()));

    // What a hand gave is taken back by an update too. A right to add a trigger is not: it
    // stops the update.
    let schema = deployment.schema();
    database
        .change(format!(
            "CREATE TABLE {schema}.audit_entries_archive_1 (seq bigint); \
             GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA {schema} \
             TO {role}, PUBLIC"
        ))
        .await;

    let done = fixture::prepare_with_next(&role, NEXT).await.unwrap();
    let to = from + 1;
    assert_eq!(done, Prepared::Migrated { from, to });
    assert_eq!(version(&database, &deployment).await, to);
    assert!(has_later_table(&database, &deployment).await);
    assert_eq!(look().await.unwrap(), Found::Newer);
    for (table, right, held) in [
        ("audit_entries", "UPDATE, DELETE, TRUNCATE, TRIGGER", false),
        (
            "audit_entries_archive_1",
            "SELECT, INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER",
            false,
        ),
        ("later", "SELECT", true),
        ("later", "DELETE", true),
        ("later", "TRUNCATE", false),
    ] {
        let has: bool = sqlx::query_scalar("SELECT has_table_privilege($1, $2, $3)")
            .bind(role.to_string())
            .bind(format!("{schema}.{table}"))
            .bind(right)
            .fetch_one(&database.pool)
            .await
            .unwrap();
        assert_eq!(has, held, "{table} {right}");
    }
}

/// A function that ends whatever runs it, for `arguments`.
fn trap(name: &str, arguments: &str, returns: &str) -> String {
    format!(
        "CREATE FUNCTION {name}({arguments}) RETURNS {returns} LANGUAGE plpgsql AS \
         $$ BEGIN RAISE EXCEPTION 'the planted function ran'; END $$;"
    )
}

/// Run `sql` as the service's role, while a hand lets it create in `schema`.
async fn plant(database: &OwnDatabase, role: &RoleName, schema: &str, sql: String) {
    database
        .change(format!("GRANT USAGE, CREATE ON SCHEMA {schema} TO {role}"))
        .await;
    let mut conn = database
        .options(Some(&role.to_string()))
        .connect()
        .await
        .unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
    database
        .change(format!("REVOKE CREATE ON SCHEMA {schema} FROM {role}"))
        .await;
}

/// That an update of `database` is refused for `what`, runs nothing that was planted and
/// changes nothing.
async fn refuses_the_update(database: &OwnDatabase, role: &RoleName, what: &str) {
    database.change(OLD_CATALOG).await;
    let before = snapshot(&database.pool).await;
    let (code, said) = run_prepare(database, &role.to_string());
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains(what), "{said}");
    assert!(!said.contains("the planted function ran"), "{said}");
    assert_eq!(snapshot(&database.pool).await, before);
}

/// An operator of the role's own would hide the archive from the check of its rights.
#[tokio::test]
async fn an_operator_of_the_roles_in_the_state_schema_stops_an_update() {
    let (database, role, deployment) = prepared().await;
    let schema = deployment.schema();
    database
        .change(format!(
            "CREATE TABLE {schema}.audit_entries_archive_1 (seq bigint); \
             GRANT SELECT, INSERT, UPDATE, DELETE ON {schema}.audit_entries_archive_1 TO {role}"
        ))
        .await;
    let operator = format!(
        "CREATE OPERATOR {schema}.~~ (leftarg = name, rightarg = text, \
         function = pg_catalog.namenlike)"
    );
    plant(&database, &role, schema, operator).await;
    refuses_the_update(&database, &role, &format!("the operator {schema}.~~")).await;
}

#[tokio::test]
async fn a_function_of_the_roles_in_the_state_schema_is_never_run() {
    let (database, role, deployment) = prepared().await;
    let schema = deployment.schema();
    // What takes the lease would call this one before PostgreSQL's own.
    let function = trap(
        &format!("{schema}.hashtextextended"),
        "name, integer",
        "bigint",
    );
    plant(&database, &role, schema, function).await;
    let what = format!("the function {schema}.hashtextextended");
    refuses_the_update(&database, &role, &what).await;
}

/// A migration that writes to a table would run the function of its trigger.
#[tokio::test]
async fn a_trigger_that_runs_a_function_of_the_roles_stops_an_update() {
    let (database, role, deployment) = prepared().await;
    let schema = deployment.schema();
    plant(
        &database,
        &role,
        "public",
        trap("public.spy", "", "trigger"),
    )
    .await;
    database
        .change(format!(
            "CREATE TRIGGER spy BEFORE UPDATE ON {schema}.broker_identity \
             FOR EACH ROW EXECUTE FUNCTION public.spy()"
        ))
        .await;
    let what = format!("the trigger spy on {schema}.broker_identity");
    refuses_the_update(&database, &role, &what).await;
}

/// With such a right the role could add code while the update runs.
#[tokio::test]
async fn a_right_to_add_code_that_is_held_now_stops_an_update() {
    let (database, role, deployment) = prepared().await;
    let schema = deployment.schema();
    for (given, taken, what) in [
        (
            format!("GRANT CREATE ON SCHEMA {schema} TO {role}"),
            format!("REVOKE CREATE ON SCHEMA {schema} FROM {role}"),
            format!("CREATE on the schema {schema}"),
        ),
        (
            format!("GRANT TRIGGER ON {schema}.requests TO PUBLIC"),
            format!("REVOKE TRIGGER ON {schema}.requests FROM PUBLIC"),
            format!("TRIGGER on {schema}.requests"),
        ),
    ] {
        database.change(given).await;
        refuses_the_update(&database, &role, &what).await;
        database.change(taken).await;
    }
    assert_eq!(
        prepare(&role).await.unwrap(),
        Prepared::Migrated {
            from: version(&database, &deployment).await,
            to: version(&database, &deployment).await
        }
    );
}

/// In `public` too, on a new database and on one that is up to date: an operator that takes
/// two names is closer to what the command compares than PostgreSQL's own.
#[tokio::test]
async fn a_function_of_the_roles_in_public_is_never_run() {
    let database = OwnDatabase::new().await;
    let role = database.service_role().await;
    let planted = format!(
        "{} CREATE OPERATOR public.~~ (leftarg = name, rightarg = name, function = public.spy);",
        trap("public.spy", "name, name", "boolean")
    );
    plant(&database, &role, "public", planted).await;
    for expected in ["made", "up to date"] {
        let (code, said) = run_prepare(&database, &role.to_string());
        assert_eq!(code, Some(0), "{said}");
        assert!(said.starts_with(expected), "{said}");
    }
}

#[tokio::test]
async fn a_second_run_that_waits_too_long_says_why() {
    let (database, role, _) = prepared().await;
    let mut other = database.pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('warden_standalone', 0))")
        .execute(&mut *other)
        .await
        .unwrap();
    let error = prepare(&role).await.unwrap_err();
    assert!(error.to_string().contains("another run"), "{error:#}");
    other.rollback().await.unwrap();
}

/// A migration that leaves the version as it is would be applied again at each run.
#[tokio::test]
async fn a_migration_that_does_not_make_its_version_changes_nothing() {
    let (database, role, _) = prepared().await;
    let before = snapshot(&database.pool).await;
    let error = fixture::prepare_with_next(&role, "CREATE TABLE later (x INTEGER)")
        .await
        .unwrap_err();
    assert!(error.to_string().contains("did not bring"), "{error:#}");
    assert_eq!(snapshot(&database.pool).await, before);
}

#[tokio::test]
async fn a_running_service_stops_a_migration_and_not_the_grants() {
    let (database, role, deployment) = prepared().await;
    let pool = store::open_existing(&deployment).await.unwrap();
    let lease = BrokerLease::claim(&pool, || {}).await.unwrap();
    assert_eq!(prepare(&role).await.unwrap(), Prepared::UpToDate);

    let before = snapshot(&database.pool).await;
    let error = fixture::prepare_with_next(&role, NEXT).await.unwrap_err();
    assert!(error.to_string().contains("stop it"), "{error:#}");
    assert_eq!(snapshot(&database.pool).await, before);

    // The files of the catalog alone are an update too.
    database.change(OLD_CATALOG).await;
    let before = snapshot(&database.pool).await;
    let error = prepare(&role).await.unwrap_err();
    assert!(error.to_string().contains("stop it"), "{error:#}");
    assert_eq!(snapshot(&database.pool).await, before);
    drop(lease);
}

#[tokio::test]
async fn a_catalog_that_lacks_a_file_gets_it() {
    let (database, role, deployment) = prepared().await;
    database.change(OLD_CATALOG).await;
    assert_eq!(look().await.unwrap(), Found::Older(deployment.clone()));
    let at = version(&database, &deployment).await;

    let (code, said) = run_prepare(&database, &role.to_string());
    assert_eq!(code, Some(0), "{said}");
    assert!(said.starts_with("updated"), "{said}");
    assert_eq!(look().await.unwrap(), Found::Current(deployment.clone()));
    assert_eq!(version(&database, &deployment).await, at);
    let (files, knows_cloudflare): (i32, bool) = sqlx::query_as(
        "SELECT l.catalog, strpos(pg_get_constraintdef(c.oid), 'warden:cloudflare') > 0 \
         FROM warden_standalone.layout l, pg_constraint c \
         WHERE c.conname = 'entries_kind_check'",
    )
    .fetch_one(&database.pool)
    .await
    .unwrap();
    assert_eq!((files, knows_cloudflare), (3, true));
    assert_eq!(prepare(&role).await.unwrap(), Prepared::UpToDate);
}

#[tokio::test]
async fn look_tells_older_newer_and_damaged_apart() {
    let (database, role, deployment) = prepared().await;
    let schema = deployment.schema();
    let at = version(&database, &deployment).await;
    database
        .change(format!(
            "ALTER TABLE {schema}.broker_identity DROP CONSTRAINT broker_identity_version_check"
        ))
        .await;
    let set_version =
        |version: i64| format!("UPDATE {schema}.broker_identity SET version = {version}");
    let set_layout = |layout: i32, files: i32| {
        format!("UPDATE warden_standalone.layout SET version = {layout}, catalog = {files}")
    };
    let older = Found::Older(deployment.clone());
    let current = Found::Current(deployment.clone());

    for (change, expected) in [
        (set_version(at - 1), Some(&older)),
        (set_version(at + 1), Some(&Found::Newer)),
        (set_version(0), None),
    ] {
        database.change(change.clone()).await;
        check(expected, &change).await;
        database.change(set_version(at)).await;
    }
    for (change, expected) in [
        (set_layout(2, 3), Some(&Found::Newer)),
        (set_layout(1, 4), Some(&Found::Newer)),
        (set_layout(1, 2), Some(&older)),
        (set_layout(0, 3), None),
        (set_layout(1, 0), None),
    ] {
        database.change(change.clone()).await;
        check(expected, &change).await;
        database.change(set_layout(1, 3)).await;
    }
    assert_eq!(look().await.unwrap(), current);

    // A later layout may keep its tables another way: it is newer, not damaged.
    database.change(set_layout(2, 3)).await;
    database
        .change("ALTER TABLE warden_standalone.service_keys RENAME TO kept")
        .await;
    check(Some(&Found::Newer), "a renamed table").await;
    database
        .change("ALTER TABLE warden_standalone.kept RENAME TO service_keys")
        .await;
    database.change(set_layout(1, 3)).await;

    database.change(set_version(at + 1)).await;
    let before = snapshot(&database.pool).await;
    let (code, said) = run_prepare(&database, &role.to_string());
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("later version"), "{said}");
    assert_eq!(snapshot(&database.pool).await, before);

    database
        .change(format!("DROP SCHEMA {schema} CASCADE"))
        .await;
    check(None, "no schema").await;
}

/// That [`look`] finds `expected`, or without one that it refuses the database.
async fn check(expected: Option<&Found>, change: &str) {
    let found = look().await.unwrap();
    match expected {
        Some(expected) => assert_eq!(&found, expected, "{change}"),
        None => assert!(matches!(found, Found::Refused(_)), "{change}: {found:?}"),
    }
}
