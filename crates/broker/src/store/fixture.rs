//! Databases for tests. A test names one by a path: a file there holds the deployment, so that
//! a second broker, or the real binary, can be started on the same database.

use std::path::Path;
use std::sync::{Mutex, PoisonError};

use anyhow::{Context as _, Result};
use sqlx::PgPool;
use sqlx::postgres::PgConnectOptions;
use warden_broker_proto::Id;

use super::migrations::{MIGRATIONS, Migration, STATE_VERSION};
use super::standalone::RoleName;
use super::standalone::prepare::{Prepared, prepare_with};
use super::standalone::start_over::{Forgotten, start_over_with};
use super::{Deployment, open_existing};
use crate::requests::Clock;
use crate::standalone::administrator::{Administrator, Word};

static CHOSEN: Mutex<Option<PgConnectOptions>> = Mutex::new(None);

/// What ends the sessions of `pg_stat_activity` for which `condition` holds, and waits until they
/// have. It fails when there is none to end. Where `pg_terminate_backend` waits itself, it first
/// looks after a tenth of a second.
#[must_use]
pub fn end_sessions(condition: &str) -> String {
    format!(
        "DO $$ DECLARE ended integer[]; BEGIN \
             SELECT array_agg(pid) INTO ended FROM ( \
                 SELECT pid, pg_terminate_backend(pid) AS told FROM pg_stat_activity \
                 WHERE {condition}) AS sessions WHERE told; \
             IF ended IS NULL THEN RAISE EXCEPTION 'there is no session to end'; END IF; \
             WHILE EXISTS (SELECT FROM pg_stat_activity WHERE pid = ANY (ended)) LOOP \
                 PERFORM pg_sleep(0.001); \
                 PERFORM pg_stat_clear_snapshot(); \
             END LOOP; \
         END $$"
    )
}

/// From now on this process connects with `options`: another database, or another role. Its
/// commands of the standalone mode look more often for what they wait for. nextest gives each
/// test a process of its own.
pub fn connect_with(options: PgConnectOptions) {
    #[cfg(feature = "testkit")]
    std::mem::forget(look_often());
    *CHOSEN.lock().unwrap_or_else(PoisonError::into_inner) = Some(options);
}

/// What [`connect_with`] last set.
pub(crate) fn chosen() -> Option<PgConnectOptions> {
    CHOSEN
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// `standalone prepare-database` by a later program: `sql` is its one migration more, to the
/// version after this program's.
///
/// # Errors
/// As [`prepare`](super::standalone::prepare::prepare).
pub async fn prepare_with_next(
    role: &RoleName,
    administrator: Option<&Administrator>,
    sql: &'static str,
) -> Result<Prepared> {
    // A test stops its broker before it updates, so there is none to wait for.
    #[cfg(feature = "testkit")]
    let _sooner = crate::lease::SETTLE_MS.lower(0);
    let to = STATE_VERSION + 1;
    let mut migrations = MIGRATIONS.to_vec();
    migrations.push(Migration {
        name: "the_next_migration.sql",
        sql,
        makes: Some(to),
    });
    prepare_with(role, administrator, &migrations, to).await
}

/// `standalone start-over`, where the word of the administrator is checked by `clock`.
///
/// # Errors
/// As [`start_over`](super::standalone::start_over::start_over).
pub async fn start_over_by(
    confirmed: &Id,
    role: &RoleName,
    word: Option<&Word>,
    also_forget: Option<&Id>,
    clock: &impl Clock,
) -> Result<(Deployment, Forgotten)> {
    start_over_with(confirmed, role, word, also_forget, clock).await
}

#[cfg(feature = "testkit")]
static RUN_WAIT_MS: crate::limit::Limit = crate::limit::Limit::new(10_000);

#[cfg(feature = "testkit")]
const BRIEF_MS: u64 = 100;

#[cfg(feature = "testkit")]
pub(crate) const SHORT_RUN_WAIT: &str = "TESTKIT_SHORT_RUN_WAIT";

/// With the other session already holding the advisory lock, exercise the
/// same timed retries in a tenth of a second. Restore the wait on drop.
#[cfg(feature = "testkit")]
pub fn wait_briefly_for_other_run() -> crate::limit::Lowered {
    RUN_WAIT_MS.lower(BRIEF_MS)
}

#[cfg(feature = "testkit")]
pub(crate) fn short_run_wait() -> Option<std::time::Duration> {
    // The CLI case runs in a child started with the fixture's postgres_env.
    (RUN_WAIT_MS.get() == BRIEF_MS || std::env::var_os(SHORT_RUN_WAIT).is_some())
        .then(|| std::time::Duration::from_millis(BRIEF_MS))
}

/// Until the result is dropped, the commands of the standalone mode look more often whether
/// another run, a session or a transaction has ended. They wait as long as before in all.
#[cfg(feature = "testkit")]
pub(crate) fn look_often() -> [crate::limit::Lowered; 2] {
    use super::standalone::prepare::{LOOK_MS, RUN_TRY_MS};
    [LOOK_MS.lower(2), RUN_TRY_MS.lower(10)]
}

/// Until the result is dropped, `standalone prepare-database` in this process refuses at once
/// while a session of another role is there, and does not wait for it to end. For a test that
/// holds one.
#[cfg(feature = "testkit")]
pub fn wait_for_no_session() -> crate::limit::Lowered {
    super::standalone::prepare::SESSIONS_END_MS.lower(0)
}

/// Until the result is dropped, a command in this process does not wait for a service that was
/// just stopped to settle. For a test that ran none, or has seen it end.
#[cfg(feature = "testkit")]
pub fn wait_for_no_service() -> crate::limit::Lowered {
    crate::lease::SETTLE_MS.lower(0)
}

/// Initialize a database and write its deployment to `path`.
///
/// # Errors
/// The database cannot be initialized, or the file cannot be written.
pub async fn initialize(path: &Path) -> Result<PgPool> {
    initialize_with(path, &MIGRATIONS, STATE_VERSION).await
}

/// As [`initialize`], by an earlier version of this program: the one whose last migration came just
/// before `file`.
///
/// # Errors
/// As [`initialize`], or there is no such version.
pub async fn initialize_before(path: &Path, file: &str) -> Result<PgPool> {
    let at = MIGRATIONS.iter().position(|next| next.name == file);
    let earlier = &MIGRATIONS[..at.context("there is no such migration")?];
    let version = earlier.iter().rev().find_map(|last| last.makes);
    let version = version.context("no version came before that migration")?;
    initialize_with(path, earlier, version).await
}

async fn initialize_with(path: &Path, migrations: &[Migration], version: i64) -> Result<PgPool> {
    // No broker ran on a new database, so what a test does to it waits for none to end.
    #[cfg(feature = "testkit")]
    std::mem::forget(crate::lease::SETTLE_MS.lower(0));
    let (pool, deployment) = super::initialize_with(migrations, version).await?;
    tokio::fs::write(path, deployment.to_string()).await?;
    Ok(pool)
}

#[cfg(feature = "testkit")]
const HELPERS: &str = "CREATE FUNCTION json_set(body text, path text, replacement text) RETURNS text LANGUAGE sql AS $$
        SELECT jsonb_set(body::jsonb,string_to_array(substr(path,3),'.'),to_jsonb(replacement))::text $$;
        CREATE FUNCTION json_set(body text, path text, replacement integer) RETURNS text LANGUAGE sql AS $$
        SELECT jsonb_set(body::jsonb,string_to_array(replace(substr(path,3),'[0]','.0'),'.'),to_jsonb(replacement))::text $$;
        CREATE FUNCTION json_set(body text, path text, replacement json) RETURNS text LANGUAGE sql AS $$
        SELECT jsonb_set(body::jsonb,string_to_array(substr(path,3),'.'),replacement::jsonb)::text $$;
        CREATE FUNCTION test_refuse() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'storage unavailable'; END $$;
        CREATE FUNCTION test_stop_other() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            UPDATE automatic_rules SET state = TG_ARGV[0], generation = generation + 1 WHERE id != NEW.id;
            RETURN NEW;
        END $$;";

/// The testkit also needs its failure triggers on a fully migrated database.
#[cfg(feature = "testkit")]
pub(crate) async fn initialize_with_helpers(path: &Path) -> Result<PgPool> {
    let pool = initialize(path).await?;
    sqlx::raw_sql(HELPERS).execute(&pool).await?;
    if chosen().is_none() {
        drop_left_schemas(&pool, &deployment(path)).await?;
    }
    Ok(pool)
}

/// Where the servers of `scripts/postgres-test.sh` are in memory, drop what earlier tests on this
/// one left, so that a full run fits. `made` is of this test. A server has one test at a time,
/// and nextest gives each a name of its own, which the programs that it starts have too.
#[cfg(feature = "testkit")]
async fn drop_left_schemas(pool: &PgPool, made: &Deployment) -> Result<()> {
    /// More than the one that most tests make, so that those of a test with many go too.
    const AT_ONCE: i64 = 2;

    if std::env::var_os("TESTKIT_DROP_LEFT_SCHEMAS").is_none() {
        return Ok(());
    }
    let attempt = std::env::var("NEXTEST_ATTEMPT_ID")?;
    let mut db = pool.acquire().await?;
    sqlx::query("INSERT INTO testkit_snapshot.made (schema, attempt) VALUES ($1, $2)")
        .bind(made.schema())
        .bind(&attempt)
        .execute(&mut *db)
        .await?;
    let left: Vec<String> = sqlx::query_scalar(
        "DELETE FROM testkit_snapshot.made WHERE schema IN \
             (SELECT schema FROM testkit_snapshot.made WHERE attempt <> $1 LIMIT $2) \
         RETURNING schema",
    )
    .bind(&attempt)
    .bind(AT_ONCE)
    .fetch_all(&mut *db)
    .await?;
    for schema in left {
        // A session of a program that was killed may still hold a lock there. That schema stays.
        let sql = format!(
            "BEGIN; SET LOCAL lock_timeout = '100ms'; SET LOCAL client_min_messages = warning; \
             DROP SCHEMA IF EXISTS {schema} CASCADE; COMMIT"
        );
        let dropped = sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
            .execute(&mut *db)
            .await;
        if let Err(why) = dropped {
            let locked = why
                .as_database_error()
                .and_then(sqlx::error::DatabaseError::code);
            anyhow::ensure!(locked.as_deref() == Some("55P03"), why);
            sqlx::raw_sql("ROLLBACK").execute(&mut *db).await?;
        }
    }
    Ok(())
}

/// Only for an in-process test broker on the private cluster. Explicit connections,
/// migration tests and the real initializer continue to apply the migration files.
#[cfg(feature = "testkit")]
pub(crate) async fn fresh_broker(path: &Path) -> Result<PgPool> {
    use super::{Audience, For, WrongDatabase, connect, standalone};

    if chosen().is_some() || std::env::var_os("TESTKIT_SCHEMA_SNAPSHOT").is_none() {
        return initialize_with_helpers(path).await;
    }
    anyhow::ensure!(
        std::env::var("TESTKIT_SCHEMA_SNAPSHOT")? == "1"
            && Path::new(&std::env::var("PGHOST")?).is_absolute()
            && std::env::var("PGUSER")? == "warden_test"
            && std::env::var("PGDATABASE")? == "postgres",
        "schema snapshot requires the private test cluster"
    );
    std::mem::forget(crate::lease::SETTLE_MS.lower(0));
    let deployment = Deployment::random();
    let pool = connect(&deployment, For::Command, true).await?;
    let mut tx = pool.begin().await?;
    if standalone::is_standalone(&mut tx).await? {
        return Err(WrongDatabase::Standalone(deployment).into());
    }
    sqlx::query("SELECT testkit_snapshot.make_state($1)")
        .bind(deployment.schema())
        .execute(&mut *tx)
        .await?;
    super::migrations::use_schema(&mut tx, &deployment).await?;
    sqlx::query("INSERT INTO broker_run_time (id,secs) VALUES(1,0)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO broker_identity (version,deployment,audience) VALUES($1,$2,$3)")
        .bind(STATE_VERSION)
        .bind(deployment.id().as_str())
        .bind(Audience::random().as_str())
        .execute(&mut *tx)
        .await?;
    // The transaction already targets this broker's private schema. Install the
    // helpers here to avoid a second pool checkout and commit for every broker.
    sqlx::raw_sql(HELPERS).execute(&mut *tx).await?;
    tx.commit().await?;
    drop_left_schemas(&pool, &deployment).await?;
    tokio::fs::write(path, deployment.to_string()).await?;
    Ok(pool)
}

/// Open the database that `path` names, initialized if there is no file.
///
/// # Errors
/// As [`initialize`] and [`open_existing`].
pub async fn open(path: &Path) -> Result<PgPool> {
    if path.try_exists()? {
        open_existing(&deployment(path)).await
    } else {
        initialize(path).await
    }
}

/// The value of `WARDEN_DEPLOYMENT` for a program that uses the database `path` names.
///
/// # Panics
/// As [`deployment`].
#[must_use]
pub fn setting(path: impl AsRef<Path>) -> String {
    deployment(path).to_string()
}

/// The deployment that `path` names, or without a file one that no database has.
///
/// # Panics
/// If the file holds something else.
#[must_use]
pub fn deployment(path: impl AsRef<Path>) -> Deployment {
    std::fs::read_to_string(path).map_or_else(
        |_| Deployment::random(),
        |value| Deployment::parse(&value).expect("a test's deployment"),
    )
}
