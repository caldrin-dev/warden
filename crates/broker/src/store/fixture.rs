//! Databases for tests. A test names one by a path: a file there holds the deployment, so that
//! a second broker, or the real binary, can be started on the same database.

use std::path::Path;
#[cfg(feature = "testkit")]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use anyhow::Result;
use sqlx::PgPool;
use sqlx::postgres::PgConnectOptions;
#[cfg(feature = "testkit")]
use sqlx::{ConnectOptions as _, Connection as _, PgConnection};
use warden_broker_proto::Id;

use super::migrations::{MIGRATIONS, Migration, STATE_VERSION};
use super::standalone::RoleName;
use super::standalone::prepare::{Prepared, prepare_with};
use super::standalone::start_over::{Forgotten, start_over_with};
use super::{Deployment, open_existing};
use crate::requests::Clock;
use crate::standalone::administrator::{Administrator, Word};

static CHOSEN: Mutex<Option<PgConnectOptions>> = Mutex::new(None);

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
    // No broker ran on a new database, so what a test does to it waits for none to end.
    #[cfg(feature = "testkit")]
    std::mem::forget(crate::lease::SETTLE_MS.lower(0));
    let (pool, deployment) = super::initialize().await?;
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
    Ok(pool)
}

/// The deployments of this process that have a database to themselves, which is called like their
/// schema.
#[cfg(feature = "testkit")]
static OWN_DATABASES: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Names them for a program that a test starts, with a comma between two.
#[cfg(feature = "testkit")]
pub(crate) const OWN_DATABASES_OF_TEST: &str = "TESTKIT_OWN_DATABASES";

/// The value of [`OWN_DATABASES_OF_TEST`] for a program that this process starts now.
#[cfg(feature = "testkit")]
pub(crate) fn own_databases() -> String {
    let own = OWN_DATABASES.lock().unwrap_or_else(PoisonError::into_inner);
    own.join(",")
}

/// `options`, to the database of its own that a test gave `deployment`, if it did.
#[cfg(feature = "testkit")]
pub(super) fn to_own_database(
    options: PgConnectOptions,
    deployment: &Deployment,
) -> PgConnectOptions {
    let schema = deployment.schema();
    let of_test = std::env::var(OWN_DATABASES_OF_TEST).unwrap_or_default();
    if own_databases()
        .split(',')
        .chain(of_test.split(','))
        .any(|own| own == schema)
    {
        options.database(schema)
    } else {
        options
    }
}

/// A new database for `deployment`, which has it to itself: a copy of `ready`, in which
/// `scripts/postgres-test.sh` made the state schema.
#[cfg(feature = "testkit")]
async fn on_own_database(ready: &str, deployment: &Deployment) -> Result<PgPool> {
    use super::{For, connect, connection_options};

    anyhow::ensure!(ready == "testkit_ready", "not the prepared database");
    let schema = deployment.schema();
    let mut server = connection_options().await?.connect().await?;
    OWN_DATABASES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(schema.to_owned());
    // The names consist only of lowercase letters, digits and underscores.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE {schema} TEMPLATE {ready} STRATEGY FILE_COPY"
    )))
    .execute(&mut server)
    .await?;
    let filled = async {
        let pool = connect(deployment, For::Command, true).await?;
        fill_snapshot(&pool, deployment, "SELECT testkit_snapshot.name_state($1)").await?;
        anyhow::Ok(pool)
    };
    let (pool, ()) = tokio::try_join!(filled, drop_left_databases(&mut server))?;
    server.close().await?;
    Ok(pool)
}

/// Delete the databases that the tests before this one left on `server`, which runs one test at
/// a time: those of a full run do not fit in the memory that holds them.
#[cfg(feature = "testkit")]
async fn drop_left_databases(server: &mut PgConnection) -> Result<()> {
    static DONE: AtomicBool = AtomicBool::new(false);
    if DONE.swap(true, Ordering::Relaxed) {
        return Ok(());
    }
    let left: Vec<String> = sqlx::query_scalar(
        "SELECT datname::text FROM pg_database WHERE datname ~ '^warden_[a-f0-9]{32}$'",
    )
    .fetch_all(&mut *server)
    .await?;
    let own = own_databases();
    for name in left.iter().filter(|name| !own.contains(name.as_str())) {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
        )))
        .execute(&mut *server)
        .await?;
    }
    Ok(())
}

/// Only for an in-process test broker on the private cluster. Explicit connections,
/// migration tests and the real initializer continue to apply the migration files.
#[cfg(feature = "testkit")]
pub(crate) async fn fresh_broker(path: &Path) -> Result<PgPool> {
    use super::{For, connect};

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
    let pool = if let Ok(ready) = std::env::var("TESTKIT_READY_DATABASE") {
        on_own_database(&ready, &deployment).await?
    } else {
        let pool = connect(&deployment, For::Command, true).await?;
        fill_snapshot(&pool, &deployment, "SELECT testkit_snapshot.make_state($1)").await?;
        pool
    };
    tokio::fs::write(path, deployment.to_string()).await?;
    Ok(pool)
}

/// Make the state schema of `deployment` with `snapshot`, which takes its name, and add what
/// [`make_state`](super::migrations::make_state) gives each deployment.
#[cfg(feature = "testkit")]
async fn fill_snapshot(
    pool: &PgPool,
    deployment: &Deployment,
    snapshot: &'static str,
) -> Result<()> {
    let mut tx = pool.begin().await?;
    if super::standalone::is_standalone(&mut tx).await? {
        return Err(super::WrongDatabase::Standalone(deployment.clone()).into());
    }
    sqlx::query(snapshot)
        .bind(deployment.schema())
        .execute(&mut *tx)
        .await?;
    super::migrations::use_schema(&mut tx, deployment).await?;
    super::migrations::insert_identity(&mut tx, deployment, STATE_VERSION).await?;
    // The transaction already targets this broker's private schema. Install the
    // helpers here to avoid a second pool checkout and commit for every broker.
    sqlx::raw_sql(HELPERS).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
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
