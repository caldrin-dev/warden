//! Private PostgreSQL databases and roles for tests.
use sqlx::pool::PoolConnection;
use sqlx::{PgPool, Postgres};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};
use tokio::runtime::{Builder, Runtime};

/// Create a private test schema, and the file at `path` that names its deployment.
///
/// # Panics
/// If initialization fails.
pub async fn new_database(path: &Path) -> PgPool {
    crate::store::fixture::initialize_with_helpers(path)
        .await
        .expect("initialize test database")
}

/// What ends the sessions of `pg_stat_activity` for which `condition` holds, and waits until they
/// have. Where `pg_terminate_backend` waits itself, it first looks after a tenth of a second.
#[must_use]
pub fn end_sessions(condition: &str) -> String {
    format!(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE {condition}; \
         DO $$ BEGIN \
             WHILE EXISTS (SELECT FROM pg_stat_activity WHERE {condition}) LOOP \
                 PERFORM pg_sleep(0.001); \
                 PERFORM pg_stat_clear_snapshot(); \
             END LOOP; \
         END $$"
    )
}

/// A database as [`new_database`] leaves it, for tests of what is done with one. In a run of
/// `scripts/postgres-test.sh` it is a copy of the schema that the migration files made there,
/// which takes a fraction of the time. A test of the migrations uses [`new_database`].
///
/// # Panics
/// If it cannot be made.
pub async fn ready_database(path: &Path) -> PgPool {
    crate::store::fixture::fresh_broker(path)
        .await
        .expect("initialize a ready database")
}

/// Create a role for the server, with the grants that `docs/postgres.md` gives it on the
/// database `pool`, whose user is an administrator. Returns its name.
///
/// # Panics
/// As for [`grant_documented`].
pub async fn service_role(pool: &PgPool) -> String {
    let role = role_without_grants(pool).await;
    grant_documented(pool, &role).await;
    role
}

/// Create a role for the server that may do nothing yet on the database `pool`, whose user is an
/// administrator. Returns its name.
///
/// # Panics
/// If it cannot be created.
pub async fn role_without_grants(pool: &PgPool) -> String {
    let role = format!("run_{}", state_schema(pool).await);
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE ROLE {role} LOGIN")))
        .execute(pool)
        .await
        .expect("create the service role");
    role
}

/// Log in to the database of `pool` as `role`, with the settings of `pool` otherwise.
///
/// # Panics
/// If `role` cannot log in.
pub async fn log_in_as(pool: &PgPool, role: &str) -> PgPool {
    let login = (*pool.connect_options()).clone().username(role);
    let options = pool.options().clone();
    options.connect_with(login).await.expect("log in as a role")
}

async fn state_schema(pool: &PgPool) -> String {
    sqlx::query_scalar("SELECT current_schema()::text")
        .fetch_one(pool)
        .await
        .expect("the state schema")
}

/// Give `role` the grants that `docs/postgres.md` gives the server's role on the database
/// `pool`, whose user is an administrator.
///
/// # Panics
/// If the document no longer has the grants, or they fail.
pub async fn grant_documented(pool: &PgPool, role: &str) {
    const FIRST: &str = "GRANT USAGE ON SCHEMA warden TO run_warden;";
    let document = include_str!("../../../../docs/postgres.md");
    let from = document.find(FIRST).expect("the documented grants");
    let (grants, _) = document[from..].split_once("```").expect("their end");
    grant(pool, role, grants).await;
}

/// Run `grants` for `role` on the database `pool`, whose user is an administrator. They name the
/// schema `warden` and the role `run_warden`, as `docs/postgres.md` does.
///
/// # Panics
/// If they fail.
pub async fn grant(pool: &PgPool, role: &str, grants: &str) {
    let schema = state_schema(pool).await;
    let grants = grants
        .replace("run_warden", role)
        .replace("SCHEMA warden ", &format!("SCHEMA {schema} "))
        .replace(" warden.", &format!(" {schema}."));
    // Tests share the catalog schema, whose grants cannot change twice at once.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "BEGIN; SELECT pg_advisory_xact_lock(hashtextextended('service_role', 0)); \
         {grants} COMMIT;"
    )))
    .execute(pool)
    .await
    .expect("grant what the document says");
}

/// Take every connection that `pool` has made, so that the next one it gives is new. It
/// takes back a connection that was in use only some time after that was dropped, and would
/// otherwise make another one here.
///
/// # Panics
/// If a connection stays in use, or none can be taken.
pub async fn hold_all(pool: &PgPool) -> Vec<PoolConnection<Postgres>> {
    let made = || usize::try_from(pool.size()).expect("a small number");
    crate::test_wait::until("no connection is in use", || pool.num_idle() == made()).await;
    let mut held = Vec::new();
    for _ in 0..made() {
        held.push(pool.acquire().await.expect("take a connection"));
    }
    held
}

/// What [`with_database`] opened in this process, by deployment and by who connects to which
/// database. The pools stay open: connecting for each use takes longer than most uses.
static OPENED: LazyLock<Mutex<HashMap<String, PgPool>>> = LazyLock::new(Mutex::default);

/// The runtime of those pools. It has a thread of its own, so that one use can be during another.
static RUNTIME: LazyLock<Runtime> = LazyLock::new(|| {
    Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("start a runtime")
});

fn key(path: &Path) -> String {
    let chosen = crate::store::fixture::chosen();
    let who = chosen
        .as_ref()
        .map(|to| (to.get_database(), to.get_username()));
    format!("{} {who:?}", crate::store::fixture::setting(path))
}

fn opened() -> MutexGuard<'static, HashMap<String, PgPool>> {
    OPENED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Leave a new database at `path` for a program to open, as a server that has
/// started once does. Unlike [`ready_database`], it needs no runtime, and it may be
/// called from inside one.
///
/// # Panics
/// As for [`ready_database`].
pub fn create_database(path: &Path) {
    let pool = on_own_runtime(async || ready_database(path).await);
    opened().insert(key(path), pool);
}

/// As [`create_database`], with a database on which each migration file ran: for the tests of
/// those.
///
/// # Panics
/// As for [`new_database`].
pub fn create_migrated_database(path: &Path) {
    let pool = on_own_runtime(async || new_database(path).await);
    opened().insert(key(path), pool);
}

/// Run `work` on the database at `path`, made if it is not there. Like
/// [`create_database`], it needs no runtime, and it may be called from inside one. Its
/// connections are used again: `work` closes one of which it changed a setting.
///
/// # Panics
/// If the database cannot be opened, or `work` panics.
pub fn with_database<T: Send>(path: &Path, work: impl AsyncFnOnce(&PgPool) -> T + Send) -> T {
    on_own_runtime(async || {
        let known = path.exists().then(|| opened().get(&key(path)).cloned());
        let pool = if let Some(Some(pool)) = known {
            pool
        } else {
            let pool = crate::store::open(path).await.expect("open test database");
            opened().insert(key(path), pool.clone());
            pool
        };
        work(&pool).await
    })
}

/// Run `work` on a thread of its own, with the runtime of the databases.
fn on_own_runtime<T: Send>(work: impl AsyncFnOnce() -> T + Send) -> T {
    let run = || RUNTIME.block_on(work());
    std::thread::scope(|scope| scope.spawn(run).join().expect("work on a test database"))
}
