//! Private PostgreSQL databases and roles for tests.
use sqlx::pool::PoolConnection;
use sqlx::{PgPool, Postgres};
use std::path::Path;

/// Create a private test schema, and the file at `path` that names its deployment.
///
/// # Panics
/// If initialization fails.
pub async fn new_database(path: &Path) -> PgPool {
    let pool = crate::store::fixture::initialize(path)
        .await
        .expect("initialize test database");
    with_helpers(pool).await
}

pub(super) async fn fresh_broker(path: &Path) -> PgPool {
    let pool = crate::store::fixture::fresh_broker(path)
        .await
        .expect("initialize broker database");
    with_helpers(pool).await
}

async fn with_helpers(pool: PgPool) -> PgPool {
    sqlx::raw_sql("CREATE FUNCTION json_set(body text, path text, replacement text) RETURNS text LANGUAGE sql AS $$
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
        END $$;").execute(&pool).await.expect("initialize failure fixtures");
    pool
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

/// Leave a new database at `path` for a program to open, as a server that has
/// started once does. Unlike [`new_database`], it needs no runtime, and it may be
/// called from inside one.
///
/// # Panics
/// As for [`new_database`].
pub fn create_database(path: &Path) {
    on_own_runtime(async || new_database(path).await.close().await);
}

/// Run `work` on the database at `path`, made if it is not there. Like
/// [`create_database`], it needs no runtime, and it may be called from inside one.
///
/// # Panics
/// If the database cannot be opened, or `work` panics.
pub fn with_database<T: Send>(path: &Path, work: impl AsyncFnOnce(&PgPool) -> T + Send) -> T {
    on_own_runtime(async || {
        let pool = crate::store::open(path).await.expect("open test database");
        let done = work(&pool).await;
        pool.close().await;
        done
    })
}

/// Run `work` on a thread and a runtime of its own.
fn on_own_runtime<T: Send>(work: impl AsyncFnOnce() -> T + Send) -> T {
    let run = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("start a runtime")
            .block_on(work())
    };
    std::thread::scope(|scope| scope.spawn(run).join().expect("work on a test database"))
}
