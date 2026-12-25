//! Use the same PostgreSQL initialization as a new broker.
use sqlx::PgPool;
use std::path::Path;

/// Create a private test schema and its deployment marker.
///
/// # Panics
/// If initialization fails.
pub async fn new_database(path: &Path) -> PgPool {
    let pool = crate::store::initialize(path)
        .await
        .expect("initialize test database");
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

/// Leave a new database at `path` for a program to open, as a server that has
/// started once does. Unlike [`new_database`], it needs no runtime, and it may be
/// called from inside one.
///
/// # Panics
/// As for [`new_database`].
pub fn create_database(path: &Path) {
    std::thread::scope(|scope| {
        scope.spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("start a runtime")
                .block_on(async { new_database(path).await.close().await });
        });
    });
}
