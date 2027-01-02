//! What the database says of its deployment and of the brokers on it.

use std::time::Duration;

use sqlx::postgres::PgPoolOptions;
use tokio::time::Instant;

use super::{claim_stopped, connection_options, fixture, is_catalog_pinned, pin_catalog};

mod limits;

/// warden-5fr2. Both fixture paths must produce the same initial state and
/// independent deployments, even when two brokers are created concurrently.
#[tokio::test]
async fn fresh_brokers_have_isolated_state_after_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let baseline = dir.path().join("baseline");
    let first = dir.path().join("first");
    let second = dir.path().join("second");
    // In turn: schemas that are made at the same time wait for one another.
    let real = fixture::initialize(&baseline).await.unwrap();
    let one = fixture::fresh_broker(&first).await.unwrap();
    let two = fixture::fresh_broker(&second).await.unwrap();
    let initial = async |pool: &sqlx::PgPool| {
        sqlx::query_as::<_, (i64, i64, String, Option<String>)>(
            "SELECT i.version, r.secs, row_to_json(l)::text, i.catalog
             FROM broker_identity i CROSS JOIN broker_run_time r CROSS JOIN request_limits l",
        )
        .fetch_all(pool)
        .await
        .unwrap()
    };
    let expected = initial(&real).await;
    assert_eq!(expected.len(), 1);
    assert_eq!(initial(&one).await, expected);
    assert_eq!(initial(&two).await, expected);
    assert_ne!(fixture::deployment(&first), fixture::deployment(&second));
    let audience = super::audience(&one).await.unwrap();
    assert_ne!(audience, super::audience(&two).await.unwrap());
    pin_catalog(&one, "local").await.unwrap();
    one.close().await;
    let reopened = super::open_existing(&fixture::deployment(&first))
        .await
        .unwrap();
    assert_eq!(audience, super::audience(&reopened).await.unwrap());
    assert!(is_catalog_pinned(&reopened, "local").await.unwrap());
    assert_eq!(initial(&two).await, expected);
}

/// The importer stores the approved catalog with the rest. Without one, the import was not
/// finished, and a first start must not approve whatever is configured.
#[tokio::test]
async fn an_imported_database_without_a_catalog_is_refused_and_gets_none() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("warden.db");
    fixture::initialize(&path).await.unwrap().close().await;
    let made = fixture::deployment(&path);
    let options = connection_options().await.unwrap();
    // One connection, in a transaction that is never committed: no other test sees the
    // schema, whose name is not random.
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .unwrap();
    let imported = format!(
        "BEGIN; CREATE SCHEMA warden;
         CREATE TABLE warden.broker_identity (LIKE {0}.broker_identity INCLUDING ALL);
         INSERT INTO warden.broker_identity SELECT * FROM {0}.broker_identity;
         SET LOCAL search_path = warden, pg_catalog",
        made.schema()
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(imported))
        .execute(&pool)
        .await
        .unwrap();
    let refused = is_catalog_pinned(&pool, "local").await.unwrap_err();
    assert!(
        refused.to_string().contains("no approved catalog"),
        "{refused}"
    );
    assert!(pin_catalog(&pool, "local").await.is_err(), "it was pinned");
    let stored: Option<String> = sqlx::query_scalar("SELECT catalog FROM warden.broker_identity")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, None);
    pool.close().await;
}

/// It may still run for some seconds after the database freed its lock.
#[tokio::test]
async fn a_command_that_needs_the_broker_stopped_waits_for_an_earlier_one_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let pool = fixture::initialize(&dir.path().join("warden.db"))
        .await
        .unwrap();
    let _sooner = crate::lease::SETTLE_MS.lower(300);
    let mut tx = pool.begin().await.unwrap();
    // The database would end the transaction meanwhile, and with it the claim.
    sqlx::raw_sql("SET LOCAL idle_in_transaction_session_timeout = 100")
        .execute(&mut *tx)
        .await
        .unwrap();
    let before = Instant::now();
    assert!(claim_stopped(&mut tx).await.unwrap());
    assert!(
        before.elapsed() >= Duration::from_millis(300),
        "it did not wait"
    );
    // The transaction holds the lock, and refuses a broker and another command at once.
    let mut other = pool.begin().await.unwrap();
    assert!(!claim_stopped(&mut other).await.unwrap());
    tx.commit().await.unwrap();
}
