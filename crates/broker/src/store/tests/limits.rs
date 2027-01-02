//! The limits that the database is given for the connections of the server.

use std::time::Duration;

use sqlx::{AssertSqlSafe, PgPool};

use super::super::{
    Deployment, SERVING_LOCK_MS, SERVING_STATEMENT_MS, fixture, open_existing, open_serving,
};
use crate::audit::AuditLog;
use crate::requests::begin;
use crate::test_wait::within_hang;

/// Low enough for a test to wait for it, and what each statement of these tests that is
/// not blocked stays under on a busy machine.
const SOON_MS: u64 = 300;

/// Longer than [`SOON_MS`], so a statement of such a time would be ended at that limit.
const LONGER: Duration = Duration::from_millis(SOON_MS + 100);

/// The limit on the wait for a lock. It can be lower: a statement that does not wait for a lock
/// has nothing to fear from it, however slow it is.
const LOCK_MS: u64 = 50;

/// A pool without limits, and the deployment to open others.
async fn deployment() -> (tempfile::TempDir, Deployment, PgPool) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("warden.db");
    let pool = fixture::initialize(&path).await.unwrap();
    (dir, fixture::deployment(&path), pool)
}

/// The limits on a statement and on the wait for a lock of a new connection of `pool`.
async fn limits(pool: &PgPool) -> (String, String) {
    sqlx::query_as("SELECT current_setting('statement_timeout'), current_setting('lock_timeout')")
        .fetch_one(pool)
        .await
        .unwrap()
}

fn code(error: &sqlx::Error) -> String {
    let answer = error.as_database_error().expect("the database answered");
    answer.code().expect("it gave a code").into_owned()
}

#[tokio::test]
async fn only_the_server_has_limits_on_each_statement() {
    let (_dir, named, unlimited) = deployment().await;
    let usual = limits(&unlimited).await;
    assert_eq!(limits(&open_existing(&named).await.unwrap()).await, usual);
    let serving = open_serving(&named).await.unwrap();
    let expected = ("30s".to_owned(), "10s".to_owned());
    assert_ne!(usual, expected);
    assert_eq!(limits(&serving).await, expected);

    // A write transaction has its own, and what follows on its connection has these again.
    let mut tx = begin(&serving).await.unwrap();
    let own: (String, String) = sqlx::query_as(
        "SELECT current_setting('statement_timeout'), current_setting('lock_timeout')",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(own, ("10s".to_owned(), "5s".to_owned()));
    tx.commit().await.unwrap();
    assert_eq!(limits(&serving).await, expected);
}

#[tokio::test]
async fn a_statement_that_waits_or_runs_too_long_is_an_error_and_its_connection_works_on() {
    let _lock = SERVING_LOCK_MS.lower(LOCK_MS);
    let _statement = SERVING_STATEMENT_MS.lower(SOON_MS);
    let (_dir, named, unlimited) = deployment().await;
    let serving = open_serving(&named).await.unwrap();
    let mut blocking = unlimited.begin().await.unwrap();
    sqlx::raw_sql("LOCK TABLE native_requests IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *blocking)
        .await
        .unwrap();
    let deleting = sqlx::query("DELETE FROM native_requests").execute(&serving);
    let sleeping = sqlx::query("SELECT pg_sleep(600)").execute(&serving);
    let (waited, ran) = tokio::join!(
        within_hang("a statement that waits for a lock", deleting),
        within_hang("a statement that runs for long", sleeping),
    );
    assert_eq!(code(&waited.unwrap_err()), "55P03");
    assert_eq!(code(&ran.unwrap_err()), "57014");
    blocking.rollback().await.unwrap();
    sqlx::query("DELETE FROM native_requests")
        .execute(&serving)
        .await
        .unwrap();
}

/// A server that waits for its standby reports a commit that was cut short as made. So
/// neither the commit of a change nor that of a statement of its own may be ended.
#[tokio::test]
async fn no_limit_ends_a_commit() {
    let _statement = SERVING_STATEMENT_MS.lower(SOON_MS);
    let (_dir, named, unlimited) = deployment().await;
    let slow = format!(
        "CREATE TABLE slow (n int);
         CREATE FUNCTION wait() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN PERFORM pg_sleep({}); RETURN NULL; END $$;
         CREATE CONSTRAINT TRIGGER wait AFTER INSERT ON slow DEFERRABLE INITIALLY DEFERRED
             FOR EACH ROW EXECUTE FUNCTION wait()",
        LONGER.as_secs_f64()
    );
    sqlx::raw_sql(AssertSqlSafe(slow))
        .execute(&unlimited)
        .await
        .unwrap();
    let serving = open_serving(&named).await.unwrap();
    let alone = sqlx::query("INSERT INTO slow VALUES (1)").execute(&serving);
    let in_transaction = async {
        let mut tx = begin(&serving).await.unwrap();
        sqlx::query("INSERT INTO slow VALUES (2)")
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await
    };
    let (alone, in_transaction) = tokio::join!(alone, in_transaction);
    alone.unwrap();
    in_transaction.unwrap();
}

/// The check of the whole log has limits of its own.
#[tokio::test]
async fn the_check_of_the_log_outlasts_the_limits() {
    let _lock = SERVING_LOCK_MS.lower(LOCK_MS);
    let _statement = SERVING_STATEMENT_MS.lower(SOON_MS);
    let (_dir, named, unlimited) = deployment().await;
    let serving = open_serving(&named).await.unwrap();
    let audit = AuditLog::open(&serving).await.unwrap();
    let mut blocking = unlimited.begin().await.unwrap();
    sqlx::raw_sql("LOCK TABLE audit_entries IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *blocking)
        .await
        .unwrap();
    let mut checking = std::pin::pin!(audit.check());
    // PostgreSQL itself says for how long the statement has been waiting.
    let waited_longer = async {
        let sql = "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
             WHERE datname = current_database() AND wait_event_type = 'Lock'
               AND clock_timestamp() - query_start > make_interval(secs => $1))";
        loop {
            let longer = sqlx::query_scalar(sql).bind(LONGER.as_secs_f64());
            if longer.fetch_one(&unlimited).await.unwrap() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! {
        early = &mut checking => panic!("the check ended early: {early:?}"),
        () = within_hang("a long wait of the check", waited_longer) => {}
    }
    blocking.rollback().await.unwrap();
    within_hang("the check", checking).await.unwrap();
}
