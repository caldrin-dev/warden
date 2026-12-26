//! `0009_audit_cutover.sql`, on a database as it was before.

use sqlx::PgPool;
use warden_broker::testkit::{TestBroker, break_audit_log, repair_audit_log};

const CUTOVER: &str = include_str!("../../postgres/0009_audit_cutover.sql");

/// How many columns for claims `unwritten_audit` has.
async fn claim_columns(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM pg_attribute WHERE attrelid = 'unwritten_audit'::regclass \
         AND attname IN ('claim', 'claimed_at') AND NOT attisdropped",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn before_the_cutover(pool: &PgPool) {
    sqlx::raw_sql(
        "ALTER TABLE unwritten_audit ADD COLUMN claim TEXT, ADD COLUMN claimed_at BIGINT, \
                 DROP COLUMN counted; \
                 ALTER TABLE broker_identity ADD CONSTRAINT broker_identity_check \
                 CHECK ((audience IS NULL) = (catalog IS NULL)) NOT VALID",
    )
    .execute(pool)
    .await
    .unwrap();
}

/// `psql -f` goes on after an error and commits each statement by itself, so the check and
/// the change have to be one. The database prepares no more than one statement at a time.
#[tokio::test]
async fn it_changes_nothing_by_itself_after_a_refusal() {
    let broker = TestBroker::new().await;
    let pool = &broker.state().pool;
    before_the_cutover(pool).await;
    break_audit_log(pool).await;
    let error = sqlx::query(CUTOVER).execute(pool).await.unwrap_err();
    assert!(error.to_string().contains("audit import"), "{error}");
    assert_eq!(claim_columns(pool).await, 2);
}

#[tokio::test]
async fn it_applies_to_a_new_database_and_to_a_whole_log() {
    let broker = TestBroker::new().await;
    let pool = &broker.state().pool;
    assert_eq!(claim_columns(pool).await, 0);
    for entries in 0..2 {
        assert_eq!(broker.audit_entries().await.len(), entries);
        before_the_cutover(pool).await;
        sqlx::raw_sql(CUTOVER).execute(pool).await.unwrap();
        assert_eq!(claim_columns(pool).await, 0);
        if entries == 0 {
            broker.enrollment_code().await;
        }
    }
}

#[tokio::test]
async fn it_refuses_a_log_that_does_not_end_with_the_entry_recorded() {
    let broker = TestBroker::new().await;
    let pool = &broker.state().pool;
    before_the_cutover(pool).await;
    let refused = async |what: &str| {
        let error = sqlx::raw_sql(CUTOVER).execute(pool).await.unwrap_err();
        assert!(
            error.to_string().contains("audit import"),
            "{what}: {error}"
        );
        assert_eq!(claim_columns(pool).await, 2, "{what}");
    };

    // The entry recorded is of a log that was not imported.
    break_audit_log(pool).await;
    refused("no log").await;
    repair_audit_log(pool).await;

    broker.enrollment_code().await;
    break_audit_log(pool).await;
    refused("an entry is missing").await;
    repair_audit_log(pool).await;

    sqlx::query("DELETE FROM audit_head")
        .execute(pool)
        .await
        .unwrap();
    refused("no entry recorded").await;
}
