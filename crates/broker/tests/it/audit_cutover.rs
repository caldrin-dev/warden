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

/// Puts back `unwritten_audit` and `broker_identity` as 0.35.0 has them.
pub(crate) const UNDO_CUTOVER: &str = "ALTER TABLE unwritten_audit DROP COLUMN counted, \
     ADD COLUMN claim TEXT, ADD COLUMN claimed_at BIGINT; \
     ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
     UPDATE broker_identity SET version = 1; \
     ALTER TABLE broker_identity \
     ADD CONSTRAINT broker_identity_version_check CHECK (version = 1), \
     ADD CONSTRAINT broker_identity_check \
     CHECK ((audience IS NULL) = (catalog IS NULL)) NOT VALID";

async fn before_the_cutover(pool: &PgPool) {
    sqlx::raw_sql(UNDO_CUTOVER).execute(pool).await.unwrap();
}

/// The deployment, as every release up to 0.35.0 looks for it on each connection. Without
/// one it uses no table of warden's.
async fn found_by_an_old_release(pool: &PgPool) -> Option<String> {
    sqlx::query_scalar("SELECT deployment FROM broker_identity WHERE version=1")
        .fetch_optional(pool)
        .await
        .unwrap()
}

async fn versions(pool: &PgPool) -> Vec<i64> {
    sqlx::query_scalar("SELECT version FROM broker_identity")
        .fetch_all(pool)
        .await
        .unwrap()
}

/// What an old release writes would not be in the log, which then no longer verifies.
#[tokio::test]
async fn an_old_release_finds_no_deployment_after_it() {
    let broker = TestBroker::new().await;
    let pool = &broker.state().pool;
    assert_eq!(versions(pool).await, [20], "a new database");
    assert_eq!(found_by_an_old_release(pool).await, None);

    before_the_cutover(pool).await;
    assert_eq!(versions(pool).await, [1]);
    assert!(found_by_an_old_release(pool).await.is_some());

    sqlx::raw_sql(CUTOVER).execute(pool).await.unwrap();
    assert_eq!(versions(pool).await, [2], "an upgraded database");
    assert_eq!(found_by_an_old_release(pool).await, None);
}

#[tokio::test]
async fn the_database_holds_one_deployment() {
    let broker = TestBroker::new().await;
    let pool = &broker.state().pool;
    for (version, constraint) in [
        (1, "broker_identity_version_check"),
        (2, "broker_identity_version_check"),
        (3, "broker_identity_version_check"),
        (4, "broker_identity_version_check"),
        (5, "broker_identity_version_check"),
        (6, "broker_identity_version_check"),
        (7, "broker_identity_version_check"),
        (8, "broker_identity_version_check"),
        (9, "broker_identity_version_check"),
        (10, "broker_identity_version_check"),
        (11, "broker_identity_version_check"),
        (12, "broker_identity_version_check"),
        (13, "broker_identity_version_check"),
        (14, "broker_identity_version_check"),
        (15, "broker_identity_version_check"),
        (16, "broker_identity_version_check"),
        (17, "broker_identity_version_check"),
        (18, "broker_identity_version_check"),
        (19, "broker_identity_version_check"),
        (20, "broker_identity_pkey"),
        (21, "broker_identity_version_check"),
    ] {
        let error = sqlx::query(
            "INSERT INTO broker_identity (version, deployment) VALUES ($1, repeat('0', 32))",
        )
        .bind(version)
        .execute(pool)
        .await
        .unwrap_err();
        let refused = error.as_database_error().unwrap().constraint();
        assert_eq!(refused, Some(constraint), "{version}: {error}");
    }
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
    assert_eq!(versions(pool).await, [1]);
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
