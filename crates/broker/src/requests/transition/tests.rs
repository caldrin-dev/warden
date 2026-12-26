use std::time::Duration;

use sqlx::PgPool;
use warden_broker_proto::Id;

use super::{WriteTx, begin, begin_recorded, commit_recorded};
use crate::audit::{AuditError, AuditEvent, AuditLog};

async fn log() -> (tempfile::TempDir, PgPool, AuditLog) {
    let dir = tempfile::tempdir().unwrap();
    let pool = crate::store::open(&dir.path().join("warden.db"))
        .await
        .unwrap();
    let audit = AuditLog::open(&pool).await.unwrap();
    (dir, pool, audit)
}

fn events() -> Vec<AuditEvent> {
    ["first", "second"]
        .map(|message| AuditEvent::Error {
            context: "test".to_owned(),
            message: message.to_owned(),
        })
        .into()
}

async fn change(tx: &mut WriteTx) {
    sqlx::query("INSERT INTO delegates (name, digest, created) VALUES ($1, $2, 1)")
        .bind(Id::random().as_str())
        .bind("a".repeat(64))
        .execute(&mut **tx)
        .await
        .unwrap();
}

/// How many changes and how many entries there are.
async fn stored(pool: &PgPool) -> (i64, i64) {
    sqlx::query_as("SELECT (SELECT COUNT(*) FROM delegates), (SELECT COUNT(*) FROM audit_entries)")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn is_unlocked(pool: &PgPool) -> bool {
    sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtextextended(current_schema(), 0))")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_change_commits_with_its_entries_in_order() {
    let (_dir, pool, audit) = log().await;
    let mut tx = begin_recorded(&audit, &pool, &events()).await.unwrap();
    change(&mut tx).await;
    commit_recorded(&audit, tx, events()).await.unwrap();
    assert_eq!(stored(&pool).await, (1, 2));
    let text = crate::testkit::audit_text(&pool).await;
    assert!(text.find("first") < text.find("second"), "{text}");
    assert_eq!(crate::audit::verify(&pool).await.unwrap().seq, 2);
}

#[tokio::test]
async fn a_change_whose_entry_is_refused_is_over_with_its_lock_when_that_is_known() {
    let (_dir, pool, audit) = log().await;
    // A log that lacks its last entry refuses every append.
    crate::testkit::break_audit_log(&pool).await;
    let mut tx = begin(&pool).await.unwrap();
    change(&mut tx).await;
    assert!(!is_unlocked(&pool).await);
    let refused = commit_recorded(&audit, tx, events()).await;
    assert!(
        matches!(refused, Err(AuditError::KnownEntryMissing { .. })),
        "{refused:?}"
    );
    assert!(is_unlocked(&pool).await);
    assert_eq!(stored(&pool).await, (0, 0));
}

/// The caller is told that the commit failed, and cannot know that it did not. The
/// connection is not used again, and what a retry finds is whole.
#[tokio::test]
async fn a_commit_that_does_not_answer_is_an_error_and_leaves_both_or_neither() {
    let (_dir, pool, audit) = log().await;
    sqlx::raw_sql(
        "CREATE FUNCTION hang() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN PERFORM pg_sleep(4); RETURN NULL; END $$;
         CREATE CONSTRAINT TRIGGER hang AFTER INSERT ON delegates DEFERRABLE INITIALLY DEFERRED
             FOR EACH ROW EXECUTE FUNCTION hang()",
    )
    .execute(&pool)
    .await
    .unwrap();
    audit.set_statement_wait(Duration::from_millis(200));
    let mut tx = begin(&pool).await.unwrap();
    change(&mut tx).await;
    let late = commit_recorded(&audit, tx, events()).await;
    assert!(matches!(late, Err(AuditError::Late)), "{late:?}");

    // The next writer waits for the database to be done with it.
    begin(&pool).await.unwrap().rollback().await.unwrap();
    let after = stored(&pool).await;
    assert!(after == (1, 2) || after == (0, 0), "{after:?}");
    audit.append(events().remove(0)).await.unwrap();
    crate::audit::verify(&pool).await.unwrap();
}

#[tokio::test]
async fn a_dropped_transaction_rolls_back_and_lets_go_of_the_lock() {
    let (_dir, pool, _audit) = log().await;
    let mut tx = begin(&pool).await.unwrap();
    change(&mut tx).await;
    drop(tx);
    // This waits for the lock.
    begin(&pool).await.unwrap().commit().await.unwrap();
    assert_eq!(stored(&pool).await, (0, 0));
}
