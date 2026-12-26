//! Changes that end access, and entries that wait, on a connection that dies.

use super::dead_connection::{DiesAt, through_relay};
use super::*;
use crate::requests::RequestError;
use crate::requests::revocation::{commit_ending, end_access};

async fn count(pool: &PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

const WAITING: &str = "SELECT count(*) FROM unwritten_audit";

/// The entry is in the log or waits, never both or neither, wherever a move stops.
#[tokio::test]
async fn a_move_that_is_cut_leaves_the_entry_once() {
    for statement in [
        "DELETE FROM unwritten_audit",
        "INSERT INTO audit_entries",
        "INSERT INTO audit_head",
        "COMMIT",
    ] {
        let (_dir, pool, log) = log().await;
        log.append(denied()).await.unwrap();
        // A short path: that of a socket has a small limit.
        let sockets = tempfile::tempdir_in("/tmp").unwrap();
        let dies_at = DiesAt::default();
        let relayed = through_relay(&pool, sockets.path(), &dies_at).await;
        let log = AuditLog::open(&relayed).await.unwrap();
        log.set_statement_wait(SHORT_STATEMENT);
        let event = denied();
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO unwritten_audit (event, took_effect_at) VALUES ($1, 5) RETURNING id",
        )
        .bind(serde_json::to_string(&event).unwrap())
        .fetch_one(&pool)
        .await
        .unwrap();

        *dies_at.lock().unwrap() = Some(statement);
        let cut = in_time(log.move_waiting(id, event.clone(), 5, Arc::new(At(5)))).await;
        assert!(cut.is_err(), "{statement}");
        assert!(dies_at.lock().unwrap().is_none(), "{statement} was sent");
        assert_eq!(count(&pool, WAITING).await, 1, "{statement}");
        assert_eq!(verify(&pool).await.unwrap().seq, 1, "{statement}");

        for _ in 0..2 {
            log.move_waiting(id, event.clone(), 5, Arc::new(At(5)))
                .await
                .unwrap();
            assert_eq!(count(&pool, WAITING).await, 0, "{statement}");
            assert_eq!(verify(&pool).await.unwrap().seq, 2, "{statement}");
        }
    }
}

/// Make a change that ends access on a connection that dies at `statement`.
async fn end_on_a_dying_connection(
    statement: &'static str,
) -> (Result<(), RequestError>, i64, i64) {
    let (_dir, pool, _) = log().await;
    sqlx::raw_sql("CREATE TABLE ended (n BIGINT)")
        .execute(&pool)
        .await
        .unwrap();
    let sockets = tempfile::tempdir_in("/tmp").unwrap();
    let dies_at = DiesAt::default();
    let relayed = through_relay(&pool, sockets.path(), &dies_at).await;
    let log = AuditLog::open(&relayed).await.unwrap();
    log.set_statement_wait(SHORT_STATEMENT);
    *dies_at.lock().unwrap() = Some(statement);
    let ended = in_time(end_access(&log, |to| {
        let pool = relayed.clone();
        async move {
            let mut tx = begin(&pool).await?;
            sqlx::query("INSERT INTO ended VALUES (1)")
                .execute(&mut *tx)
                .await?;
            commit_ending(&to, tx, vec![denied()], 5).await.map(drop)
        }
    }))
    .await;
    assert!(dies_at.lock().unwrap().is_none(), "{statement} was sent");
    assert_eq!(verify(&pool).await.unwrap().seq, 0, "{statement}");
    let made = count(&pool, "SELECT count(*) FROM ended").await;
    (ended, made, count(&pool, WAITING).await)
}

#[tokio::test]
async fn a_change_cut_while_it_writes_the_log_is_made_again_without_it() {
    for statement in [
        "SAVEPOINT entry",
        "INSERT INTO audit_entries",
        "INSERT INTO audit_head",
        "RELEASE SAVEPOINT",
    ] {
        let (ended, made, waiting) = end_on_a_dying_connection(statement).await;
        ended.unwrap();
        assert_eq!((made, waiting), (1, 1), "{statement}");
    }
}

/// It may have been made, so it is not made again, and the caller is told that.
#[tokio::test]
async fn a_change_whose_commit_is_not_confirmed_is_not_repeated() {
    let (ended, made, waiting) = end_on_a_dying_connection("COMMIT").await;
    assert!(
        matches!(ended, Err(RequestError::Audit(AuditError::CommitUnknown))),
        "{ended:?}"
    );
    // This commit did not reach the database.
    assert_eq!((made, waiting), (0, 0));
}
