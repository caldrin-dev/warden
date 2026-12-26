//! Changes that end access, and entries that wait, on a connection that dies.

use super::dead_connection::{DiesAt, through_relay};
use super::*;
use crate::requests::revocation::{commit_ending, end_access};
use crate::requests::{RequestError, unwritten_entries};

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

/// The entries of one change stay in order: after one that the log refuses, the others wait
/// too. One that is refused for its own length says nothing of those after it.
#[tokio::test]
async fn entries_after_a_refused_one_wait_unless_it_was_only_too_long() {
    for is_too_long in [true, false] {
        let (_dir, pool, log) = log().await;
        let refused = if is_too_long {
            log.set_max_line(500);
            "x".repeat(500)
        } else {
            sqlx::raw_sql(
                "CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$
                     BEGIN RAISE EXCEPTION 'refused'; END $$;
                 CREATE TRIGGER refuse BEFORE INSERT ON audit_entries FOR EACH ROW
                     WHEN (strpos(NEW.line, 'second') > 0) EXECUTE FUNCTION refuse()",
            )
            .execute(&pool)
            .await
            .unwrap();
            "second".to_owned()
        };
        let events = ["first".to_owned(), refused, "third".to_owned()].map(|message| {
            let context = "test".to_owned();
            AuditEvent::Error { context, message }
        });
        let tx = begin(&pool).await.unwrap();
        let ended = log.commit_ending(tx, events.to_vec(), 5, Keep::Always);
        let waiting = ended
            .await
            .unwrap_or_else(|failed| panic!("{}", failed.error));

        let (left, written) = if is_too_long {
            (&events[1..2], &["first", "third"][..])
        } else {
            (&events[1..], &["first"][..])
        };
        assert_eq!(waiting.len(), left.len(), "{is_too_long}");
        assert_eq!(unwritten_entries(&pool).await.unwrap(), left);
        let entries = crate::testkit::audit_entries(&pool).await;
        let found: Vec<_> = entries
            .iter()
            .map(|line| line["event"]["message"].as_str().unwrap())
            .collect();
        assert_eq!(found, written);
        verify(&pool).await.unwrap();
    }
}

/// Have each commit that adds a row to `table` hang until the result is rolled back.
async fn hang_commits(pool: &PgPool, table: &str) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let sql = format!(
        "CREATE FUNCTION hang() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
                 WHILE NOT pg_try_advisory_xact_lock_shared(
                     hashtextextended(current_schema(), 7)) LOOP
                     PERFORM pg_sleep(0.01);
                 END LOOP;
                 RETURN NULL;
             END $$;
         CREATE CONSTRAINT TRIGGER hang AFTER INSERT ON {table}
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION hang()"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(pool)
        .await
        .unwrap();
    let mut hanging = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended(current_schema(), 7))")
        .execute(&mut *hanging)
        .await
        .unwrap();
    hanging
}

/// The commit reaches the database, which makes it after warden has given up on it: the
/// change is there once with its entry, and so is an entry that was moved.
#[tokio::test]
async fn a_commit_that_is_made_after_all_leaves_one_change_and_one_entry() {
    let (_dir, pool, log) = log().await;
    sqlx::raw_sql("CREATE TABLE ended (n BIGINT)")
        .execute(&pool)
        .await
        .unwrap();
    log.set_statement_wait(Duration::from_secs(1));
    let hanging = hang_commits(&pool, "ended").await;
    let ended = in_time(end_access(&log, |to| {
        let pool = pool.clone();
        async move {
            let mut tx = begin(&pool).await?;
            sqlx::query("INSERT INTO ended VALUES (1)")
                .execute(&mut *tx)
                .await?;
            commit_ending(&to, tx, vec![denied()], 5).await.map(drop)
        }
    }))
    .await;
    let is_unknown = matches!(ended, Err(RequestError::Audit(AuditError::CommitUnknown)));
    assert!(is_unknown, "{ended:?}");
    hanging.rollback().await.unwrap();
    crate::test_wait::within_hang("the change being made", async {
        while count(&pool, "SELECT count(*) FROM ended").await == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert_eq!(count(&pool, "SELECT count(*) FROM ended").await, 1);
    assert_eq!(count(&pool, WAITING).await, 0);
    assert_eq!(verify(&pool).await.unwrap().seq, 1);

    sqlx::raw_sql("DROP TRIGGER hang ON ended; DROP FUNCTION hang")
        .execute(&pool)
        .await
        .unwrap();
    let event = denied();
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO unwritten_audit (event, took_effect_at) VALUES ($1, 5) RETURNING id",
    )
    .bind(serde_json::to_string(&event).unwrap())
    .fetch_one(&pool)
    .await
    .unwrap();
    let hanging = hang_commits(&pool, "audit_entries").await;
    let moved = in_time(log.move_waiting(id, event.clone(), 5, Arc::new(At(5)))).await;
    assert!(matches!(moved, Err(AuditError::CommitUnknown)), "{moved:?}");
    hanging.rollback().await.unwrap();
    crate::test_wait::within_hang("the entry being moved", async {
        while count(&pool, WAITING).await > 0 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    // The next pass had already read the row.
    log.move_waiting(id, event, 5, Arc::new(At(5)))
        .await
        .unwrap();
    assert_eq!(verify(&pool).await.unwrap().seq, 2);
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
