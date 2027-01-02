//! Changes that end access, and entries that wait, on a connection that dies.

use super::dead_connection::{DiesAt, outlast, through_relay};
use super::*;
use crate::requests::revocation::{commit_ending, end_access};
use crate::requests::{RequestError, unwritten_entries};
use crate::testkit::HungCommits;

async fn count(pool: &PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

const WAITING: &str = "SELECT count(*) FROM unwritten_audit";

/// A log whose one connection dies as `dies_at` says, and is replaced then.
struct Dying {
    /// On the same database, and does not die.
    pool: PgPool,
    relayed: PgPool,
    log: AuditLog,
    dies_at: DiesAt,
    _dirs: [tempfile::TempDir; 2],
}

impl Dying {
    async fn new() -> Self {
        let (dir, pool, _) = log().await;
        // A short path: that of a socket has a small limit.
        let sockets = tempfile::tempdir_in("/tmp").unwrap();
        let dies_at = DiesAt::default();
        let relayed = through_relay(&pool, sockets.path(), &dies_at).await;
        Self {
            log: AuditLog::open(&relayed).await.unwrap(),
            pool,
            relayed,
            dies_at,
            _dirs: [dir, sockets],
        }
    }
}

/// The entry is in the log or waits, never both or neither, wherever a move stops.
#[tokio::test]
async fn a_move_that_is_cut_leaves_the_entry_once() {
    let dying = Dying::new().await;
    let (pool, log, dies_at) = (&dying.pool, &dying.log, &dying.dies_at);
    for statement in [
        "DELETE FROM unwritten_audit",
        "INSERT INTO audit_entries",
        "INSERT INTO audit_head",
        "COMMIT",
    ] {
        let before = verify(pool).await.unwrap().seq;
        let event = denied();
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO unwritten_audit (event, took_effect_at) VALUES ($1, 5) RETURNING id",
        )
        .bind(serde_json::to_string(&event).unwrap())
        .fetch_one(pool)
        .await
        .unwrap();

        *dies_at.lock().unwrap() = Some(statement);
        let turn = log.turn_for(&event).await;
        let moving = log.move_waiting(turn, id, event.clone(), 5, Arc::new(At(5)));
        let cut = outlast(dies_at, moving).await;
        assert!(cut.is_err(), "{statement}");
        assert!(dies_at.lock().unwrap().is_none(), "{statement} was sent");
        assert_eq!(count(pool, WAITING).await, 1, "{statement}");
        assert_eq!(verify(pool).await.unwrap().seq, before, "{statement}");

        for _ in 0..2 {
            let turn = log.turn_for(&event).await;
            log.move_waiting(turn, id, event.clone(), 5, Arc::new(At(5)))
                .await
                .unwrap();
            assert_eq!(count(pool, WAITING).await, 0, "{statement}");
            assert_eq!(verify(pool).await.unwrap().seq, before + 1, "{statement}");
        }
    }
}

/// Make a change that ends access on a connection that dies at `statement`. Returns how that
/// ended, how often the change was made and how many entries wait, of which it leaves none.
async fn end_on_a_dying_connection(
    dying: &Dying,
    statement: &'static str,
) -> (Result<(), RequestError>, i64, i64) {
    let pool = &dying.pool;
    sqlx::raw_sql("CREATE TABLE ended (n BIGINT)")
        .execute(pool)
        .await
        .unwrap();
    *dying.dies_at.lock().unwrap() = Some(statement);
    let ending = end_access(&dying.log, |to| {
        let pool = dying.relayed.clone();
        async move {
            let mut tx = begin(&pool).await?;
            sqlx::query("INSERT INTO ended VALUES (1)")
                .execute(&mut *tx)
                .await?;
            commit_ending(&to, tx, vec![denied()], 5).await.map(drop)
        }
    });
    let ended = outlast(&dying.dies_at, ending).await;
    let was_sent = dying.dies_at.lock().unwrap().is_none();
    assert!(was_sent, "{statement} was sent");
    assert_eq!(verify(pool).await.unwrap().seq, 0, "{statement}");
    let made = count(pool, "SELECT count(*) FROM ended").await;
    let waiting = count(pool, WAITING).await;
    sqlx::raw_sql("DROP TABLE ended; DELETE FROM unwritten_audit")
        .execute(pool)
        .await
        .unwrap();
    (ended, made, waiting)
}

#[tokio::test]
async fn a_change_cut_while_it_writes_the_log_is_made_again_without_it() {
    let dying = Dying::new().await;
    for statement in [
        "SAVEPOINT entry",
        "INSERT INTO audit_entries",
        "INSERT INTO audit_head",
        "RELEASE SAVEPOINT",
    ] {
        let ending = Box::pin(end_on_a_dying_connection(&dying, statement));
        let (ended, made, waiting) = ending.await;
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

/// The result of `work`, whose commit is the one that hangs as number `count`: once it does,
/// the longest time that warden waits for a commit passes at once.
fn given_up<T>(
    hung: &HungCommits,
    count: i64,
    work: impl Future<Output = T>,
) -> impl Future<Output = T> {
    // Boxed before the `async` block, as in `outlast`.
    let work = Box::pin(work);
    async move {
        let passing = async {
            hung.until_hung(count).await;
            crate::test_wait::pass(STATEMENT_WAIT + GRACE).await;
        };
        in_time(async { tokio::join!(work, passing).0 }).await
    }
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
    let hung = HungCommits::new(&pool, "audit_entries").await;
    let ending = end_access(&log, |to| {
        let pool = pool.clone();
        async move {
            let mut tx = begin(&pool).await?;
            sqlx::query("INSERT INTO ended VALUES (1)")
                .execute(&mut *tx)
                .await?;
            commit_ending(&to, tx, vec![denied()], 5).await.map(drop)
        }
    });
    let ended = given_up(&hung, 1, ending).await;
    let is_unknown = matches!(ended, Err(RequestError::Audit(AuditError::CommitUnknown)));
    assert!(is_unknown, "{ended:?}");
    hung.let_go(1).await;
    crate::test_wait::within_hang("the change being made", async {
        while count(&pool, "SELECT count(*) FROM ended").await == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert_eq!(count(&pool, "SELECT count(*) FROM ended").await, 1);
    assert_eq!(count(&pool, WAITING).await, 0);
    assert_eq!(verify(&pool).await.unwrap().seq, 1);

    let event = denied();
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO unwritten_audit (event, took_effect_at) VALUES ($1, 5) RETURNING id",
    )
    .bind(serde_json::to_string(&event).unwrap())
    .fetch_one(&pool)
    .await
    .unwrap();
    let turn = log.turn_for(&event).await;
    let moving = log.move_waiting(turn, id, event.clone(), 5, Arc::new(At(5)));
    let moved = given_up(&hung, 2, moving).await;
    assert!(matches!(moved, Err(AuditError::CommitUnknown)), "{moved:?}");
    hung.end().await;
    crate::test_wait::within_hang("the entry being moved", async {
        while count(&pool, WAITING).await > 0 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    // The next pass had already read the row.
    let turn = log.turn_for(&event).await;
    log.move_waiting(turn, id, event, 5, Arc::new(At(5)))
        .await
        .unwrap();
    assert_eq!(verify(&pool).await.unwrap().seq, 2);
}

/// It may have been made, so it is not made again, and the caller is told that.
#[tokio::test]
async fn a_change_whose_commit_is_not_confirmed_is_not_repeated() {
    let dying = Dying::new().await;
    let (ended, made, waiting) = Box::pin(end_on_a_dying_connection(&dying, "COMMIT")).await;
    assert!(
        matches!(ended, Err(RequestError::Audit(AuditError::CommitUnknown))),
        "{ended:?}"
    );
    // This commit did not reach the database.
    assert_eq!((made, waiting), (0, 0));
}
