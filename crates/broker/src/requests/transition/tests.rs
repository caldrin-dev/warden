use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgSslMode};
use sqlx::{Connection as _, PgConnection, PgPool};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use warden_broker_proto::Id;

use super::{CommitError, WriteTx, begin, begin_recorded, commit_recorded};
use crate::audit::{AuditError, AuditEvent, AuditLog, GRACE, STATEMENT_WAIT};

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
    let hung = crate::testkit::HungCommits::new(&pool, "delegates").await;
    let mut tx = begin(&pool).await.unwrap();
    change(&mut tx).await;
    let (late, ()) = tokio::join!(commit_recorded(&audit, tx, events()), async {
        hung.until_hung(1).await;
        crate::test_wait::pass(STATEMENT_WAIT + GRACE).await;
    });
    assert!(matches!(late, Err(AuditError::CommitUnknown)), "{late:?}");

    // The next writer waits for the database to be done with it.
    hung.end().await;
    crate::test_wait::within_hang("the commit ending", async {
        while !is_unlocked(&pool).await {
            tokio::task::yield_now().await;
        }
    })
    .await;
    let after = stored(&pool).await;
    assert!(after == (1, 2) || after == (0, 0), "{after:?}");
    audit.append(events().remove(0)).await.unwrap();
    crate::audit::verify(&pool).await.unwrap();
}

/// Other tests lower these or have them pass at once. A revocation gets the write lock
/// although two entries before it hang for all of their time.
#[tokio::test]
async fn how_long_the_write_lock_an_entry_and_a_commit_are_waited_for() {
    let (_dir, pool, audit) = log().await;
    assert_eq!(STATEMENT_WAIT, Duration::from_secs(30));
    assert_eq!(GRACE, Duration::from_secs(2));
    sqlx::raw_sql(
        "CREATE SEQUENCE allowed;
         CREATE FUNCTION note() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
                 PERFORM setval('allowed', (SELECT setting::bigint FROM pg_settings
                                            WHERE name = 'statement_timeout'));
                 RETURN NEW;
             END $$;
         CREATE TRIGGER note BEFORE INSERT ON audit_entries
             FOR EACH ROW EXECUTE FUNCTION note()",
    )
    .execute(&pool)
    .await
    .unwrap();
    let mut tx = begin(&pool).await.unwrap();
    let lock: String = sqlx::query_scalar("SELECT current_setting('lock_timeout')")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(lock, "5s");
    let ending = audit.commit_ending(tx, events(), 5, crate::audit::Keep::Always);
    assert!(ending.await.is_ok_and(|waiting| waiting.is_empty()));
    let allowed: i64 = sqlx::query_scalar("SELECT last_value FROM allowed")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(allowed, 2000);
}

/// The database's limits on a statement and on the time between two, on `conn`.
async fn limits(conn: &mut PgConnection) -> (String, String) {
    sqlx::query_as(
        "SELECT current_setting('statement_timeout'), \
         current_setting('idle_in_transaction_session_timeout')",
    )
    .fetch_one(conn)
    .await
    .unwrap()
}

/// Have the database refuse what `when` says, and say which limit it had for it.
async fn refuse_with_the_limit(pool: &PgPool, when: &str) {
    let sql = format!(
        "CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'the limit is %', current_setting('statement_timeout'); END $$;
         {when} FOR EACH ROW EXECUTE FUNCTION refuse()"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(pool)
        .await
        .unwrap();
}

/// Otherwise a client that is gone, or a statement that hangs, keeps the lock for good.
#[tokio::test]
async fn the_database_ends_a_write_transaction_that_hangs_and_no_other_one() {
    let (_dir, pool, _audit) = log().await;
    let usual = limits(&mut pool.acquire().await.unwrap()).await;
    let mut tx = begin(&pool).await.unwrap();
    assert_eq!(limits(&mut tx).await, ("10s".to_owned(), "10s".to_owned()));
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // The same connection, given back.
    let mut same = None;
    let mut others = Vec::new();
    while same.is_none() {
        let mut conn = pool.acquire().await.unwrap();
        let found: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *conn)
            .await
            .unwrap();
        if found == pid {
            same = Some(conn);
        } else {
            others.push(conn);
        }
    }
    assert_eq!(limits(&mut same.unwrap()).await, usual);
}

/// A revocation waits for the write lock for 5 s, so an entry may not hold it for longer.
#[tokio::test]
async fn an_entry_of_a_change_that_gives_access_has_two_seconds() {
    let (_dir, pool, audit) = log().await;
    refuse_with_the_limit(
        &pool,
        "CREATE TRIGGER refuse BEFORE INSERT ON audit_entries",
    )
    .await;
    let mut tx = begin(&pool).await.unwrap();
    change(&mut tx).await;
    let given = commit_recorded(&audit, tx, events()).await.unwrap_err();
    let started = audit.append(events().remove(0)).await.unwrap_err();
    for refused in [given, started] {
        assert!(refused.to_string().contains("the limit is 2s"), "{refused}");
    }
}

/// A commit that waits for a standby would be reported as made if the database ended it.
#[tokio::test]
async fn the_database_does_not_end_a_commit() {
    let (_dir, pool, audit) = log().await;
    refuse_with_the_limit(
        &pool,
        "CREATE CONSTRAINT TRIGGER refuse AFTER INSERT ON delegates \
         DEFERRABLE INITIALLY DEFERRED",
    )
    .await;
    let mut tx = begin(&pool).await.unwrap();
    change(&mut tx).await;
    let refused = commit_recorded(&audit, tx, events()).await.unwrap_err();
    // The database answered, so this is no unknown outcome.
    assert!(matches!(refused, AuditError::Database(_)), "{refused:?}");
    assert!(refused.to_string().contains("the limit is 0"), "{refused}");
    assert_eq!(stored(&pool).await, (0, 0));
}

/// A message of the protocol of `PostgreSQL`.
fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(body.len() + 4).unwrap();
    [&[kind], &length.to_be_bytes()[..], body].concat()
}

/// What sqlx makes of a server that answers a commit with an error of `severity` and `code`,
/// and is gone. A real server cannot be made to fail like that.
async fn answer_to_commit(severity: &str, code: &str) -> sqlx::Error {
    let dir = tempfile::tempdir().unwrap();
    let socket = tokio::net::UnixListener::bind(dir.path().join(".s.PGSQL.5432")).unwrap();
    let error = format!("S{severity}\0V{severity}\0C{code}\0Mit failed\0\0");
    let server = async {
        let (mut client, _) = socket.accept().await.unwrap();
        let startup = client.read_u32().await.unwrap();
        let mut rest = vec![0; usize::try_from(startup).unwrap() - 4];
        client.read_exact(&mut rest).await.unwrap();
        let ready = [message(b'R', &[0; 4]), message(b'Z', b"I")].concat();
        client.write_all(&ready).await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), b'Q');
        let answer = [message(b'E', error.as_bytes()), message(b'Z', b"I")].concat();
        client.write_all(&answer).await.unwrap();
    };
    let options = PgConnectOptions::new_without_pgpass()
        .socket(dir.path())
        .port(5432)
        .username("test")
        .ssl_mode(PgSslMode::Disable);
    let commit = async {
        let mut conn = PgConnection::connect_with(&options).await.unwrap();
        sqlx::raw_sql("COMMIT")
            .execute(&mut conn)
            .await
            .unwrap_err()
    };
    let both = async { tokio::join!(server, commit).1 };
    crate::test_wait::within_hang("the answer", both).await
}

/// A server that fails while it writes the commit can still have made it, whatever its code
/// says: recovery replays what reached the disk.
#[tokio::test]
async fn only_an_error_of_severity_error_says_that_a_commit_was_not_made() {
    for (severity, code, is_refused) in [
        ("PANIC", "58030", false),
        ("PANIC", "53100", false),
        ("FATAL", "25P04", false),
        ("FATAL", "57P01", false),
        ("ERROR", "53100", true),
        ("ERROR", "23514", true),
    ] {
        let answer = answer_to_commit(severity, code).await;
        assert!(answer.as_database_error().is_some(), "{answer:?}");
        let failed = CommitError::from(answer);
        let refused = matches!(failed, CommitError::Refused(_));
        assert_eq!(refused, is_refused, "{severity} {code}: {failed:?}");
    }
}

/// `PostgreSQL` answers such a commit with a rollback, which is no error by itself.
#[tokio::test]
async fn a_commit_after_a_failed_statement_is_an_error() {
    let (_dir, pool, _audit) = log().await;
    let mut tx = begin(&pool).await.unwrap();
    change(&mut tx).await;
    sqlx::raw_sql("SELECT 1/0")
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert!(tx.commit().await.is_err());
    assert_eq!(stored(&pool).await, (0, 0));
}

/// As when a runtime that is shut down drops its tasks.
#[test]
fn a_transaction_can_be_dropped_outside_a_runtime() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (_dir, pool, tx) = runtime.block_on(async {
        let (dir, pool, _audit) = log().await;
        let mut tx = begin(&pool).await.unwrap();
        change(&mut tx).await;
        (dir, pool, tx)
    });
    drop(tx);
    runtime.block_on(async {
        begin(&pool).await.unwrap().commit().await.unwrap();
        assert_eq!(stored(&pool).await, (0, 0));
    });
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
