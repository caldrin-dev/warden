//! Integration tests for the hash-chained audit log in the database.

use std::future::poll_fn;
use std::pin::pin;
use std::task::Poll;

use futures_util::future::join_all;
use sqlx::postgres::PgConnectOptions;
use sqlx::{ConnectOptions as _, PgPool};
use tempfile::TempDir;
use warden_broker::audit::{AuditError, AuditEvent, AuditLog, export, import, verify, verify_file};
use warden_broker::audit_throttle::{Allowance, Summary};
use warden_broker::requests::Clock as _;
use warden_broker::store;
use warden_broker::testkit::{TestBroker, audit_events, audit_text, hold_write_lock};
use warden_broker_proto::{AgentName, Id};

/// Whether an error is the one a case expects.
type Expected = fn(&AuditError) -> bool;

fn denied() -> AuditEvent {
    AuditEvent::Denied {
        id: Id::random(),
        app: None,
    }
}

/// A database whose log has three entries.
async fn three_entries() -> (TempDir, PgPool, AuditLog) {
    let dir = tempfile::tempdir().unwrap();
    let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
    let log = AuditLog::open(&pool).await.unwrap();
    log.append(AuditEvent::AgentAdded {
        agent: "alpha".parse().unwrap(),
    })
    .await
    .unwrap();
    log.append(AuditEvent::Error {
        context: "ctx".to_owned(),
        message: "original text".to_owned(),
    })
    .await
    .unwrap();
    log.append(denied()).await.unwrap();
    (dir, pool, log)
}

async fn change(pool: &PgPool, sql: &'static str) {
    sqlx::raw_sql(sql).execute(pool).await.unwrap();
}

async fn head(pool: &PgPool) -> Option<(i64, String)> {
    sqlx::query_as("SELECT seq, hash FROM audit_head")
        .fetch_optional(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn entries_read_back_as_written_and_a_reopened_log_goes_on() {
    let (_dir, pool, log) = three_entries().await;
    assert_eq!(verify(&pool).await.unwrap().seq, 3);
    let text = audit_text(&pool).await;
    assert!(
        text.contains(r#""event":{"type":"error","context":"ctx","message":"original text"}"#),
        "{text}"
    );
    drop(log);

    let log = AuditLog::open(&pool).await.unwrap();
    log.append(denied()).await.unwrap();
    let end = verify(&pool).await.unwrap();
    assert_eq!(end.seq, 4);
    assert_eq!(head(&pool).await, Some((4, end.hash)));
    assert!(audit_text(&pool).await.starts_with(&text));
}

const fn is_gap(e: &AuditError, before: u64, after: u64) -> bool {
    matches!(e, AuditError::SeqGap { expected, found } if *expected == before && *found == after)
}

/// Each change, with what a verification then finds.
const CHANGES: [(&str, Expected); 13] = [
    // An edited line.
    (
        "UPDATE audit_entries SET line = replace(line, 'original text', 'forged text!')",
        |e| matches!(e, AuditError::BrokenChain { seq: 2 }),
    ),
    // An edited hash.
    (
        "UPDATE audit_entries SET hash = repeat('a', 64) WHERE seq = 2",
        |e| matches!(e, AuditError::BrokenChain { seq: 2 }),
    ),
    // An edited hash of the last row, and the same in the last entry recorded.
    (
        "UPDATE audit_entries SET hash = repeat('a', 64) WHERE seq = 3;
         UPDATE audit_head SET hash = repeat('a', 64)",
        |e| matches!(e, AuditError::BrokenChain { seq: 3 }),
    ),
    // Deleted rows: the first, one in the middle, the last, and all.
    ("DELETE FROM audit_entries WHERE seq = 1", |e| {
        is_gap(e, 1, 2)
    }),
    ("DELETE FROM audit_entries WHERE seq = 2", |e| {
        is_gap(e, 2, 3)
    }),
    (
        "DELETE FROM audit_entries WHERE seq = 3",
        |e| matches!(e, AuditError::KnownEntryMissing { known, last: 2 } if known.seq == 3),
    ),
    (
        "DELETE FROM audit_entries",
        |e| matches!(e, AuditError::KnownEntryMissing { known, last: 0 } if known.seq == 3),
    ),
    // Entries, and none recorded as the last one.
    (
        "DELETE FROM audit_head",
        |e| matches!(e, AuditError::KnownEntryMissing { known, last: 3 } if known.seq == 0),
    ),
    // Swapped rows, and one with another number.
    (
        "UPDATE audit_entries a SET line = b.line, hash = b.hash FROM audit_entries b
         WHERE (a.seq, b.seq) IN ((1, 2), (2, 1))",
        |e| is_gap(e, 1, 2),
    ),
    ("UPDATE audit_entries SET seq = 4 WHERE seq = 3", |e| {
        is_gap(e, 3, 4)
    }),
    // A field warden does not know, spaces that JSON allows, and keys in another order.
    (
        r#"UPDATE audit_entries SET line = replace(line, '"ts":', '"note":1,"ts":') WHERE seq = 2"#,
        |e| matches!(e, AuditError::Malformed { line: 2, .. }),
    ),
    (
        r#"UPDATE audit_entries SET line = replace(line, '"ts":', '"ts": ') WHERE seq = 2"#,
        |e| matches!(e, AuditError::Malformed { line: 2, .. }),
    ),
    (
        r#"UPDATE audit_entries SET line = replace(line,
               '"context":"ctx","message":"original text"',
               '"message":"original text","context":"ctx"') WHERE seq = 2"#,
        |e| matches!(e, AuditError::Malformed { line: 2, .. }),
    ),
];

/// A log opened on what a change leaves adds nothing to it.
#[tokio::test]
async fn a_changed_log_is_refused_and_takes_no_entry() {
    let (_dir, pool, _log) = three_entries().await;
    let whole = audit_text(&pool).await;
    change(
        &pool,
        "CREATE TABLE clean_entries AS TABLE audit_entries;
         CREATE TABLE clean_head AS TABLE audit_head",
    )
    .await;
    for (sql, is_expected) in CHANGES {
        change(&pool, sql).await;
        let left = audit_text(&pool).await;
        let found = verify(&pool).await.unwrap_err();
        assert!(is_expected(&found), "{sql}: {found:?} in {whole}");
        assert!(found.is_refusal(), "{sql}: {found:?}");

        let reopened = AuditLog::open(&pool).await.unwrap();
        let refused = reopened.append(denied()).await.unwrap_err();
        assert!(refused.is_refusal(), "{sql}: {refused:?}");
        assert_eq!(audit_text(&pool).await, left, "{sql}");
        change(
            &pool,
            "DELETE FROM audit_entries; INSERT INTO audit_entries TABLE clean_entries;
             DELETE FROM audit_head; INSERT INTO audit_head TABLE clean_head",
        )
        .await;
        assert_eq!(verify(&pool).await.unwrap().seq, 3, "{sql}");
    }
}

/// An entry chains to the last one there, so a writer that has the log open checks that
/// one each time. Putting the log back is enough for it to go on.
#[tokio::test]
async fn a_running_writer_adds_nothing_to_a_log_whose_end_changed() {
    let (_dir, pool, log) = three_entries().await;
    change(&pool, "CREATE TABLE whole AS TABLE audit_entries").await;
    for sql in [
        "UPDATE audit_entries SET hash = repeat('a', 64) WHERE seq = 3",
        "UPDATE audit_entries SET line = replace(line, 'denied', 'expired') WHERE seq = 3",
        "DELETE FROM audit_entries WHERE seq = 3",
        "INSERT INTO audit_entries SELECT 4, hash, line FROM audit_entries WHERE seq = 3",
        "DELETE FROM audit_entries",
    ] {
        change(&pool, sql).await;
        let left = audit_text(&pool).await;
        let refused = log.append(denied()).await.unwrap_err();
        assert!(refused.is_refusal(), "{sql}: {refused:?}");
        assert_eq!(audit_text(&pool).await, left, "{sql}");
        change(
            &pool,
            "TRUNCATE audit_entries; INSERT INTO audit_entries TABLE whole",
        )
        .await;
    }
    log.append(denied()).await.unwrap();
    assert_eq!(verify(&pool).await.unwrap().seq, 4);
}

/// Two pools, as two processes have.
#[tokio::test]
async fn two_writers_at_once_leave_one_chain() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("warden.db");
    let pool = store::open(&path).await.unwrap();
    let first = AuditLog::open(&pool).await.unwrap();
    let second = AuditLog::open(&store::open(&path).await.unwrap())
        .await
        .unwrap();
    let mut appends = tokio::task::JoinSet::new();
    for _ in 0..100 {
        for log in [first.clone(), second.clone()] {
            appends.spawn(async move { log.append(denied()).await });
        }
    }
    while let Some(appended) = appends.join_next().await {
        appended.unwrap().unwrap();
    }
    assert_eq!(verify(&pool).await.unwrap().seq, 200);
}

#[tokio::test]
async fn an_append_gives_up_on_a_held_lock_and_the_log_stays_usable() {
    let (_dir, pool, log) = three_entries().await;
    let writing = hold_write_lock(&pool).await;
    let soon = warden_broker::testkit::give_up_on_the_lock_soon();
    let late = log.append(denied()).await;
    assert!(matches!(late, Err(AuditError::LockTimeout)), "{late:?}");
    writing.rollback().await.unwrap();
    drop(soon);
    assert_eq!(verify(&pool).await.unwrap().seq, 3);
    log.append(denied()).await.unwrap();
    assert_eq!(verify(&pool).await.unwrap().seq, 4);
}

/// A refusal is recorded before it is answered, so a hung database must not hold up an
/// append for the pool's own 30 s.
#[tokio::test]
async fn an_append_gives_up_when_no_connection_is_free() {
    let (_dir, pool, log) = three_entries().await;
    let mut taken = Vec::new();
    for _ in 0..pool.options().get_max_connections() {
        taken.push(pool.acquire().await.unwrap());
    }
    let asked = std::time::Instant::now();
    // The 5 s that it waits for one pass at once. If it does not wait yet by then, or waits
    // for longer, the rest passes as it is.
    let (late, ()) = tokio::join!(log.append(denied()), async {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        warden_broker::testkit::wait::pass(std::time::Duration::from_secs(5)).await;
    });
    assert!(matches!(late, Err(AuditError::Database(_))), "{late:?}");
    let waited = asked.elapsed();
    assert!(waited < std::time::Duration::from_secs(20), "{waited:?}");
    taken.clear();
    log.append(denied()).await.unwrap();
    assert_eq!(verify(&pool).await.unwrap().seq, 4);
}

#[tokio::test]
async fn an_append_nobody_waits_for_any_more_is_still_made() {
    let (_dir, pool, log) = three_entries().await;
    let id = Id::random();
    {
        let mut appending = pin!(log.append(AuditEvent::Denied {
            id: id.clone(),
            app: None
        }));
        let first = poll_fn(|cx| Poll::Ready(appending.as_mut().poll(cx))).await;
        assert!(first.is_pending(), "it cannot be done at once");
    }
    // This one comes after it.
    log.append(denied()).await.unwrap();
    assert_eq!(verify(&pool).await.unwrap().seq, 5);
    assert_eq!(audit_events(&pool, "denied").await[1]["id"], id.as_str());
}

/// What an entry allows happens once it is committed, so it has to be on disk by then,
/// whatever the role's own setting is.
#[tokio::test]
async fn a_commit_waits_for_the_disk_whatever_the_role_s_default() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("warden.db");
    let admin = store::open(&path).await.unwrap();
    let socket = std::env::var("PGHOST").unwrap();
    let role = admin.clone();
    // On a task of its own: the role is every test's, so it is put right also when this fails.
    let checked = tokio::spawn(async move {
        for (default, expected) in [
            ("off", "on"),
            ("local", "on"),
            ("remote_apply", "remote_apply"),
        ] {
            let sql = format!("ALTER ROLE CURRENT_USER SET synchronous_commit = {default}");
            sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                .execute(&role)
                .await
                .unwrap();
            let setting = "SELECT current_setting('synchronous_commit')";
            let mut plain = PgConnectOptions::new()
                .socket(&socket)
                .connect()
                .await
                .unwrap();
            let found: String = sqlx::query_scalar(setting)
                .fetch_one(&mut plain)
                .await
                .unwrap();
            assert_eq!(found, default, "the default a new connection starts with");

            let pool = store::open(&path).await.unwrap();
            let found: String = sqlx::query_scalar(setting).fetch_one(&pool).await.unwrap();
            assert_eq!(found, expected, "{default}");
        }
    })
    .await;
    change(&admin, "ALTER ROLE CURRENT_USER RESET synchronous_commit").await;
    checked.unwrap();
}

/// Lines in the format of 0.38.0, before an approver device could approve. Their hashes were
/// computed apart from the broker.
const LOG_OF_0_38: &str = include_str!("../fixtures/audit-0.38.0.jsonl");

/// The entries that now can name an approver device keep the bytes they had without one.
#[tokio::test]
async fn entries_of_earlier_brokers_still_verify() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("audit.jsonl");
    std::fs::write(&file, LOG_OF_0_38).unwrap();
    let end = verify_file(&file).unwrap();
    assert_eq!(end.seq, 8);

    let (_dir, pool) = recorded_only(None).await;
    assert_eq!(import(&pool, &file).await.unwrap(), end);
    assert_eq!(verify(&pool).await.unwrap(), end);
    assert_eq!(audit_text(&pool).await, LOG_OF_0_38);
    let calls = audit_events(&pool, "proxy_operation").await;
    let passkeys: Vec<_> = calls.iter().map(|call| &call["passkey_id"]).collect();
    let null = serde_json::Value::Null;
    assert_eq!(
        passkeys,
        [&serde_json::json!("example-passkey"), &null, &null]
    );

    let log = AuditLog::open(&pool).await.unwrap();
    log.append(denied()).await.unwrap();
    assert_eq!(verify(&pool).await.unwrap().seq, 9);
}

#[tokio::test]
async fn an_export_verifies_and_imports_to_the_same_log() {
    let (dir, pool, _log) = three_entries().await;
    let file = dir.path().join("audit.jsonl");
    let mut out = tokio::fs::File::create(&file).await.unwrap();
    let end = export(&pool, &mut out).await.unwrap();
    assert_eq!(end.seq, 3);
    let exported = std::fs::read_to_string(&file).unwrap();
    assert_eq!(exported, audit_text(&pool).await);
    assert_eq!(verify_file(&file).unwrap(), end);

    // The database may have recorded none of the file's entries, or one before its last,
    // as a crash of the version that wrote the file could leave it.
    let cases = [
        None,
        Some(entry_on(&exported, 1)),
        Some(entry_on(&exported, 2)),
    ];
    // At once, each in a database of its own.
    let imported = cases.each_ref().map(async |recorded| {
        let (_dir, empty) = recorded_only(recorded.as_ref()).await;
        assert_eq!(import(&empty, &file).await.unwrap(), end);
        assert_eq!(audit_text(&empty).await, exported);
        assert_eq!(verify(&empty).await.unwrap(), end);
        let log = AuditLog::open(&empty).await.unwrap();
        log.append(denied()).await.unwrap();
        assert_eq!(verify(&empty).await.unwrap().seq, 4);
    });
    join_all(imported).await;
}

/// The number and hash of the entry on line `index` of `log`.
fn entry_on(log: &str, index: usize) -> (i64, String) {
    let line: serde_json::Value = serde_json::from_str(log.lines().nth(index).unwrap()).unwrap();
    (
        line["seq"].as_i64().unwrap(),
        line["hash"].as_str().unwrap().to_owned(),
    )
}

/// A database with no log that recorded `last` as the last entry, as one of a version
/// that kept its log in a file.
async fn recorded_only(last: Option<&(i64, String)>) -> (TempDir, PgPool) {
    let dir = tempfile::tempdir().unwrap();
    let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
    if let Some((seq, hash)) = last {
        sqlx::query("INSERT INTO audit_head (id, seq, hash) VALUES (1, $1, $2)")
            .bind(seq)
            .bind(hash)
            .execute(&pool)
            .await
            .unwrap();
    }
    (dir, pool)
}

#[tokio::test]
async fn an_import_that_is_refused_leaves_the_database_as_it_was() {
    let (dir, source, _log) = three_entries().await;
    let whole = audit_text(&source).await;
    let last = entry_on(&whole, 2);
    let forged = whole.replace("original text", "forged text!");
    let torn = whole.strip_suffix('\n').unwrap();
    let lines: Vec<&str> = whole.split_inclusive('\n').collect();
    let cut = lines[..2].concat();
    let cases: [(&str, &str, Expected); 3] = [
        ("an edited file", &forged, |e| {
            matches!(e, AuditError::BrokenChain { seq: 2 })
        }),
        ("an unterminated last line", torn, |e| {
            matches!(e, AuditError::UnterminatedTail { .. })
        }),
        (
            "a file without the entry recorded",
            &cut,
            |e| matches!(e, AuditError::KnownEntryMissing { known, last: 2 } if known.seq == 3),
        ),
    ];
    let file = dir.path().join("audit.jsonl");
    // Each leaves the database as it was for the next.
    let (_dir, pool) = recorded_only(Some(&last)).await;
    for (case, content, is_expected) in cases {
        std::fs::write(&file, content).unwrap();
        let refused = import(&pool, &file).await.unwrap_err();
        assert!(is_expected(&refused), "{case}: {refused:?}");
        assert_eq!(audit_text(&pool).await, "", "{case}");
        assert_eq!(head(&pool).await.as_ref(), Some(&last), "{case}");
        // The refused import is rolled back after it returned, perhaps later than these reads on
        // other connections. Until then it holds the lock of a running broker: wait for that.
        change(
            &pool,
            "SELECT pg_advisory_xact_lock(hashtextextended(current_schema(), 1))",
        )
        .await;
    }

    // A database that has a log keeps it, even when the file holds the same.
    std::fs::write(&file, &whole).unwrap();
    let refused = import(&source, &file).await.unwrap_err();
    assert!(matches!(refused, AuditError::NotEmpty), "{refused:?}");
    assert_eq!(audit_text(&source).await, whole);
}

fn held_by_the_test(agent: AgentName, count: u64) -> AuditEvent {
    AuditEvent::ReleaseRefusalsHeld { agent, count }
}

#[tokio::test]
async fn shutdown_flushes_every_registered_throttle() {
    let broker = TestBroker::new().await;
    let requests = broker.state().requests.clone();
    let throttle = requests.audit_throttles().throttle(
        "a test entry",
        Allowance {
            per_key: 1,
            overall: None,
        },
        Summary::PerKey(held_by_the_test),
    );
    let bot = AgentName::try_from("bot".to_owned()).unwrap();
    let now = broker.clock.now();
    for _ in 0..3 {
        throttle
            .record(&broker.state().audit, &bot, now, 1, denied())
            .await;
    }
    assert!(
        !broker
            .audit_types()
            .await
            .contains(&"release_refusals_held".to_owned())
    );
    // A sweep period no test waits for: only the shutdown can write the count.
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let sweeper = tokio::spawn(warden_broker::requests::sweep_loop(
        requests,
        std::time::Duration::from_secs(3600),
        stopped,
    ));
    stop.send(true).unwrap();
    sweeper.await.unwrap();
    let held = broker.audit_events("release_refusals_held").await;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0]["count"], 2);
}
