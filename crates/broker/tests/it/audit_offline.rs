//! What the owner does to the audit log with warden stopped: importing the file of an
//! earlier version, exporting, checking a file and accepting another log.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use sqlx::PgPool;
use tempfile::TempDir;
use warden_broker::audit::{AuditError, AuditEvent, AuditLog, import, verify, verify_file};
use warden_broker::store;
use warden_broker::testkit::{audit_text, create_database, with_database};
use warden_broker_proto::Id;

/// Lines in the format of 0.34.0, the last version that kept its log in a file.
const OLD_LOG: &str = include_str!("../fixtures/audit-0.34.0.jsonl");
const OLD_LOG_HASH: &str = "0be4a14fa23205c1d2618ef62b1c4d433d8061167da98577fb777909d4944093";

fn denied() -> AuditEvent {
    AuditEvent::Denied { id: Id::random() }
}

async fn change(pool: &PgPool, sql: &'static str) {
    sqlx::raw_sql(sql).execute(pool).await.unwrap();
}

/// A database that recorded the last entry of [`OLD_LOG`] and has no log, and the file.
async fn before_the_import() -> (TempDir, PgPool, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
    sqlx::query("INSERT INTO audit_head (id, seq, hash) VALUES (1, 5, $1)")
        .bind(OLD_LOG_HASH)
        .execute(&pool)
        .await
        .unwrap();
    let file = dir.path().join("audit.jsonl");
    std::fs::write(&file, OLD_LOG).unwrap();
    (dir, pool, file)
}

/// The number and hash the database recorded last.
async fn head(pool: &PgPool) -> (i64, String) {
    sqlx::query_as("SELECT seq, hash FROM audit_head")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn the_file_of_0_34_0_is_imported_byte_for_byte_and_goes_on() {
    let (_dir, pool, file) = before_the_import().await;
    let end = verify_file(&file).unwrap();
    assert_eq!((end.seq, end.hash.as_str()), (5, OLD_LOG_HASH));
    assert_eq!(import(&pool, &file).await.unwrap(), end);
    assert_eq!(audit_text(&pool).await, OLD_LOG);
    let log = AuditLog::open(&pool).await.unwrap();
    log.append(denied()).await.unwrap();
    assert_eq!(verify(&pool).await.unwrap().seq, 6);
}

#[tokio::test]
async fn a_file_with_a_line_that_is_no_entry_is_not_imported() {
    let (_dir, pool, file) = before_the_import().await;
    let unknown = OLD_LOG.replace("\"type\":\"denied\"", "\"type\":\"unheard_of\"");
    std::fs::write(&file, unknown).unwrap();
    let refused = import(&pool, &file).await.unwrap_err();
    assert!(
        matches!(refused, AuditError::Malformed { line: 3, .. }),
        "{refused:?}"
    );
    assert_eq!(audit_text(&pool).await, "");
    assert_eq!(head(&pool).await, (5, OLD_LOG_HASH.to_owned()));
}

/// A database that recorded entries and has none was not imported into yet, or lost
/// them all. Whatever opens the log stops, so that nothing waits for the log by then and
/// keeps the import from being made.
#[tokio::test]
async fn a_log_that_was_not_imported_does_not_open_and_says_what_to_do() {
    let (_dir, pool, file) = before_the_import().await;
    let missing = AuditLog::open(&pool).await.map(drop).unwrap_err();
    assert!(!missing.is_refusal(), "{missing:?}");
    let said = missing.to_string();
    assert!(said.contains("warden-server audit import"), "{said}");
    assert!(said.contains("warden-server audit accept"), "{said}");
    import(&pool, &file).await.unwrap();
    AuditLog::open(&pool).await.unwrap();
}

/// A broker holds this lock for as long as it runs.
const CLAIM: &str = "SELECT pg_advisory_lock(hashtextextended(current_schema(), 1))";
const RELEASE: &str = "SELECT pg_advisory_unlock(hashtextextended(current_schema(), 1))";

#[tokio::test]
async fn neither_an_import_nor_an_accepted_log_goes_beside_a_running_broker() {
    let (_dir, pool, file) = before_the_import().await;
    let mut broker = pool.acquire().await.unwrap();
    sqlx::query(CLAIM).execute(&mut *broker).await.unwrap();
    let imported = import(&pool, &file).await.unwrap_err();
    let accepted = AuditLog::accept(&pool, 5).await.unwrap_err();
    for refused in [imported, accepted] {
        assert!(
            refused.to_string().contains("stop warden first"),
            "{refused}"
        );
    }
    assert_eq!(audit_text(&pool).await, "");
    assert_eq!(head(&pool).await, (5, OLD_LOG_HASH.to_owned()));

    sqlx::query(RELEASE).execute(&mut *broker).await.unwrap();
    import(&pool, &file).await.unwrap();
    // The lock ends with the import: a broker can start.
    let is_free: bool =
        sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtextextended(current_schema(), 1))")
            .fetch_one(&mut *broker)
            .await
            .unwrap();
    assert!(is_free);
}

/// The first entry of the new log fails after the old one was moved: all of it is undone.
#[tokio::test]
async fn a_log_that_cannot_be_accepted_stays_as_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
    let log = AuditLog::open(&pool).await.unwrap();
    for _ in 0..3 {
        log.append(denied()).await.unwrap();
    }
    change(
        &pool,
        "DELETE FROM audit_entries WHERE seq = 1;
         CREATE FUNCTION refuse_entry() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'no entry today'; END $$;
         CREATE TRIGGER entry BEFORE INSERT ON audit_entries
             FOR EACH ROW EXECUTE FUNCTION refuse_entry()",
    )
    .await;
    let (left, recorded) = (audit_text(&pool).await, head(&pool).await);
    assert_eq!(left.lines().count(), 2);

    let failed = AuditLog::accept(&pool, 3).await.unwrap_err();
    assert!(failed.to_string().contains("no entry today"), "{failed}");
    assert_eq!(audit_text(&pool).await, left);
    assert_eq!(head(&pool).await, recorded);
    assert_eq!(archives(&pool).await, 0);

    change(&pool, "DROP TRIGGER entry ON audit_entries").await;
    AuditLog::accept(&pool, 3).await.unwrap();
    assert_eq!(verify(&pool).await.unwrap().seq, 1);
    assert_eq!(archives(&pool).await, 1);
}

async fn archives(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM information_schema.tables \
         WHERE table_schema = current_schema() AND table_name LIKE 'audit_entries_archive_%'",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The commands, by the real binary, against the database `db`.
fn run(db: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_warden-server"))
        .arg("audit")
        .args(args)
        .env("WARDEN_DB_PATH", db)
        .output()
        .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[test]
fn the_commands_import_check_and_export_a_log() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("warden.db");
    create_database(&db);
    let file = dir.path().join("audit.jsonl");
    let path = file.to_str().unwrap();
    std::fs::write(&file, OLD_LOG).unwrap();
    let whole = format!("5 entries, last hash {OLD_LOG_HASH}");

    // The file, while the database has nothing.
    let checked = run(&db, &["verify", "--from", path]);
    assert!(checked.status.success(), "{checked:?}");
    assert!(text(&checked.stdout).contains(&format!("audit log ok: {whole}")));
    let empty = run(&db, &["verify"]);
    assert!(
        text(&empty.stdout).contains("audit log ok: 0 entries"),
        "{empty:?}"
    );

    let imported = run(&db, &["import", path]);
    assert!(imported.status.success(), "{imported:?}");
    assert!(text(&imported.stdout).contains(&format!("imported {whole}")));
    assert_eq!(text(&imported.stderr), "");
    // Without statistics, a check of a large log could be planned as a sort of all of it.
    let rows: f32 = with_database(&db, async |pool| {
        sqlx::query_scalar("SELECT reltuples FROM pg_class WHERE oid = 'audit_entries'::regclass")
            .fetch_one(pool)
            .await
            .unwrap()
    });
    assert!((rows - 5.0).abs() < f32::EPSILON, "{rows}");
    let checked = run(&db, &["verify"]);
    assert!(text(&checked.stdout).contains(&format!("audit log ok: {whole}")));

    // Only the log is on standard output.
    let exported = run(&db, &["export"]);
    assert!(exported.status.success(), "{exported:?}");
    assert_eq!(text(&exported.stdout), OLD_LOG);
    assert!(text(&exported.stderr).contains(&format!("exported {whole}")));

    // What is refused fails, and changes nothing.
    let again = run(&db, &["import", path]);
    assert!(!again.status.success(), "{again:?}");
    assert!(
        text(&again.stderr).contains("nothing was imported"),
        "{again:?}"
    );
    std::fs::write(&file, OLD_LOG.replace("quoted", "forged")).unwrap();
    let forged = run(&db, &["verify", "--from", path]);
    assert!(!forged.status.success(), "{forged:?}");
    assert!(
        text(&forged.stderr).contains("broken at seq 4"),
        "{forged:?}"
    );
    let left = with_database(&db, async |pool| {
        let left = audit_text(pool).await;
        change(pool, "DELETE FROM audit_entries WHERE seq = 5").await;
        left
    });
    assert_eq!(left, OLD_LOG);
    let cut = run(&db, &["export"]);
    assert!(!cut.status.success(), "{cut:?}");
    assert!(
        text(&cut.stderr).contains("the output is not whole"),
        "{cut:?}"
    );
}
