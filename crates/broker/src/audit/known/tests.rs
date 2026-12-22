//! Tests of a log checked against the last entry the database knows.

use std::fs;
use std::path::PathBuf;

use sqlx::SqlitePool;
use warden_broker_proto::Id;

use super::{KnownEntry, load};
use crate::audit::{AuditError, AuditEvent, AuditLog, verify};
use crate::store;

fn event() -> AuditEvent {
    AuditEvent::Denied { id: Id::random() }
}

async fn setup(dir: &tempfile::TempDir) -> (SqlitePool, PathBuf) {
    let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
    (pool, dir.path().join("audit.jsonl"))
}

async fn known_seq(pool: &SqlitePool) -> Option<u64> {
    load(pool).await.unwrap().map(|known| known.seq)
}

async fn store(pool: &SqlitePool, entry: &KnownEntry) {
    sqlx::query("UPDATE audit_head SET seq = ?, hash = ?")
        .bind(i64::try_from(entry.seq).unwrap())
        .bind(&entry.hash)
        .execute(pool)
        .await
        .unwrap();
}

fn first_lines(log: &str, n: usize) -> String {
    log.split_inclusive('\n').take(n).collect()
}

/// The first start after the upgrade: the log exists and the database knows nothing.
#[tokio::test]
async fn a_database_that_knows_no_entry_takes_the_last_one_of_the_log() {
    let dir = tempfile::tempdir().unwrap();
    let (pool, path) = setup(&dir).await;
    let before = AuditLog::open(&path).await.unwrap();
    before.append(event()).await.unwrap();
    before.append(event()).await.unwrap();
    drop(before);
    assert_eq!(known_seq(&pool).await, None);

    let log = AuditLog::open_with_database(&path, &pool).await.unwrap();
    assert_eq!(known_seq(&pool).await, Some(2));
    log.append(event()).await.unwrap();
    assert_eq!(known_seq(&pool).await, Some(3));
}

/// A crash after the log was written and before the database was, or a database
/// restored from an older backup.
#[tokio::test]
async fn a_log_ahead_of_the_database_is_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let (pool, path) = setup(&dir).await;
    let log = AuditLog::open_with_database(&path, &pool).await.unwrap();
    log.append(event()).await.unwrap();
    let old = load(&pool).await.unwrap().unwrap();
    log.append(event()).await.unwrap();
    log.append(event()).await.unwrap();
    store(&pool, &old).await;

    // For the process that has the log open, and for one that opens it.
    log.append(event()).await.unwrap();
    assert_eq!(known_seq(&pool).await, Some(4));
    store(&pool, &old).await;
    AuditLog::open_with_database(&path, &pool).await.unwrap();
    assert_eq!(known_seq(&pool).await, Some(4));
    assert_eq!(verify(&path).unwrap(), 4);
}

/// A torn tail is not repaired, and nothing recorded, in a log that is refused.
#[tokio::test]
async fn a_log_restored_from_an_older_copy_is_refused_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let (pool, path) = setup(&dir).await;
    let log = AuditLog::open_with_database(&path, &pool).await.unwrap();
    for _ in 0..3 {
        log.append(event()).await.unwrap();
    }
    drop(log);
    let whole = fs::read_to_string(&path).unwrap();
    for older in [first_lines(&whole, 2), whole[..whole.len() - 9].to_owned()] {
        fs::write(&path, &older).unwrap();
        let got = AuditLog::open_with_database(&path, &pool).await;
        assert!(matches!(
            got.err(),
            Some(AuditError::KnownEntryMissing { known, last: 2 }) if known.seq == 3
        ));
        assert_eq!(fs::read_to_string(&path).unwrap(), older);
    }
    fs::write(&path, &whole).unwrap();
    AuditLog::open_with_database(&path, &pool).await.unwrap();
}

/// A running server that last wrote entry 1 learns from the database that a command
/// added entry 2, and so notices when that one is cut.
#[tokio::test]
async fn an_entry_of_another_process_that_was_cut_is_missed() {
    let dir = tempfile::tempdir().unwrap();
    let (pool, path) = setup(&dir).await;
    let server = AuditLog::open_with_database(&path, &pool).await.unwrap();
    server.append(event()).await.unwrap();
    let command = AuditLog::open_with_database(&path, &pool).await.unwrap();
    command.append(event()).await.unwrap();
    let whole = fs::read_to_string(&path).unwrap();
    let cut = first_lines(&whole, 1);
    fs::write(&path, &cut).unwrap();

    for _ in 0..2 {
        let got = server.append(event()).await;
        assert!(
            matches!(got, Err(AuditError::KnownEntryMissing { .. })),
            "{got:?}"
        );
    }
    assert_eq!(fs::read_to_string(&path).unwrap(), cut);
    fs::write(&path, &whole).unwrap();
    server.append(event()).await.unwrap();
    assert_eq!(verify(&path).unwrap(), 3);
}

#[tokio::test]
async fn processes_writing_at_once_leave_the_last_entry_known() {
    let dir = tempfile::tempdir().unwrap();
    let (pool, path) = setup(&dir).await;
    let a = AuditLog::open_with_database(&path, &pool).await.unwrap();
    let b = AuditLog::open_with_database(&path, &pool).await.unwrap();
    let write = async |log: AuditLog| {
        for _ in 0..25 {
            log.append_known(event()).await.unwrap();
        }
    };
    tokio::join!(write(a), write(b));
    assert_eq!(verify(&path).unwrap(), 50);
    assert_eq!(known_seq(&pool).await, Some(50));
}

/// What is in the log is on record even if the database cannot say so, but an entry
/// whose other copy is about to be deleted has to be known.
#[tokio::test]
async fn an_entry_the_database_cannot_note_is_written_and_reported() {
    let dir = tempfile::tempdir().unwrap();
    let (pool, path) = setup(&dir).await;
    let log = AuditLog::open_with_database(&path, &pool).await.unwrap();
    pool.close().await;
    log.append(event()).await.unwrap();
    let got = log.append_known(event()).await;
    assert!(
        matches!(got, Err(AuditError::KnownEntryNotStored(_))),
        "{got:?}"
    );
    assert_eq!(verify(&path).unwrap(), 2);
}
