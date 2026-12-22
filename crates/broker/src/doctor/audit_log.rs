//! Whether the audit log is the one warden wrote.

use std::io;
use std::path::Path;

use warden_broker_proto::doctor::Check;

use crate::audit::{AuditError, KnownEntry, known_entry_read_only, verify_holding};
use crate::private_files::PrivateFileError;
use crate::requests::{Trouble, trouble_read_only};

/// What the audit log and the database say of each other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditLogProbe {
    /// The log verifies and holds the last entry the database knows, if it knows one.
    Whole,
    /// There is no log, and the database knows no entry.
    NoLog,
    /// As [`Self::NoLog`], but the server could not open or create one when it last tried.
    NotCreated,
    /// It ends with part of an entry: one being written, or cut short by a crash.
    Unfinished,
    /// Warden refuses it. Holds the reason.
    Refused(String),
    /// It is whole, but the server refused its log when it last looked.
    RefusedByServer,
    /// It is whole, but the server could not check or write it when it last looked.
    UnavailableToServer,
    /// It is whole, but its disk has no room for more.
    DiskFull,
    /// The log or the database could not be read. Holds the reason.
    Unreadable(String),
}

/// Free space, in bytes, below which the log's disk counts as full: a few entries.
const LEAST_FREE: u64 = 1024 * 1024;

/// Whether the disk that holds `path` has under [`LEAST_FREE`] left for warden. One that
/// does not say, or tells no size, counts as having room: this only adds to what the
/// server itself found.
fn is_disk_full(path: &Path) -> bool {
    rustix::fs::statvfs(path)
        .is_ok_and(|disk| disk.f_blocks > 0 && !has_room(disk.f_bavail, disk.f_frsize))
}

const fn has_room(blocks: u64, block_size: u64) -> bool {
    blocks.saturating_mul(block_size) >= LEAST_FREE
}

/// What is at `path` in place of the log's file, if the server would refuse it.
fn not_a_file(path: &Path) -> Option<AuditError> {
    let kind = std::fs::symlink_metadata(path).ok()?.file_type();
    let path = path.to_owned();
    if kind.is_symlink() {
        Some(PrivateFileError::SymbolicLink { path }.into())
    } else if kind.is_file() {
        None
    } else {
        Some(PrivateFileError::NotRegular { path }.into())
    }
}

/// Compare the log `audit` with the database `db`. Changes neither.
pub(super) async fn probe(db: &Path, audit: &Path) -> AuditLogProbe {
    let has_database = match tokio::fs::symlink_metadata(db).await {
        // The passkey check reports it.
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        _ => true,
    };
    // Read before the log, which a running server may add to meanwhile.
    let known = if has_database {
        match known_entry_read_only(db).await {
            Ok(known) => known,
            Err(e) => return AuditLogProbe::Unreadable(e),
        }
    } else {
        None
    };
    let (path, wanted) = (audit.to_owned(), known.clone());
    let verified = tokio::task::spawn_blocking(move || {
        // Reading follows a link, and would wait on a pipe.
        if let Some(refused) = not_a_file(&path) {
            return Err(refused);
        }
        verify_holding(&path, wanted.as_ref())?;
        Ok(is_disk_full(&path))
    })
    .await;
    let e = match verified {
        Ok(Ok(true)) => return AuditLogProbe::DiskFull,
        Ok(Ok(false)) if !has_database => return AuditLogProbe::Whole,
        Ok(Ok(false)) => {
            return match trouble_read_only(db).await {
                Ok(None) => AuditLogProbe::Whole,
                Ok(Some(Trouble::Refused)) => AuditLogProbe::RefusedByServer,
                Ok(Some(Trouble::Unavailable)) => AuditLogProbe::UnavailableToServer,
                Err(e) => AuditLogProbe::Unreadable(e),
            };
        }
        Ok(Err(e)) => e,
        Err(e) => return AuditLogProbe::Unreadable(e.to_string()),
    };
    match (&e, known) {
        (AuditError::Io(io), known) if io.kind() == io::ErrorKind::NotFound => match known {
            Some(KnownEntry { seq, .. }) if seq > 0 => AuditLogProbe::Refused(format!(
                "there is no audit log, and the last entry warden's database knows is {seq}"
            )),
            _ if !has_database => AuditLogProbe::NoLog,
            _ => match trouble_read_only(db).await {
                Ok(None) => AuditLogProbe::NoLog,
                Ok(Some(_)) => AuditLogProbe::NotCreated,
                Err(e) => AuditLogProbe::Unreadable(e),
            },
        },
        // Its reason can quote the line.
        (AuditError::Malformed { line, .. }, _) => {
            AuditLogProbe::Refused(format!("line {line} of the audit log is not an entry"))
        }
        (AuditError::UnterminatedTail { .. }, _) => AuditLogProbe::Unfinished,
        (e, _) if e.is_refusal() => AuditLogProbe::Refused(e.to_string()),
        (e, _) => AuditLogProbe::Unreadable(e.to_string()),
    }
}

pub(super) fn check(probe: AuditLogProbe) -> Check {
    const NAME: &str = "audit.log";
    match probe {
        AuditLogProbe::Whole => Check::pass(
            NAME,
            "The audit log verifies and holds the last entry the database knows.",
        ),
        AuditLogProbe::NoLog => Check::pass(NAME, "There is no audit log yet."),
        AuditLogProbe::NotCreated => Check::fail(
            NAME,
            "There is no audit log, and the server could not open or create one when it last \
             tried.",
            "The server's log has the reason, such as a full disk, or a directory that is \
             missing, not warden's or open to others. Repair that, then restart the server.",
        ),
        AuditLogProbe::Unfinished => Check::could_not_check(
            NAME,
            "The audit log ends with part of an entry: one being written, or cut short by a crash.",
            "Run doctor again. If it stays, the server repairs it with its next entry or start.",
        ),
        AuditLogProbe::Refused(reason) => Check::fail(
            NAME,
            format!("warden refuses the audit log: {reason}"),
            "Someone may have tampered with it: find out what changed it before anything else, \
             as \"If the audit log was cut or replaced\" in docs/deployment.md says. Then stop \
             warden first, whichever way out applies. Put the whole log back. Or, if it was \
             archived or no whole copy is left, keep the damaged file elsewhere and run \
             `warden-server audit accept`: it says what is missing, and accepts a new log only \
             with that entry's number.",
        ),
        AuditLogProbe::UnavailableToServer => Check::fail(
            NAME,
            "The audit log is whole, but the server could not check or write it when it last \
             looked.",
            "Run doctor again in a minute. If it stays, the server's log has the reason: a full \
             disk, a file another program keeps locked, or its permissions. Repair that, then \
             restart the server, as \"If the audit log cannot be written\" in docs/deployment.md \
             says.",
        ),
        AuditLogProbe::DiskFull => Check::fail(
            NAME,
            "The audit log is whole, but its disk is full, so warden cannot add to it.",
            "Free some space, then restart the server, as \"If the audit log cannot be written\" \
             in docs/deployment.md says.",
        ),
        AuditLogProbe::RefusedByServer => Check::fail(
            NAME,
            "The audit log is whole, but the server refused its log when it last looked: the \
             file it opened was moved or replaced, or it has not looked since the log was put \
             back.",
            "Run doctor again in a minute. If it stays, find out what replaced the file, then \
             restart the server, which opens this one.",
        ),
        AuditLogProbe::Unreadable(reason) => Check::could_not_check(
            NAME,
            format!("The audit log could not be checked: {reason}"),
            "Run doctor as the broker's user, then `warden-server audit verify`.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use sqlx::SqlitePool;
    use warden_broker_proto::Id;
    use warden_broker_proto::doctor::Status;

    use super::{AuditLogProbe, check, has_room, probe};
    use crate::audit::{AuditEvent, AuditLog};
    use crate::store;

    struct Files {
        _dir: tempfile::TempDir,
        db: PathBuf,
        log: PathBuf,
        pool: SqlitePool,
    }

    /// A database and a log of three entries that it knows.
    async fn three_entries() -> Files {
        let dir = tempfile::tempdir().unwrap();
        let (db, log) = (dir.path().join("warden.db"), dir.path().join("audit.jsonl"));
        let pool = store::open(&db).await.unwrap();
        let audit = AuditLog::open_with_database(&log, &pool).await.unwrap();
        for _ in 0..3 {
            let entry = AuditEvent::Denied { id: Id::random() };
            audit.append(entry).await.unwrap();
        }
        Files {
            _dir: dir,
            db,
            log,
            pool,
        }
    }

    #[tokio::test]
    async fn a_log_that_lacks_what_the_database_knows_is_refused_with_the_way_out() {
        let files = three_entries().await;
        assert_eq!(probe(&files.db, &files.log).await, AuditLogProbe::Whole);

        let whole = std::fs::read_to_string(&files.log).unwrap();
        let first: String = whole.split_inclusive('\n').take(1).collect();
        let changed = whole.replacen("denied", "secret-word", 1);
        for (content, reason) in [
            (Some(first.as_str()), "does not hold entry 3"),
            (Some(changed.as_str()), "line 1 of the audit log"),
            (None, "there is no audit log"),
        ] {
            match content {
                Some(content) => std::fs::write(&files.log, content).unwrap(),
                None => std::fs::remove_file(&files.log).unwrap(),
            }
            let found = probe(&files.db, &files.log).await;
            let AuditLogProbe::Refused(why) = &found else {
                panic!("{reason}: {found:?}");
            };
            assert!(why.contains(reason), "{why}");
            assert!(!why.contains("secret-word"), "{why}");
            // Looking changed nothing.
            let left = std::fs::read_to_string(&files.log).ok();
            assert_eq!(left.as_deref(), content);
            let check = check(found);
            assert_eq!(check.status, Status::Fail);
            let action = check.action.unwrap();
            // A running server would go on writing to the file being replaced.
            let stop = action.find("stop warden first").unwrap();
            assert!(stop < action.find("Put the whole log back").unwrap());
            assert!(stop < action.find("warden-server audit accept").unwrap());
        }
    }

    #[tokio::test]
    async fn part_of_an_entry_at_the_end_is_not_a_refusal() {
        let files = three_entries().await;
        let mut log = std::fs::read(&files.log).unwrap();
        log.extend_from_slice(b"{\"seq\":4");
        std::fs::write(&files.log, log).unwrap();
        let found = probe(&files.db, &files.log).await;
        assert_eq!(found, AuditLogProbe::Unfinished);
        assert_eq!(check(found).status, Status::CouldNotCheck);
    }

    #[tokio::test]
    async fn nothing_to_compare_is_no_failure() {
        let dir = tempfile::tempdir().unwrap();
        let (db, log) = (dir.path().join("warden.db"), dir.path().join("audit.jsonl"));
        assert_eq!(probe(&db, &log).await, AuditLogProbe::NoLog);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        store::open(&db).await.unwrap().close().await;
        assert_eq!(probe(&db, &log).await, AuditLogProbe::NoLog);
        std::fs::write(&log, "").unwrap();
        assert_eq!(probe(&db, &log).await, AuditLogProbe::Whole);
        assert_eq!(check(AuditLogProbe::Whole).status, Status::Pass);
    }

    /// Only the server knows that the file it opened is not the one at the path, that a
    /// lock is held each time it looks, or that a write failed.
    #[tokio::test]
    async fn a_whole_log_that_does_not_work_for_the_server_fails() {
        let files = three_entries().await;
        for (trouble, expected) in [
            ("unavailable", AuditLogProbe::UnavailableToServer),
            ("refused", AuditLogProbe::RefusedByServer),
        ] {
            sqlx::query(
                "INSERT INTO audit_notices (trouble, began_at, delivered) VALUES (?, 5, 0)",
            )
            .bind(trouble)
            .execute(&files.pool)
            .await
            .unwrap();
            let found = probe(&files.db, &files.log).await;
            assert_eq!(found, expected);
            assert_eq!(check(found).status, Status::Fail);
        }
        // What is over is not reported.
        sqlx::query("UPDATE audit_notices SET began_at = NULL, tried_at = 5")
            .execute(&files.pool)
            .await
            .unwrap();
        assert_eq!(probe(&files.db, &files.log).await, AuditLogProbe::Whole);
    }

    /// A first start that failed on the log leaves none.
    #[tokio::test]
    async fn no_log_after_a_start_that_failed_on_it_fails() {
        for trouble in ["unavailable", "refused"] {
            let dir = tempfile::tempdir().unwrap();
            let (db, log) = (dir.path().join("warden.db"), dir.path().join("audit.jsonl"));
            let pool = store::open(&db).await.unwrap();
            sqlx::query(
                "INSERT INTO audit_notices (trouble, began_at, delivered) VALUES (?, 5, 0)",
            )
            .bind(trouble)
            .execute(&pool)
            .await
            .unwrap();
            let check = check(probe(&db, &log).await);
            assert_eq!(check.status, Status::Fail, "{trouble}");
        }
    }

    #[tokio::test]
    async fn anything_but_a_file_in_place_of_the_log_is_refused() {
        let files = three_entries().await;
        let moved = files.log.with_file_name("moved.jsonl");
        std::fs::rename(&files.log, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &files.log).unwrap();
        let refused = |found| match found {
            AuditLogProbe::Refused(why) => why,
            other => panic!("{other:?}"),
        };
        let why = refused(probe(&files.db, &files.log).await);
        assert!(why.contains("symbolic link"), "{why}");
        std::fs::remove_file(&files.log).unwrap();
        std::fs::create_dir(&files.log).unwrap();
        let why = refused(probe(&files.db, &files.log).await);
        assert!(why.contains("not a regular file"), "{why}");
    }

    #[test]
    fn a_disk_without_room_for_a_few_entries_is_full() {
        assert!(!has_room(0, 4096));
        assert!(!has_room(255, 4096));
        assert!(has_room(256, 4096));
        let check = check(AuditLogProbe::DiskFull);
        assert_eq!(check.status, Status::Fail);
        assert!(check.action.unwrap().contains("restart the server"));
    }

    #[tokio::test]
    async fn a_database_that_cannot_be_read_is_not_a_pass() {
        let files = three_entries().await;
        let other = files.db.with_file_name("other.db");
        std::fs::write(&other, "not a database. ".repeat(16)).unwrap();
        let found = probe(&other, &files.log).await;
        assert!(matches!(found, AuditLogProbe::Unreadable(_)), "{found:?}");
        assert_eq!(check(found).status, Status::CouldNotCheck);
    }
}
