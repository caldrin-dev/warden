//! Whether the audit log is the one warden wrote.

use std::io;
use std::path::Path;

use warden_broker_proto::doctor::Check;

use crate::audit::{AuditError, KnownEntry, known_entry_read_only, verify_holding};
use crate::requests::is_refused_read_only;

/// What the audit log and the database say of each other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditLogProbe {
    /// The log verifies and holds the last entry the database knows, if it knows one.
    Whole,
    /// There is no log, and the database knows no entry.
    NoLog,
    /// It ends with part of an entry: one being written, or cut short by a crash.
    Unfinished,
    /// Warden refuses it. Holds the reason.
    Refused(String),
    /// It is whole, but the server refused its log when it last looked.
    RefusedByServer,
    /// The log or the database could not be read. Holds the reason.
    Unreadable(String),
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
    let verified =
        tokio::task::spawn_blocking(move || verify_holding(&path, wanted.as_ref())).await;
    let e = match verified {
        Ok(Ok(_)) if !has_database => return AuditLogProbe::Whole,
        Ok(Ok(_)) => {
            return match is_refused_read_only(db).await {
                Ok(false) => AuditLogProbe::Whole,
                Ok(true) => AuditLogProbe::RefusedByServer,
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
            _ => AuditLogProbe::NoLog,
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
        AuditLogProbe::Unfinished => Check::could_not_check(
            NAME,
            "The audit log ends with part of an entry: one being written, or cut short by a crash.",
            "Run doctor again. If it stays, the server repairs it with its next entry or start.",
        ),
        AuditLogProbe::Refused(reason) => Check::fail(
            NAME,
            format!("warden refuses the audit log: {reason}"),
            "Someone may have tampered with it: find out what changed it before anything else, \
             as \"If the audit log was cut or replaced\" in docs/deployment.md says. Then put the \
             whole log back. If it was archived, or no whole copy is left, keep the damaged file \
             elsewhere, stop warden and run `warden-server audit accept`: it says what is \
             missing, and accepts a new log only with that entry's number.",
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

    use super::{AuditLogProbe, check, probe};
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
            assert!(action.contains("warden-server audit accept"), "{action}");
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

    /// Only the server knows that the file it opened is not the one at the path.
    #[tokio::test]
    async fn a_whole_log_the_server_refused_fails() {
        let files = three_entries().await;
        sqlx::query("INSERT INTO audit_refusal (id, tried_at, delivered) VALUES (1, 5, 1)")
            .execute(&files.pool)
            .await
            .unwrap();
        let found = probe(&files.db, &files.log).await;
        assert_eq!(found, AuditLogProbe::RefusedByServer);
        assert_eq!(check(found).status, Status::Fail);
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
