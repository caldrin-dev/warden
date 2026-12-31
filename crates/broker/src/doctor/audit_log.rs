//! Whether the audit log is the one warden wrote.

use warden_broker_proto::doctor::Check;

use crate::audit::{AuditError, verify};
use crate::requests::{Trouble, trouble_read_only};
use crate::store::{self, Deployment};

/// What the audit log's table holds, and what the server says of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditLogProbe {
    /// The log verifies and ends with the last entry warden recorded.
    Whole,
    /// There is no database yet.
    NoLog,
    /// Warden refuses it. Holds the reason.
    Refused(String),
    /// It is whole, but the server refused it when it last looked.
    RefusedByServer,
    /// It is whole, but the server could not check it when it last looked.
    UnavailableToServer,
    /// It could not be read. Holds the reason.
    Unreadable(String),
    /// The database is not ready for this version, which does not start on it.
    NotMigrated(store::MissingMigration),
}

/// Verify the log in the database `db`. Changes nothing.
pub(super) async fn probe(db: &Deployment) -> AuditLogProbe {
    let pool = match store::open_read_only(db).await {
        Ok(pool) => pool,
        // The passkey check reports it.
        Err(e) if store::is_missing(&e) => return AuditLogProbe::NoLog,
        Err(e) => return AuditLogProbe::Unreadable(e.to_string()),
    };
    // First, as a log that was not imported yet also reads as one that was cut.
    let missing = store::missing_migration(&pool).await;
    let verified = verify(&pool).await;
    pool.close().await;
    match missing {
        Ok(None) => {}
        Ok(Some(missing)) => return AuditLogProbe::NotMigrated(missing),
        Err(e) => return AuditLogProbe::Unreadable(e.to_string()),
    }
    match verified {
        Ok(_) => match trouble_read_only(db).await {
            Ok(None) => AuditLogProbe::Whole,
            Ok(Some(Trouble::Refused)) => AuditLogProbe::RefusedByServer,
            Ok(Some(Trouble::Unavailable)) => AuditLogProbe::UnavailableToServer,
            Err(e) => AuditLogProbe::Unreadable(e),
        },
        // Its reason can quote the line.
        Err(AuditError::Malformed { line, .. }) => {
            AuditLogProbe::Refused(format!("line {line} of the audit log is not an entry"))
        }
        Err(e) if e.is_refusal() => AuditLogProbe::Refused(e.to_string()),
        Err(e) => AuditLogProbe::Unreadable(e.to_string()),
    }
}

pub(super) fn check(probe: AuditLogProbe) -> Check {
    const NAME: &str = "audit.log";
    match probe {
        AuditLogProbe::Whole => Check::pass(
            NAME,
            "The audit log verifies and ends with the last entry warden recorded.",
        ),
        AuditLogProbe::NoLog => Check::pass(NAME, "There is no database yet, so no audit log."),
        AuditLogProbe::NotMigrated(missing) => Check::fail(
            NAME,
            format!("warden does not start: {missing}."),
            format!(
                "Do that, as \"{}\" in docs/upgrading.md says, then run doctor again: it has not \
                 judged the log.",
                missing.upgrade_section()
            ),
        ),
        AuditLogProbe::Refused(reason) => Check::fail(
            NAME,
            format!("warden refuses the audit log: {reason}"),
            "Someone may have tampered with it: find out what changed it before anything else, \
             as \"If the audit log was cut or replaced\" in docs/deployment.md says. Then stop \
             warden first, whichever way out applies. Put the whole log back from a backup of \
             the database. Or, if no whole copy is left, run `warden-server audit accept`: it \
             says what is missing, and starts a new log only with that entry's number.",
        ),
        AuditLogProbe::UnavailableToServer => Check::fail(
            NAME,
            "The audit log is whole, but the server could not check or write it when it last looked.",
            "Run doctor again in a minute: the running server looks again every 15 s. If it stays, \
             the server's log has the reason, as \"If the audit log cannot be written\" in \
             docs/deployment.md says. After a full disk or a failed commit, it stays until the \
             next audit entry is written.",
        ),
        AuditLogProbe::RefusedByServer => Check::fail(
            NAME,
            "The audit log is whole, but the server refused it when it last looked: it was put \
             back since, or the server has not verified all of it again.",
            "Find out what changed it, then restart the server, which verifies it.",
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

    use sqlx::PgPool;
    use warden_broker_proto::Id;
    use warden_broker_proto::doctor::Status;

    use super::{AuditLogProbe, check, probe};
    use crate::audit::{AuditEvent, AuditLog};
    use crate::store;

    struct Files {
        _dir: tempfile::TempDir,
        db: PathBuf,
        pool: PgPool,
    }

    /// A database whose log has three entries.
    async fn three_entries() -> Files {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("warden.db");
        let pool = store::open(&db).await.unwrap();
        let audit = AuditLog::open(&pool).await.unwrap();
        for _ in 0..3 {
            let entry = AuditEvent::Denied {
                id: Id::random(),
                app: None,
            };
            audit.append(entry).await.unwrap();
        }
        Files {
            _dir: dir,
            db,
            pool,
        }
    }

    #[tokio::test]
    async fn a_log_that_was_cut_or_changed_is_refused_with_the_way_out() {
        for (change, reason) in [
            ("DELETE FROM audit_entries WHERE seq = 3", "ends at entry 2"),
            (
                "UPDATE audit_entries SET line = replace(line, 'denied', 'secret-word') \
                 WHERE seq = 1",
                "line 1 of the audit log",
            ),
            ("DELETE FROM audit_entries", "ends at entry 0"),
        ] {
            let files = three_entries().await;
            let whole = probe(&store::fixture::deployment(&files.db)).await;
            assert_eq!(whole, AuditLogProbe::Whole);
            sqlx::query(change).execute(&files.pool).await.unwrap();
            let found = probe(&store::fixture::deployment(&files.db)).await;
            let AuditLogProbe::Refused(why) = &found else {
                panic!("{reason}: {found:?}");
            };
            assert!(why.contains(reason), "{why}");
            assert!(!why.contains("secret-word"), "{why}");
            let check = check(found);
            assert_eq!(check.status, Status::Fail);
            let action = check.action.unwrap();
            // A running server would go on writing to the log being replaced.
            let stop = action.find("stop warden first").unwrap();
            assert!(stop < action.find("Put the whole log back").unwrap());
            assert!(stop < action.find("warden-server audit accept").unwrap());
        }
    }

    #[tokio::test]
    async fn nothing_to_verify_is_no_failure() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("warden.db");
        let none = store::fixture::deployment(&db);
        assert_eq!(probe(&none).await, AuditLogProbe::NoLog);
        assert_eq!(check(AuditLogProbe::NoLog).status, Status::Pass);
        store::open(&db).await.unwrap().close().await;
        let new = store::fixture::deployment(&db);
        assert_eq!(probe(&new).await, AuditLogProbe::Whole);
        assert_eq!(check(AuditLogProbe::Whole).status, Status::Pass);
    }

    /// What leaves a database as if a migration was not applied, its file and the section that
    /// says how to apply it.
    const LACKING: [(&str, &str, &str); 20] = [
        (
            "ALTER TABLE unwritten_audit DROP COLUMN counted",
            "0009_audit_cutover.sql",
            "The audit log moves to PostgreSQL",
        ),
        (
            "DROP TABLE audit_entries",
            "0008_audit_entries.sql",
            "The audit log moves to PostgreSQL",
        ),
        // All of 0010 but its end, as when it was cut off.
        (
            "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
                 UPDATE broker_identity SET version = 2",
            "0010_one_approval_path.sql",
            "Upgrading from 0.36.0",
        ),
        (
            "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
                 UPDATE broker_identity SET version = 3",
            "0011_request_sets.sql",
            "Upgrading from 0.37.0",
        ),
        (
            "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
                 UPDATE broker_identity SET version = 4",
            "0012_operation_not_sent.sql",
            "Upgrading from 0.38.0",
        ),
        (
            "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
                 UPDATE broker_identity SET version = 5",
            "0014_approvers.sql",
            "Upgrading from 0.38.0",
        ),
        (
            "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
                 UPDATE broker_identity SET version = 6",
            "0015_tailscale_children.sql",
            "Upgrading from 0.38.0",
        ),
        (
            "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
                 UPDATE broker_identity SET version = 7",
            "0016_approver_devices.sql",
            "Upgrading from 0.38.0",
        ),
        (
            "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
                 UPDATE broker_identity SET version = 8",
            "0017_approvals_by_device.sql",
            "Upgrading from 0.38.0",
        ),
        (
            "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
                 UPDATE broker_identity SET version = 9",
            "0018_launcher_enrolment.sql",
            "Upgrading from 0.38.0",
        ),
        (
            "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
                 UPDATE broker_identity SET version = 10",
            "0019_app_launches.sql",
            "Upgrading from 0.38.0",
        ),
        (
            "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
                 UPDATE broker_identity SET version = 11",
            "0020_launch_calls.sql",
            "Upgrading from 0.38.0",
        ),
        (
            "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
                 UPDATE broker_identity SET version = 12",
            "0021_launch_call_uses.sql",
            "Upgrading from 0.39.0",
        ),
        (
            "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
                 UPDATE broker_identity SET version = 13",
            "0022_launcher_rules.sql",
            "Upgrading from 0.41.0",
        ),
        (
            "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
                 UPDATE broker_identity SET version = 14",
            "0023_cloudflare_tokens.sql",
            "Upgrading from 0.41.0",
        ),
        (
            "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
                 UPDATE broker_identity SET version = 15",
            "0025_left_calls.sql",
            "Upgrading from 0.44.0",
        ),
        (
            "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
                 UPDATE broker_identity SET version = 16",
            "0026_launch_asks.sql",
            "Upgrading from 0.44.0",
        ),
        (
            "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
                 UPDATE broker_identity SET version = 17",
            "0027_dedupe_key_index.sql",
            "Upgrading from 0.45.0",
        ),
        (
            "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
                 UPDATE broker_identity SET version = 18",
            "0028_agent_launch_credentials.sql",
            "Upgrading from 0.45.0",
        ),
        (
            "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
                 UPDATE broker_identity SET version = 19",
            "0029_request_limits.sql",
            "Upgrading from 0.46.0",
        ),
    ];

    /// Without 0009 or 0010 the log itself is whole, and a server does not start.
    #[tokio::test]
    async fn a_migration_that_was_not_applied_fails_and_is_named() {
        for (undo, file, section) in LACKING {
            let files = three_entries().await;
            sqlx::raw_sql(undo).execute(&files.pool).await.unwrap();
            let check = check(probe(&store::fixture::deployment(&files.db)).await);
            assert_eq!(check.status, Status::Fail, "{check:?}");
            assert!(check.detail.contains(file), "{check:?}");
            let action = check.action.unwrap();
            assert!(action.contains(&format!("\"{section}\"")), "{action}");
        }
    }

    /// Only the server knows that it could not read or write the log when it looked, or
    /// that it refused it.
    #[tokio::test]
    async fn a_whole_log_that_does_not_work_for_the_server_fails() {
        let files = three_entries().await;
        for (trouble, expected) in [
            ("unavailable", AuditLogProbe::UnavailableToServer),
            ("refused", AuditLogProbe::RefusedByServer),
        ] {
            sqlx::query(
                "INSERT INTO audit_notices (trouble, began_at, delivered) VALUES ($1, 5, 0)",
            )
            .bind(trouble)
            .execute(&files.pool)
            .await
            .unwrap();
            let found = probe(&store::fixture::deployment(&files.db)).await;
            assert_eq!(found, expected);
            assert_eq!(check(found).status, Status::Fail);
        }
        // What is over is not reported.
        sqlx::query("UPDATE audit_notices SET began_at = NULL, tried_at = 5")
            .execute(&files.pool)
            .await
            .unwrap();
        let whole = probe(&store::fixture::deployment(&files.db)).await;
        assert_eq!(whole, AuditLogProbe::Whole);
    }

    #[tokio::test]
    async fn a_database_that_cannot_be_read_is_not_a_pass() {
        let files = three_entries().await;
        sqlx::query("DELETE FROM broker_identity")
            .execute(&files.pool)
            .await
            .unwrap();
        let found = probe(&store::fixture::deployment(&files.db)).await;
        assert!(matches!(found, AuditLogProbe::Unreadable(_)), "{found:?}");
        assert_eq!(check(found).status, Status::CouldNotCheck);
    }
}
