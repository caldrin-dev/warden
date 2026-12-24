//! Which data files are checked, and what a missing or unreadable one reports.

use std::io;

use warden_broker_proto::doctor::Status;

use super::{Fake, config, run, status};
use crate::doctor::{PathFacts, examine};

#[tokio::test]
async fn every_data_file_readable_by_others_fails() {
    let fake = Fake {
        facts: PathFacts {
            mode: 0o644,
            ..Fake::healthy().facts
        },
        ..Fake::healthy()
    };
    let on = config(&[("WARDEN_RELAY_PUBLIC_ADDR", "relay.example:2222")]);
    let report = examine(&on, &fake, crate::doctor::Asked::default()).await;
    for name in [
        "data.directory",
        "data.database",
        "data.database-wal",
        "data.database-shm",
        "data.audit-log",
        "data.audience",
        "data.relay-host-key",
    ] {
        assert_eq!(status(&report, name), Status::Fail, "{name}");
    }
}

#[tokio::test]
async fn database_companions_are_checked_only_when_they_exist() {
    let mut fake = Fake::healthy();
    fake.paths
        .insert("/data/warden.db-wal".into(), io::ErrorKind::NotFound);
    fake.paths.insert(
        "/data/warden.db-shm".into(),
        io::ErrorKind::PermissionDenied,
    );
    let report = run(&fake).await;
    assert!(!report.checks.iter().any(|c| c.name == "data.database-wal"));
    assert_eq!(status(&report, "data.database-shm"), Status::CouldNotCheck);
}

#[tokio::test]
async fn a_missing_path_fails_and_an_unreadable_one_could_not_be_checked() {
    let mut fake = Fake::healthy();
    fake.paths
        .insert("/data/audience".into(), io::ErrorKind::NotFound);
    fake.paths
        .insert("/data/audit.jsonl".into(), io::ErrorKind::PermissionDenied);
    let report = run(&fake).await;
    assert_eq!(status(&report, "data.audience"), Status::Fail);
    assert_eq!(status(&report, "data.audit-log"), Status::CouldNotCheck);
}

#[tokio::test]
async fn a_database_path_without_a_directory_still_checks_the_directory() {
    let mut fake = Fake::healthy();
    fake.paths
        .insert(".".into(), io::ErrorKind::PermissionDenied);
    let config = config(&[("WARDEN_DB_PATH", "warden.db")]);
    let report = examine(&config, &fake, crate::doctor::Asked::default()).await;
    assert_eq!(status(&report, "data.directory"), Status::CouldNotCheck);
}
