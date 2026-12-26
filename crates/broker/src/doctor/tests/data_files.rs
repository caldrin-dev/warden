//! Which data files are checked, and what a missing or unreadable one reports.

use std::io;

use warden_broker_proto::doctor::{Report, Status};

use super::{EUID, Fake, config, run, status};
use crate::doctor::{Asked, PathFacts, examine};

const FILE: &str = "data.relay-host-key";
const DIRECTORY: &str = "data.relay-host-key-directory";

/// Doctor's report with the relay on.
async fn with_the_relay(fake: &Fake) -> Report {
    let on = config(&[
        ("WARDEN_RELAY_PUBLIC_ADDR", "relay.example:2222"),
        ("WARDEN_RELAY_HOST_KEY_PATH", "/data/relay_host_ed25519"),
    ]);
    examine(&on, fake, Asked::default()).await
}

fn with_facts(change: impl FnOnce(&mut PathFacts)) -> Fake {
    let mut fake = Fake::healthy();
    change(&mut fake.facts);
    fake
}

/// The database is no file of warden's, and without the relay there is no other.
#[tokio::test]
async fn without_the_relay_no_file_is_checked() {
    let report = run(&with_facts(|facts| facts.mode = 0o777)).await;
    assert!(!report.checks.iter().any(|c| c.name.starts_with("data")));
}

#[tokio::test]
async fn a_host_key_with_the_wrong_owner_mode_or_kind_fails() {
    let healthy = with_the_relay(&Fake::healthy()).await;
    assert_eq!(status(&healthy, FILE), Status::Pass);
    for fake in [
        with_facts(|facts| facts.uid = EUID + 1),
        with_facts(|facts| facts.mode = 0o644),
        with_facts(|facts| facts.mode = 0o664),
        with_facts(|facts| facts.mode = 0o666),
        with_facts(|facts| facts.mode = 0o620),
        with_facts(|facts| facts.is_file = false),
    ] {
        let report = with_the_relay(&fake).await;
        assert_eq!(status(&report, FILE), Status::Fail, "{:?}", fake.facts);
    }
}

#[tokio::test]
async fn a_missing_path_fails_and_an_unreadable_one_could_not_be_checked() {
    for (kind, expected) in [
        (io::ErrorKind::NotFound, Status::Fail),
        (io::ErrorKind::PermissionDenied, Status::CouldNotCheck),
    ] {
        for (path, name) in [("/data/relay_host_ed25519", FILE), ("/data/.", DIRECTORY)] {
            let mut fake = Fake::healthy();
            fake.paths.insert(path.into(), kind);
            let report = with_the_relay(&fake).await;
            assert_eq!(status(&report, name), expected, "{path} {kind}");
        }
    }
}

#[tokio::test]
async fn a_directory_fails_only_if_someone_else_can_replace_its_files() {
    for (uid, mode, expected) in [
        (EUID, 0o700, Status::Pass),
        (0, 0o755, Status::Pass),
        (EUID, 0o775, Status::Fail),
        (EUID, 0o1777, Status::Fail),
        (EUID + 1, 0o700, Status::Fail),
    ] {
        let report = with_the_relay(&with_facts(|facts| {
            facts.uid = uid;
            facts.mode = mode;
        }))
        .await;
        assert_eq!(status(&report, DIRECTORY), expected, "mode {mode:o}");
    }
}
