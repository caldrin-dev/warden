//! The release App is checked against the repositories that have a signing key: a
//! release needs both.

use warden_broker_proto::doctor::{Check, Status};

use super::{Fake, check, every_check_not_passing_says_what_to_do, run};
use crate::policy::{ReleaseAppProbe, ReleaseSigningProbe};

/// The release App check, with a signing key for each of `repositories`.
async fn app_check(repositories: &[&str], app: ReleaseAppProbe) -> Check {
    let mut fake = Fake::healthy();
    fake.release_signing = ReleaseSigningProbe::Loaded {
        repositories: repositories.iter().map(|r| (*r).to_owned()).collect(),
    };
    fake.release_app = app;
    let report = run(&fake).await;
    every_check_not_passing_says_what_to_do(&report);
    assert_eq!(check(&report, "release-signing").status, Status::Pass);
    check(&report, "release-app").clone()
}

fn apps_of(owners: &[&str]) -> ReleaseAppProbe {
    ReleaseAppProbe::Accounts(
        owners
            .iter()
            .map(|owner| ((*owner).to_owned(), "123".to_owned()))
            .collect(),
    )
}

#[tokio::test]
async fn a_repository_whose_owner_has_no_release_app_fails_and_is_named() {
    let app = app_check(&["owner-a/one", "owner-b/two"], apps_of(&["owner-a"])).await;
    assert_eq!(app.status, Status::Fail, "{app:?}");
    assert!(app.detail.contains("owner-b/two"), "{app:?}");
    assert!(!app.detail.contains("owner-a/one"), "{app:?}");
}

#[tokio::test]
async fn signing_keys_without_any_release_app_fail_and_are_named() {
    let app = app_check(&["owner-a/one"], ReleaseAppProbe::NotConfigured).await;
    assert_eq!(app.status, Status::Fail, "{app:?}");
    assert!(app.detail.contains("owner-a/one"), "{app:?}");
}

#[tokio::test]
async fn release_apps_that_cover_every_repository_pass() {
    // Owners are compared as a release request compares them.
    let named = app_check(&["Owner-A/one"], apps_of(&["owner-a", "owner-b"])).await;
    assert_eq!(named.status, Status::Pass, "{named:?}");
    let every_owner = ReleaseAppProbe::Loaded {
        app_id: "123".to_owned(),
    };
    let one = app_check(&["owner-a/one", "owner-b/two"], every_owner).await;
    assert_eq!(one.status, Status::Pass, "{one:?}");
}
