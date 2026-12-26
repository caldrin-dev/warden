//! GitHub is asked only with the flag, and a run without it says so.

use warden_broker_proto::doctor::{EXIT_NOTHING_FAILED, Status};

use super::{CHECK_GITHUB, Fake, check, config, run, status};
use crate::doctor::examine;
use crate::policy::{GithubAppProbe, VaultProbe};

fn with_an_app() -> Fake {
    Fake {
        github_app: GithubAppProbe::Loaded {
            app_id: "123".to_owned(),
            installation_id: 456,
            sensitive_defaults: Vec::new(),
        },
        ..Fake::healthy()
    }
}

#[tokio::test]
async fn without_the_flag_github_is_not_asked_and_the_exit_code_stays() {
    let fake = with_an_app();
    let report = run(&fake).await;
    assert!(!*fake.asked_github.lock().unwrap());
    let github = check(&report, "github");
    assert_eq!(github.status, Status::CouldNotCheck);
    assert!(
        github.action.as_deref().unwrap().contains("--check-github"),
        "{github:?}"
    );
    assert_eq!(report.exit_code(false), EXIT_NOTHING_FAILED);

    // With no App there is nothing to hint at, and the hint changes no exit code.
    let without = run(&Fake::healthy()).await;
    assert!(!without.checks.iter().any(|c| c.name == "github"));
    for strict in [false, true] {
        assert_eq!(report.exit_code(strict), without.exit_code(strict));
    }
}

#[tokio::test]
async fn with_the_flag_github_is_asked_and_the_report_says_what_was_done() {
    let fake = with_an_app();
    let report = examine(&config(&[]), &fake, CHECK_GITHUB).await;
    assert!(*fake.asked_github.lock().unwrap());
    assert_eq!(status(&report, "github.agents-app"), Status::Pass);
    assert!(!report.checks.iter().any(|c| c.name == "github"));
    assert!(
        report.effects.contains("sent no notification"),
        "{report:?}"
    );
    assert!(report.effects.ends_with("Asked GitHub."), "{report:?}");
}

#[tokio::test]
async fn without_a_vault_the_flag_asks_nothing_and_is_not_a_pass() {
    let mut fake = with_an_app();
    fake.vault = VaultProbe::Missing;
    let report = examine(&config(&[]), &fake, CHECK_GITHUB).await;
    assert!(!*fake.asked_github.lock().unwrap());
    assert_eq!(status(&report, "github"), Status::CouldNotCheck);
}
