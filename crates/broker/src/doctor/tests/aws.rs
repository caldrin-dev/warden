//! What doctor reports of the login to an AWS role, against a fake of AWS.

use warden_broker_proto::doctor::{Check, Status};

use super::{Fake, check, run};
use crate::policy::ItemsProbe;
use crate::testkit::aws::{FakeAws, ROLE, login_answer};
use crate::testkit::{FakeBackend, TEST_START, tailscale::issuer};

const NAME: &str = "aws.login";

/// A doctor for the target `build`, whose role trusts `subject`.
async fn doctor(subject: &str) -> (Fake, FakeAws) {
    let aws = FakeAws::start(&issuer().jwks(None).unwrap()).await;
    aws.role(ROLE, subject);
    let backend = FakeBackend::default();
    backend.set_aws("build", Some(aws.target("build")));
    let fake = Fake {
        items: ItemsProbe {
            aws_targets: 1,
            ..ItemsProbe::default()
        },
        tailnets: Some(backend),
        ..Fake::healthy()
    };
    (fake, aws)
}

async fn login_check(fake: &Fake) -> Check {
    let report = run(fake).await;
    let found = check(&report, NAME).clone();
    assert_eq!(found.action.is_some(), found.status != Status::Pass);
    let text = format!("{report:?}");
    for secret in ["eyJ", "session-token-of-the-fake", "ASIA"] {
        assert!(!text.contains(secret), "{text}");
    }
    found
}

#[tokio::test]
async fn doctor_reports_the_account_and_the_role() {
    let (fake, aws) = doctor("warden:aws:build").await;
    let found = login_check(&fake).await;
    assert_eq!(found.status, Status::Pass, "{found:?}");
    assert!(
        found
            .detail
            .contains("account 123456789012, role warden-build"),
        "{found:?}"
    );
    let calls = aws.calls();
    let [login, asked] = &calls[..] else {
        panic!("{calls:?}");
    };
    // The session that asked can do nothing else.
    assert_eq!(login.form("Policy"), asked.policy);
    assert_eq!(
        asked.policy.as_deref(),
        Some(
            r#"{"Statement":[{"Action":["sts:GetCallerIdentity"],"Effect":"Allow","Resource":["*"]},{"Effect":"Deny","NotAction":["sts:GetCallerIdentity"],"Resource":["*"]}],"Version":"2012-10-17"}"#
        )
    );
    assert_eq!(asked.form("Action").as_deref(), Some("GetCallerIdentity"));
    assert!(run(&fake).await.effects.contains("AWS"));
}

#[tokio::test]
async fn doctor_names_the_step_that_failed() {
    let (fake, aws) = doctor("warden:aws:other").await;
    let found = login_check(&fake).await;
    assert_eq!(found.status, Status::Fail, "{found:?}");
    assert_eq!(
        found.detail,
        "AWS refused warden's login for the target build (403): check the identity provider and \
         the role's trust policy"
    );
    // STS answers with a session that the services do not know.
    let unknown = login_answer("ASIAEXAMPLEEXAMPLE12", "unknown", TEST_START + 900);
    aws.answer_login(&unknown);
    assert_eq!(login_check(&fake).await.status, Status::CouldNotCheck);
    // An outage says nothing of the provider or the role.
    aws.refuse_login(503);
    assert_eq!(login_check(&fake).await.status, Status::CouldNotCheck);
}

#[tokio::test]
async fn without_an_aws_target_nothing_is_asked_or_reported() {
    let report = run(&Fake::healthy()).await;
    assert!(report.checks.iter().all(|check| check.name != NAME));
    assert!(!report.effects.contains("AWS"), "{}", report.effects);
}
