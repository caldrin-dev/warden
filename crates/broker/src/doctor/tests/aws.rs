//! What doctor reports of the login to an AWS role, against a fake of AWS.

use warden_broker_proto::doctor::{Check, Status};

use super::{Fake, check, run};
use crate::policy::{ItemsProbe, PolicyError};
use crate::testkit::aws::{FakeAws, ROLE};
use crate::testkit::{FakeBackend, tailscale::issuer};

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

#[track_caller]
fn assert_says(found: &Check, status: Status, detail: &str) {
    assert_eq!((found.status, found.detail.as_str()), (status, detail));
}

#[tokio::test]
async fn doctor_names_the_step_that_failed_and_its_status() {
    let (fake, aws) = doctor("warden:aws:other").await;
    assert_says(
        &login_check(&fake).await,
        Status::Fail,
        "AWS refused warden's login for the target build (403): check the identity provider, the \
         role's trust policy and the broker's clock",
    );

    // An outage or a redirect says nothing of these three.
    for status in [307, 503] {
        aws.refuse_login(status);
        assert_says(
            &login_check(&fake).await,
            Status::CouldNotCheck,
            &format!(
                "build: AWS answered warden's login with status {status}, not with a session."
            ),
        );
    }

    let (fake, aws) = doctor("warden:aws:build").await;
    aws.answer_login("<ErrorResponse/>");
    assert_says(
        &login_check(&fake).await,
        Status::CouldNotCheck,
        "build: the login gave no credential that warden can use.",
    );
    aws.answer_next(403, "<token>");
    assert_says(
        &login_check(&fake).await,
        Status::CouldNotCheck,
        "build: warden logged in, but AWS refused to say whose session it is (403).",
    );
    aws.answer_next(200, "<token>");
    assert_says(
        &login_check(&fake).await,
        Status::CouldNotCheck,
        "build: warden logged in, but AWS gave no usable answer to whose session it is.",
    );
}

#[tokio::test]
async fn doctor_says_that_sts_did_not_answer() {
    let (fake, aws) = doctor("warden:aws:build").await;
    drop(aws);
    assert_says(
        &login_check(&fake).await,
        Status::CouldNotCheck,
        "build: sts.eu-west-1.amazonaws.com did not answer warden's login.",
    );
}

/// The issuer cannot be used while another item with a key cannot be read, and that is the item
/// to correct.
#[tokio::test]
async fn doctor_names_the_item_that_keeps_the_targets_from_being_read() {
    let other = "a GitHub App item cannot be read or used (item \"app-01\")";
    for (fault, status, part) in [
        (
            PolicyError::NotFound("warden:issuer".to_owned()),
            Status::Fail,
            "no item tagged `warden:issuer`",
        ),
        (
            PolicyError::Invalid {
                item: "issuer".to_owned(),
                field: "jwt_key".to_owned(),
                reason: other.to_owned(),
            },
            Status::Fail,
            "app-01",
        ),
        (
            PolicyError::Unavailable("HTTP 503".to_owned()),
            Status::CouldNotCheck,
            "HTTP 503",
        ),
    ] {
        let (fake, _aws) = doctor("warden:aws:build").await;
        fake.tailnets.as_ref().unwrap().set_aws_fault(fault);
        let found = login_check(&fake).await;
        assert_eq!(found.status, status, "{found:?}");
        assert!(found.detail.contains(part), "{found:?}");
    }
}

#[tokio::test]
async fn without_an_aws_target_nothing_is_asked_or_reported() {
    let report = run(&Fake::healthy()).await;
    assert!(report.checks.iter().all(|check| check.name != NAME));
    assert!(!report.effects.contains("AWS"), "{}", report.effects);
}
