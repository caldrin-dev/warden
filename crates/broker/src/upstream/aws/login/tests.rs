use serde_json::json;
use warden_broker_proto::aws_policy::PolicyDocument;

use super::{LoginError, Names, Session, login};
use crate::testkit::aws::{FakeAws, ROLE, login_answer};
use crate::testkit::{TEST_START, tailscale};

const NAMES: Names<'_> = Names {
    source_identity: "warden-request",
    session_name: "warden-session",
};

async fn fake() -> FakeAws {
    let aws = FakeAws::start(&tailscale::issuer().jwks(None).unwrap()).await;
    aws.role(ROLE, "warden:aws:build");
    aws
}

async fn log_in(aws: &FakeAws, policy: Option<&PolicyDocument>) -> Result<Session, LoginError> {
    let target = aws.target("build");
    login(&target, "eu-west-1", NAMES, policy, TEST_START).await
}

#[tokio::test]
async fn login_sends_the_policy_and_the_names() {
    let aws = fake().await;
    let policy = PolicyDocument::parse(
        r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"ec2:DescribeInstances","Resource":"*"}}"#,
    )
    .unwrap();
    let session = log_in(&aws, Some(&policy)).await.ok().unwrap();
    assert!(session.access_key_id.starts_with("ASIA"));
    let [call] = &aws.calls()[..] else {
        panic!("one call");
    };
    assert_eq!(
        (call.host.as_str(), call.method.as_str(), call.path.as_str()),
        ("sts.eu-west-1.amazonaws.com", "POST", "/")
    );
    assert_eq!(
        call.headers["content-type"],
        "application/x-www-form-urlencoded"
    );
    assert!(!call.headers.contains_key("authorization"));
    for (field, value) in [
        ("Action", "AssumeRoleWithWebIdentity"),
        ("Version", "2011-06-15"),
        ("RoleArn", ROLE),
        ("RoleSessionName", "warden-session"),
        ("DurationSeconds", "900"),
        ("Policy", policy.canonical()),
    ] {
        assert_eq!(call.form(field).as_deref(), Some(value), "{field}");
    }
    let mut claims = call.claims();
    assert!(claims["jti"].take().is_string());
    assert_eq!(
        claims,
        json!({
            "iss": "https://issuer.example.org",
            "aud": "sts.amazonaws.com",
            "sub": "warden:aws:build",
            "iat": TEST_START, "nbf": TEST_START, "exp": TEST_START + 60, "jti": null,
            "https://aws.amazon.com/roles": [ROLE],
            "https://aws.amazon.com/source_identity": "warden-request",
            "https://aws.amazon.com/role_session_name": "warden-session",
            "https://aws.amazon.com/session_duration": 900,
        })
    );
}

#[tokio::test]
async fn login_without_a_policy_sends_none() {
    let aws = fake().await;
    assert!(log_in(&aws, None).await.is_ok());
    assert_eq!(aws.calls()[0].form("Policy"), None);
}

#[tokio::test]
async fn a_refusal_keeps_its_status() {
    let aws = fake().await;
    // The role does not trust this subject.
    let stranger = login(&aws.target("other"), "eu-west-1", NAMES, None, TEST_START).await;
    assert_eq!(stranger.err(), Some(LoginError::Refused(403)));
    // The pass is not valid yet.
    let early = login(
        &aws.target("build"),
        "eu-west-1",
        NAMES,
        None,
        TEST_START + 1,
    )
    .await;
    assert_eq!(early.err(), Some(LoginError::Refused(400)));
    // A redirect is a refusal too, and is not followed.
    for status in [307, 403, 500] {
        aws.refuse_login(status);
        let refused = log_in(&aws, None).await.err();
        assert_eq!(refused, Some(LoginError::Refused(status)));
    }
    assert_eq!(aws.calls().len(), 5);
}

#[tokio::test]
async fn a_credential_that_is_not_temporary_is_unusable() {
    const KEY: &str = "ASIAEXAMPLEEXAMPLE12";
    let aws = fake().await;
    let good = login_answer(KEY, "token", TEST_START + 960);
    for (case, bad) in [
        (
            "long-term key",
            login_answer("AKIAEXAMPLEEXAMPLE12", "token", TEST_START + 900),
        ),
        ("no token", login_answer(KEY, "", TEST_START + 900)),
        ("too long", login_answer(KEY, "token", TEST_START + 961)),
        ("over", login_answer(KEY, "token", TEST_START)),
        ("no secret", good.replace(&"y".repeat(40), "")),
        ("no expiry", good.replace("Expiration", "Other")),
        (
            "other action",
            good.replace("AssumeRoleWithWebIdentity", "AssumeRole"),
        ),
        ("not XML", "not XML".to_owned()),
        ("too big", format!("{good}{}", " ".repeat(64 * 1024))),
    ] {
        aws.answer_login(&bad);
        let refused = log_in(&aws, None).await.err();
        assert_eq!(refused, Some(LoginError::Unusable), "{case}");
    }
    aws.answer_login(&good);
    assert!(log_in(&aws, None).await.is_ok());
}
