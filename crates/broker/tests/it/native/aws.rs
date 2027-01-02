use super::{
    CREATE, Clock, DelegateName, PROJECT, REPO, STANDARD, TestBroker, Value, approve, delegate,
    intent, json, use_once,
};
use base64::Engine as _;
use std::sync::Arc;
use warden_broker::testkit::aws::{FakeAws, ROLE, login_answer};
use warden_broker::testkit::tailscale;

const TOKEN: &str = "session-token-of-the-fake-0";

/// An AWS whose role trusts the target `build`.
async fn fake() -> FakeAws {
    let aws = FakeAws::start(&tailscale::issuer().jwks(None).unwrap()).await;
    aws.role(ROLE, "warden:aws:build");
    aws
}

async fn configure(b: &TestBroker, ceiling: Value) {
    delegate::configure(
        &b.state().pool,
        &b.state().audit,
        &DelegateName::try_from("controller".to_owned()).unwrap(),
        &serde_json::to_vec(&ceiling).unwrap(),
        b.clock.now(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn sensitive_role_requires_a_launch_and_keeps_results_private_by_default() {
    let aws = fake().await;
    let (_server, backend) = crate::policy::aws::regional(&aws, false).await;
    let b = TestBroker::with_secret_backend(Arc::new(backend)).await;
    let key = b.add_delegate("controller").await;
    let resource = "arn:aws:ec2:eu-west-1:123456789012:instance/i-123";
    let payload =
        json!({"query":[],"content_type":"application/x-www-form-urlencoded","body_b64":""})
            .to_string();
    let action = json!({"kind":"aws","request":{"target":"build","resource":resource,"actions":["ec2:DescribeInstances"],"method":"POST","path":"/"}});
    let i = intent(&b, 12, action, payload.as_bytes());
    let mut entry = json!({"project":PROJECT,"repository":REPO,"permission":{"kind":"aws","target":"build","resource":resource,"action":"ec2:DescribeInstances"}});
    configure(&b, json!([entry])).await;
    assert_eq!(b.api_post_json(&key, CREATE, &i).await.status, 403);
    entry["session"] = i["session"].clone();
    entry["generation"] = i["generation"].clone();
    configure(&b, json!([entry])).await;
    let mut too_big = i.clone();
    too_big["action"]["request"]["resource"] = json!(format!("arn:aws:s3:::{}", "x".repeat(960)));
    assert_eq!(b.api_post_json(&key, CREATE, &too_big).await.status, 400);
    let approved = approve(&b, &key, &i).await;
    aws.answer_next(200, "private-result");
    let answer = use_once(&b, &key, &approved, payload.as_bytes()).await;
    assert_eq!(answer.json(), json!({"status":200}));
    let policy: Value = serde_json::from_str(&aws.calls()[0].form("Policy").unwrap()).unwrap();
    assert_eq!(
        policy["Statement"][2],
        json!({"Effect":"Deny","Action":["*"],"NotResource":[resource]})
    );
}

/// `stage-catalog --extend` adds only such targets. What a controller may do can name one before it
/// is there.
#[tokio::test]
async fn a_target_without_a_service_is_of_no_use_to_a_controller() {
    let aws = fake().await;
    let action = json!({"kind":"aws","request":{"target":"build","resource":"*","actions":["ec2:DescribeInstances"],"method":"POST","path":"/"}});
    let payload = json!({"query":[],"content_type":null,"body_b64":""}).to_string();
    // The same limit is enough for a target that has a service.
    let (server, backend) = crate::policy::aws::regional(&aws, false).await;
    let b = TestBroker::with_secret_backend(Arc::new(backend)).await;
    let key = b.add_delegate("controller").await;
    for (n, fields, status) in [
        (1, "custom, service", 200),
        (2, "none", 403),
        (3, "custom", 403),
    ] {
        if status != 200 {
            crate::policy::aws::remove_service(&server, fields == "custom").await;
        }
        let i = intent(&b, n, action.clone(), payload.as_bytes());
        let entry = json!({"session":i["session"],"generation":i["generation"],"project":PROJECT,"repository":REPO,"permission":{"kind":"aws","target":"build","resource":"*","action":"ec2:DescribeInstances"}});
        configure(&b, json!([entry])).await;
        let asked = b.api_post_json(&key, CREATE, &i).await;
        assert_eq!(asked.status, status, "fields for a controller: {fields}");
    }
    assert!(aws.calls().is_empty());
}

#[tokio::test]
async fn only_the_scoped_aws_session_reaches_the_service() {
    let aws = fake().await;
    let (server, backend) = crate::policy::aws::regional(&aws, true).await;
    let b = TestBroker::with_secret_backend(Arc::new(backend)).await;
    let key = b.add_delegate("controller").await;
    let actions = ["ec2:DescribeInstances", "ec2:NewOperation"];
    let action = json!({"kind":"aws","request":{"target":"build","resource":"*","actions":actions,"method":"POST","path":"/"}});
    let payload=json!({"query":[],"content_type":"application/x-www-form-urlencoded","body_b64":STANDARD.encode("Action=DescribeInstances&Version=2016-11-15")}).to_string();
    let i = intent(&b, 1, action.clone(), payload.as_bytes());
    let entries=actions.map(|right|json!({"session":i["session"],"generation":i["generation"],"project":PROJECT,"repository":REPO,"permission":{"kind":"aws","target":"build","resource":"*","action":right}}));
    configure(&b, json!([entries[0]])).await;
    assert_eq!(b.api_post_json(&key, CREATE, &i).await.status, 403);
    assert!(aws.calls().is_empty());
    configure(&b, json!(entries)).await;
    let approved = approve(&b, &key, &i).await;
    aws.answer_next(200, "result");
    let answer = use_once(&b, &key, &approved, payload.as_bytes()).await;
    assert_eq!(answer.status, 200, "{}", answer.body);
    assert_eq!(answer.json()["body_b64"], "cmVzdWx0");
    let again = use_once(&b, &key, &approved, payload.as_bytes()).await;
    assert_eq!(again.status, 409);

    let calls = aws.calls();
    let [login, sent] = &calls[..] else {
        panic!("{calls:?}");
    };
    assert_eq!(login.host, "sts.eu-west-1.amazonaws.com");
    assert!(!login.headers.contains_key("authorization"));
    assert_eq!(login.form("DurationSeconds").unwrap(), "900");
    assert_eq!(login.form("RoleArn").unwrap(), ROLE);
    let session = login.form("RoleSessionName").unwrap();
    assert_eq!(session, approved["fingerprint"].as_str().unwrap());
    let claims = login.claims();
    assert_eq!(
        claims["https://aws.amazon.com/source_identity"],
        "11111111-1111-4111-8111-111111111111"
    );
    assert_eq!(
        claims["https://aws.amazon.com/role_session_name"],
        session.as_str()
    );
    let policy: Value = serde_json::from_str(sent.policy.as_ref().unwrap()).unwrap();
    assert_eq!(
        policy["Statement"],
        json!([
            {"Effect":"Allow","Resource":["*"],"Action":["ec2:DescribeInstances","ec2:NewOperation"]},
            {"Effect":"Deny","Resource":["*"],"NotAction":["ec2:DescribeInstances","ec2:NewOperation"]}
        ])
    );
    assert_eq!(sent.host, "ec2.eu-west-1.amazonaws.com");
    let signing = sent.headers["authorization"].to_str().unwrap();
    assert!(signing.contains("/eu-west-1/ec2/aws4_request"));
    assert_eq!(sent.headers["x-amz-security-token"], TOKEN);

    // An answer to the login that cannot be used, and one of the service that holds the token.
    let expired = login_answer("ASIAEXAMPLEEXAMPLE12", TOKEN, b.clock.now() - 1);
    for (n, login) in [
        (2, Some(format!("invalid {TOKEN}"))),
        (3, Some(expired)),
        (4, None),
    ] {
        let approved = approve(&b, &key, &intent(&b, n, action.clone(), payload.as_bytes())).await;
        match login {
            Some(login) => aws.answer_login(&login),
            None => aws.answer_next(200, "<token>"),
        }
        let failed = use_once(&b, &key, &approved, payload.as_bytes()).await;
        assert_eq!(failed.status, 503);
        assert!(!failed.body.contains("session-token"), "{}", failed.body);
    }
    assert_eq!(aws.calls().len(), 6);

    // The target's regions changed since the approval.
    let approved = approve(&b, &key, &intent(&b, 5, action, payload.as_bytes())).await;
    crate::policy::aws::move_to(&server, "eu-central-1").await;
    let moved = use_once(&b, &key, &approved, payload.as_bytes()).await;
    assert_eq!(moved.status, 403, "{}", moved.body);
    assert_eq!(aws.calls().len(), 6);
}
