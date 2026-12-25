use super::{
    CREATE, Clock, DelegateName, HttpsUpstream, PROJECT, REPO, STANDARD, TestBroker, Value,
    approve, delegate, intent, json, use_once,
};
use base64::Engine as _;
use std::sync::Arc;
use warden_broker::testkit::upstream::Scripted;

fn session(now: i64) -> String {
    let expiry = jiff::Timestamp::from_second(now + 900).unwrap();
    format!(
        "<AssumeRoleResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><AssumeRoleResult><Credentials><AccessKeyId>ASIAEXAMPLEEXAMPLE12</AccessKeyId><SecretAccessKey>{}</SecretAccessKey><SessionToken>temporary-token-fixture</SessionToken><Expiration>{expiry}</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>",
        "y".repeat(40)
    )
}

#[tokio::test]
async fn sensitive_role_requires_a_launch_and_keeps_results_private_by_default() {
    let upstream = HttpsUpstream::start().await;
    let (_server, backend) = crate::policy::aws::regional(&upstream, false).await;
    let b = TestBroker::with_secret_backend(Arc::new(backend)).await;
    let key = b.add_delegate("controller").await;
    let resource = "arn:aws:ec2:eu-west-1:111122223333:instance/i-123";
    let payload =
        json!({"query":[],"content_type":"application/x-www-form-urlencoded","body_b64":""})
            .to_string();
    let action = json!({"kind":"aws","request":{"target":"build","resource":resource,"actions":["ec2:DescribeInstances"],"method":"POST","path":"/"}});
    let i = intent(&b, 12, action, payload.as_bytes());
    let mut entry = json!({"project":PROJECT,"repository":REPO,"permission":{"kind":"aws","target":"build","resource":resource,"action":"ec2:DescribeInstances"}});
    let name = DelegateName::try_from("controller".to_owned()).unwrap();
    let configure = async |e: Value| {
        delegate::configure(
            &b.state().pool,
            &b.state().audit,
            &name,
            &serde_json::to_vec(&[e]).unwrap(),
            b.clock.now(),
        )
        .await
        .unwrap();
    };
    configure(entry.clone()).await;
    assert_eq!(b.api_post_json(&key, CREATE, &i).await.status, 403);
    entry["session"] = i["session"].clone();
    entry["generation"] = i["generation"].clone();
    configure(entry).await;
    let mut too_big = i.clone();
    too_big["action"]["request"]["resource"] = json!(format!("arn:aws:s3:::{}", "x".repeat(960)));
    assert_eq!(b.api_post_json(&key, CREATE, &too_big).await.status, 400);
    let approved = approve(&b, &key, &i).await;
    upstream.script_route("/", Scripted::with_body(200, session(b.clock.now())));
    upstream.script_route("/", Scripted::with_body(200, "private-result"));
    let answer = use_once(&b, &key, &approved, payload.as_bytes()).await;
    assert_eq!(answer.json(), json!({"status":200}));
    let calls = upstream.received();
    let form: std::collections::HashMap<_, _> =
        url::form_urlencoded::parse(&calls[0].body).collect();
    let policy: Value = serde_json::from_str(&form["Policy"]).unwrap();
    assert_eq!(
        policy["Statement"][2],
        json!({"Effect":"Deny","Action":["*"],"NotResource":[resource]})
    );
}

#[tokio::test]
async fn only_the_scoped_aws_session_reaches_the_service() {
    let upstream = HttpsUpstream::start().await;
    let (_server, backend) = crate::policy::aws::regional(&upstream, true).await;
    let b = TestBroker::with_secret_backend(Arc::new(backend)).await;
    let key = b.add_delegate("controller").await;
    let actions = ["ec2:DescribeInstances", "ec2:NewOperation"];
    let action = json!({"kind":"aws","request":{"target":"build","resource":"*","actions":actions,"method":"POST","path":"/"}});
    let payload=json!({"query":[],"content_type":"application/x-www-form-urlencoded","body_b64":STANDARD.encode("Action=DescribeInstances&Version=2016-11-15")}).to_string();
    let i = intent(&b, 1, action.clone(), payload.as_bytes());
    let entries=actions.map(|right|json!({"session":i["session"],"generation":i["generation"],"project":PROJECT,"repository":REPO,"permission":{"kind":"aws","target":"build","resource":"*","action":right}}));
    let name = DelegateName::try_from("controller".to_owned()).unwrap();
    let configure = async |p: Value| {
        delegate::configure(
            &b.state().pool,
            &b.state().audit,
            &name,
            &serde_json::to_vec(&p).unwrap(),
            b.clock.now(),
        )
        .await
        .unwrap();
    };
    configure(json!([entries[0]])).await;
    assert_eq!(b.api_post_json(&key, CREATE, &i).await.status, 403);
    assert!(upstream.received().is_empty());
    configure(json!(entries)).await;
    let approved = approve(&b, &key, &i).await;
    upstream.script_route("/", Scripted::with_body(200, session(b.clock.now())));
    upstream.script_route("/", Scripted::with_body(200, "result"));
    let answer = use_once(&b, &key, &approved, payload.as_bytes()).await;
    assert_eq!(answer.status, 200, "{}", answer.body);
    assert_eq!(answer.json()["body_b64"], "cmVzdWx0");
    assert_eq!(
        use_once(&b, &key, &approved, payload.as_bytes())
            .await
            .status,
        409
    );
    let calls = upstream.received();
    assert_eq!(calls.len(), 2);
    let form: std::collections::HashMap<_, _> =
        url::form_urlencoded::parse(&calls[0].body).collect();
    assert_eq!(form["DurationSeconds"], "900");
    assert_eq!(
        form["SourceIdentity"],
        "11111111-1111-4111-8111-111111111111"
    );
    assert_eq!(form["RoleArn"], "arn:aws:iam::111122223333:role/ops/build");
    let policy: Value = serde_json::from_str(&form["Policy"]).unwrap();
    assert_eq!(
        policy["Statement"],
        json!([
            {"Effect":"Allow","Resource":["*"],"Action":["ec2:DescribeInstances","ec2:NewOperation"]},
            {"Effect":"Deny","Resource":["*"],"NotAction":["ec2:DescribeInstances","ec2:NewOperation"]}
        ])
    );
    let signing = |idx: usize| calls[idx].headers["authorization"].to_str().unwrap();
    assert!(signing(0).contains("/eu-west-1/sts/aws4_request"));
    assert!(signing(1).contains("Credential=ASIAEXAMPLEEXAMPLE12/"));
    assert!(signing(1).contains("/eu-west-1/ec2/aws4_request"));
    assert_eq!(
        calls[1].headers["x-amz-security-token"],
        "temporary-token-fixture"
    );
    for (n, sts, service) in [
        (2, "invalid temporary-token-fixture".into(), false),
        (3, session(b.clock.now() - 901), false),
        (4, session(b.clock.now()), true),
    ] {
        let approved = approve(&b, &key, &intent(&b, n, action.clone(), payload.as_bytes())).await;
        upstream.script_route("/", Scripted::with_body(200, sts));
        if service {
            upstream.script_route("/", Scripted::with_body(200, "temporary-token-fixture"));
        }
        let failed = use_once(&b, &key, &approved, payload.as_bytes()).await;
        assert_eq!(failed.status, 503);
        assert!(!failed.body.contains("temporary-token-fixture"));
    }
    assert_eq!(upstream.received().len(), 6);
}
