//! Calls of `warden launch` to AWS: what is sent for one that was approved, and what comes back.

use http::StatusCode;
use serde_json::{Value, json};
use warden_broker::testkit::audit_text;
use warden_broker::testkit::aws::{FakeAws, login_answer};
use warden_broker::testkit::tailscale::issuer;

mod ahead;
mod answers;
mod calls;
mod rules;
mod s3;

use calls::{Calls, EC2, body, ec2, headers, instances, request, users};

const WHOLE_ROLE: &[(&str, &str)] = &[("whole_role", "ec2:DescribeInstances")];

#[tokio::test]
async fn an_approved_call_is_sent_once_with_a_narrowed_credential() {
    let calls = Box::pin(Calls::new(&[])).await;
    calls.aws.answer_next(200, "<instances/>");
    let raw = instances();
    let (operation, page) = calls.approved(&raw).await;
    // The owner is shown what is sent, and the launcher's own headers are not.
    assert!(page.contains("DescribeInstances"), "{page}");
    assert!(!page.contains("x-warden-aws"), "{page}");
    let sent = calls.send(&operation, &raw).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    assert_eq!(sent.json()["status"], 200);
    assert_eq!(body(&sent), "<instances/>");
    let again = calls.send(&operation, &raw).await;
    assert_eq!(again.status, StatusCode::FORBIDDEN, "{}", again.body);

    let (logins, services) = calls.seen();
    let ([login], [call]) = (logins.as_slice(), services.as_slice()) else {
        panic!("{logins:?} {services:?}");
    };
    assert_eq!(login.host, "sts.eu-west-1.amazonaws.com");
    assert_eq!(login.form("DurationSeconds").as_deref(), Some("900"));
    let name = format!("warden-{}", calls.request_ids().await[0]);
    assert_eq!(login.form("RoleSessionName").as_deref(), Some(&*name));
    assert_eq!(
        login.claims()["https://aws.amazon.com/source_identity"],
        *name
    );
    assert_eq!(login.claims()["sub"], "warden:aws:build");
    let policy: Value = serde_json::from_str(call.policy.as_deref().unwrap()).unwrap();
    assert_eq!(
        policy,
        json!({"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":["ec2:DescribeInstances"],"Resource":["*"]},
            {"Effect":"Deny","NotAction":["ec2:DescribeInstances"],"Resource":["*"]}]})
    );

    // The bytes that were approved.
    let line = (call.method.as_str(), call.host.as_str(), call.path.as_str());
    assert_eq!(line, ("POST", EC2, "/"));
    assert_eq!(call.body, b"Action=DescribeInstances&Version=2016-11-15");
    assert_eq!(call.headers["accept"], "*/*");
    let of_warden = |name: &http::HeaderName| name.as_str().starts_with("x-warden");
    assert!(!call.headers.keys().any(of_warden), "{:?}", call.headers);
    let signed = call.headers["authorization"].to_str().unwrap();
    // What botocore 1.45.11 makes of these bytes, at this time, with the credential of the fake.
    assert_eq!(
        signed,
        "AWS4-HMAC-SHA256 Credential=ASIAEXAMPLE000000000/20270115/eu-west-1/ec2/aws4_request, \
         SignedHeaders=accept;content-type;host;x-amz-date;x-amz-security-token, \
         Signature=4f2a5b3365d7ca2da0542c0fd204b6de74f2af48eaa68a25d4324ecf1d5ee93f"
    );
    assert!(calls.history().await.contains("Completed"));
}

#[tokio::test]
async fn a_global_service_is_signed_for_us_east_1() {
    let calls = Box::pin(Calls::new(&[])).await;
    let sent = calls.run(&users()).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    let (logins, services) = calls.seen();
    assert_eq!(logins[0].host, "sts.us-east-1.amazonaws.com");
    assert_eq!(services[0].host, "iam.amazonaws.com");
    let signed = services[0].headers["authorization"].to_str().unwrap();
    assert!(signed.contains("/us-east-1/iam/aws4_request"), "{signed}");
}

#[tokio::test]
async fn a_whole_role_call_logs_in_without_a_policy() {
    let calls = Box::pin(Calls::new(WHOLE_ROLE)).await;
    let sent = calls.run(&instances()).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    let (logins, _) = calls.seen();
    assert_eq!(logins.len(), 1);
    assert_eq!(logins[0].form("Policy"), None);
}

/// AWS documents that nobody signs it, so a signature would only give the service a credential.
#[tokio::test]
async fn an_unsigned_operation_is_sent_without_a_login() {
    let calls = Box::pin(Calls::new(&[])).await;
    let to = ("POST", "cognito-idp.eu-west-1.amazonaws.com", "/");
    let of = [
        ("content-type", "application/x-amz-json-1.1"),
        (
            "x-amz-target",
            "AWSCognitoIdentityProviderService.InitiateAuth",
        ),
    ];
    let sent = calls
        .run(&request(to, ("cognito-idp", "eu-west-1"), &of, "{}"))
        .await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    let (logins, services) = calls.seen();
    assert_eq!((logins.len(), services.len()), (0, 1));
    for name in ["authorization", "x-amz-security-token", "x-amz-date"] {
        assert!(!services[0].headers.contains_key(name), "{name}");
    }
}

#[tokio::test]
async fn a_refused_login_reads_as_not_sent() {
    let calls = Box::pin(Calls::new(&[])).await;
    for (index, status) in [403, 500].into_iter().enumerate() {
        calls.aws.refuse_login(status);
        let sent = calls.run(&instances()).await;
        assert_eq!(sent.status, StatusCode::SERVICE_UNAVAILABLE);
        let said = format!("Not sent: AWS refused warden's own login ({status}).");
        assert!(sent.body.contains(&said), "{}", sent.body);
        assert!(sent.body.contains("again, tell the owner"), "{}", sent.body);
        let history = calls.history().await.replace("&#39;", "'");
        assert!(history.contains(&said), "{history}");
        let (logins, services) = calls.seen();
        // No login is tried twice.
        assert_eq!((logins.len(), services.len()), (index + 1, 0));
        // AWS repeated the pass in its refusal.
        let pass = logins[index].form("WebIdentityToken").unwrap();
        assert!(!sent.body.contains(&pass) && !history.contains(&pass));
    }
}

/// AWS answered, but not with a credential that warden can use.
#[tokio::test]
async fn a_bad_credential_reads_as_not_sent_without_a_status() {
    let calls = Box::pin(Calls::new(&[])).await;
    // A key that does not expire, which is not what warden asks for.
    let expires = warden_broker::testkit::TEST_START + 900;
    let answer = login_answer("AKIAEXAMPLE000000000", "a-token", expires);
    calls.aws.answer_login(&answer);
    let sent = calls.run(&instances()).await;
    assert_eq!(sent.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(sent.body.contains("could not prepare it"), "{}", sent.body);
    assert!(!sent.body.contains("a-token"), "{}", sent.body);
    assert!(calls.history().await.contains("could not prepare it"));
    let (logins, services) = calls.seen();
    assert_eq!((logins.len(), services.len()), (1, 0));
}

#[tokio::test]
async fn a_login_that_aws_does_not_answer_reads_as_not_sent() {
    let mut calls = Box::pin(Calls::new(&[])).await;
    let raw = instances();
    let (operation, _) = calls.approved(&raw).await;
    // The target still leads to the first one, which ends with this.
    calls.aws = FakeAws::start(&issuer().jwks(None).unwrap()).await;
    let sent = calls.send(&operation, &raw).await;
    assert_eq!(sent.status, StatusCode::SERVICE_UNAVAILABLE);
    let said = "Not sent: AWS could not be reached";
    assert!(sent.body.contains(said), "{}", sent.body);
    let history = calls.history().await;
    assert!(history.contains(said), "{history}");
    let ended = calls.broker.audit_events("proxy_operation").await;
    let ended = ended.last().unwrap();
    assert_eq!(ended["outcome"], "never-sent");
    assert_eq!(ended["by"], "login refused");
    assert!(ended["http_status"].is_null(), "{ended}");
}

#[tokio::test]
async fn the_target_changed_since_approval_is_refused() {
    let calls = Box::pin(Calls::new(&[])).await;
    let raw = instances();
    let (operation, _) = calls.approved(&raw).await;
    calls.change(&[("regions", "eu-west-1 eu-central-1")]);
    let sent = calls.send(&operation, &raw).await;
    assert!(!sent.status.is_success(), "{}", sent.body);
    assert_eq!(calls.aws.calls().len(), 0);
}

#[tokio::test]
async fn answer_headers_follow_the_rule() {
    let calls = Box::pin(Calls::new(&[])).await;
    // An answer with a `content-encoding` is withheld, unless it is one to a `HEAD`.
    let kept = [
        ("accept-ranges", "bytes"),
        ("cache-control", "no-store"),
        ("content-disposition", "attachment"),
        ("content-range", "bytes 0-1/9"),
        ("content-type", "text/csv"),
        ("etag", "\"e1\""),
        ("expires", "Thu, 31 Dec 2026 00:00:00 GMT"),
        ("last-modified", "Wed, 30 Dec 2026 00:00:00 GMT"),
        ("location", "/elsewhere"),
        ("retry-after", "3"),
        ("x-amz-version-id", "v1"),
        ("x-amzn-requestid", "r1"),
    ];
    let mut given = kept.to_vec();
    given.extend([("set-cookie", "a=b"), ("server", "AmazonEC2")]);
    calls.aws.answer_with(200, &given, "ok");
    let sent = calls.run(&instances()).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    let mut got = headers(&sent);
    got.sort();
    let kept = kept.map(|(name, value)| (name.to_owned(), value.to_owned()));
    assert_eq!(got, kept);
}

/// The answer to a `HEAD` is about a body that it does not have.
#[tokio::test]
async fn a_head_answer_keeps_the_length_of_the_body() {
    let calls = Box::pin(Calls::new(&[])).await;
    let to = ("HEAD", "s3.eu-west-1.amazonaws.com", "/reports");
    calls.aws.answer_next(200, "twelve bytes");
    let raw = request(to, ("s3", "eu-west-1"), &[], "");
    let sent = calls.run(&raw).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    let length = ("content-length".to_owned(), "12".to_owned());
    assert!(headers(&sent).contains(&length), "{}", sent.body);
    assert_eq!(body(&sent), "");
    let (_, services) = calls.seen();
    // S3 wants the digest of the body, which is warden's to say.
    let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    assert_eq!(services[0].headers["x-amz-content-sha256"], empty);
}

#[tokio::test]
async fn a_service_error_is_an_answer() {
    let calls = Box::pin(Calls::new(&[])).await;
    let error = "<Response><Errors><Error><Code>UnauthorizedOperation</Code></Error></Errors>\
                 </Response>";
    calls.aws.answer_next(403, error);
    let sent = calls.run(&instances()).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    assert_eq!(sent.json()["status"], 403);
    assert_eq!(body(&sent), error);
    assert!(calls.history().await.contains("AWS refused it (403)"));
}

#[tokio::test]
async fn a_lost_connection_after_sending_is_unknown() {
    let calls = Box::pin(Calls::new(&[])).await;
    calls.aws.cut_next();
    let sent = calls.run(&instances()).await;
    assert_eq!(sent.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(calls.seen().1.len(), 1);
    // Once the approval is over.
    calls.broker.clock.advance(3600);
    let history = calls.history().await;
    assert!(history.contains("outcome unknown"), "{history}");
}

/// Who the call was made as, where and with what limit are in the log. What it was signed with is
/// not.
#[tokio::test]
async fn the_audit_log_names_the_call_and_never_the_credential() {
    let calls = Box::pin(Calls::new(&[])).await;
    let sent = calls.run(&instances()).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    let log = audit_text(&calls.broker.state().pool).await;
    for named in [
        "123456789012",
        "warden-build",
        "eu-west-1",
        "ec2",
        "DescribeInstances",
        // A limit of its own: without one it says "with the whole role".
        "as role warden-build",
    ] {
        assert!(log.contains(named), "{named}: {log}");
    }
    let (logins, _) = calls.seen();
    let pass = logins[0].form("WebIdentityToken").unwrap();
    for secret in [&*pass, "ASIAEXAMPLE", "session-token", "yyyy"] {
        assert!(!log.contains(secret), "{log}");
    }
}

/// Warden reads a call as text, and signs what it read.
#[tokio::test]
async fn a_header_that_cannot_be_signed_is_refused_before_the_owner_is_asked() {
    let calls = Box::pin(Calls::new(&[])).await;
    let mut raw = ec2("Action=DescribeInstances&Version=2016-11-15");
    let headers = raw["headers"].as_array_mut().unwrap();
    // The byte 0xFF.
    headers.push(json!(["x-note", "/w=="]));
    let created = calls.create(&raw).await;
    assert_eq!(created.status, StatusCode::FORBIDDEN, "{}", created.body);
    assert_eq!(calls.request_ids().await.len(), 0);
}
