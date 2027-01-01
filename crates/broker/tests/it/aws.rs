//! Calls of `warden launch` to AWS: what is sent for one that was approved, and what comes back.

use http::StatusCode;
use serde_json::{Value, json};
use warden_broker::testkit::audit_text;
use warden_broker::testkit::aws::login_answer;

mod ahead;
mod calls;
mod rules;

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
    calls.aws.refuse_login(403);
    let sent = calls.run(&instances()).await;
    assert_eq!(sent.status, StatusCode::SERVICE_UNAVAILABLE);
    let said = "Not sent: AWS refused warden's own login (403).";
    assert!(sent.body.contains(said), "{}", sent.body);
    let history = calls.history().await.replace("&#39;", "'");
    assert!(history.contains(said), "{history}");
    let (logins, services) = calls.seen();
    assert_eq!((logins.len(), services.len()), (1, 0));
    // AWS repeated the pass in its refusal.
    let pass = logins[0].form("WebIdentityToken").unwrap();
    assert!(!sent.body.contains(&pass) && !history.contains(&pass));
}

/// Neither is a refusal by AWS, and neither has a status.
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

    calls.aws.refuse_login(500);
    let sent = calls.run(&instances()).await;
    assert_eq!(sent.status, StatusCode::SERVICE_UNAVAILABLE);
    let (logins, services) = calls.seen();
    // No call is sent twice, and no login either.
    assert_eq!((logins.len(), services.len()), (2, 0));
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
    let kept = [
        ("content-range", "bytes 0-1/9"),
        ("last-modified", "Wed, 30 Dec 2026 00:00:00 GMT"),
        ("x-amz-version-id", "v1"),
        ("x-amzn-requestid", "r1"),
    ];
    let mut given = kept.to_vec();
    given.extend([("set-cookie", "a=b"), ("server", "AmazonEC2")]);
    calls.aws.answer_with(200, &given, "ok");
    let sent = calls.run(&instances()).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    let mut got = headers(&sent);
    got.retain(|(name, _)| name != "content-type");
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

/// Send a call whose answer has `text` in its body, and one that has it in a header. Returns what
/// the launcher got of each.
async fn echoed(text: &str) -> [(StatusCode, String); 2] {
    let calls = Box::pin(Calls::new(&[])).await;
    calls.aws.answer_next(200, &format!("<a>{text}</a>"));
    let in_body = calls.run(&instances()).await;
    calls.aws.answer_with(200, &[("x-amz-meta-a", text)], "");
    let in_header = calls.run(&instances()).await;
    assert_eq!(calls.seen().1.len(), 2);
    [in_body, in_header].map(|sent| (sent.status, sent.body))
}

#[tokio::test]
async fn an_answer_that_echoes_the_token_stops_the_exchange() {
    for (status, body) in echoed("<token>").await {
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(!body.contains("session-token"), "{body}");
    }
}

#[tokio::test]
async fn an_answer_that_echoes_the_secret_key_stops_the_exchange() {
    for (status, body) in echoed("<secret>").await {
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(!body.contains("yyyy"), "{body}");
    }
}

/// AWS names the key in some of its errors, and the rest of those is of use.
#[tokio::test]
async fn an_answer_that_echoes_the_id_of_the_key_is_returned_without_it() {
    let calls = Box::pin(Calls::new(&[])).await;
    calls.aws.answer_next(403, "no user <key id> here");
    let sent = calls.run(&instances()).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    assert_eq!(body(&sent), "no user [REDACTED] here");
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
