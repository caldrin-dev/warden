//! Calls to S3, whose operation the query and a few headers decide.

use http::StatusCode;
use serde_json::{Value, json};

use super::calls::{Calls, request};

const S3: &str = "s3.eu-west-1.amazonaws.com";

fn s3(method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Value {
    request((method, S3, path), ("s3", "eu-west-1"), headers, body)
}

/// The one call of `printf hello | aws s3 cp - s3://build-artifacts/a/key.txt`.
#[tokio::test]
async fn an_object_from_standard_input_is_sent_with_its_digest_signed() {
    let calls = Box::pin(Calls::new(&[])).await;
    let raw = s3("PUT", "/build-artifacts/a/key.txt", &[], "hello");
    let (operation, page) = calls.approved(&raw).await;
    for shown in ["s3:PutObject", "build-artifacts/a/key.txt", "hello"] {
        assert!(page.contains(shown), "{shown}: {page}");
    }
    let sent = calls.send(&operation, &raw).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    let (_, services) = calls.seen();
    let [call] = services.as_slice() else {
        panic!("{services:?}");
    };
    let line = (call.method.as_str(), call.host.as_str(), call.path.as_str());
    assert_eq!(line, ("PUT", S3, "/build-artifacts/a/key.txt"));
    assert_eq!(call.body, b"hello");
    // The SHA-256 of "hello".
    let digest = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
    assert_eq!(call.headers["x-amz-content-sha256"], digest);
    let signed = call.headers["authorization"].to_str().unwrap();
    assert!(signed.contains("x-amz-content-sha256"), "{signed}");
}

/// A delete of an object and the end of an upload differ by their query, and so do their
/// credentials.
#[tokio::test]
async fn the_query_decides_what_the_credential_allows() {
    let calls = Box::pin(Calls::new(&[])).await;
    for (path, action) in [
        ("/build-artifacts/key", "s3:DeleteObject"),
        (
            "/build-artifacts/key?uploadId=u1",
            "s3:AbortMultipartUpload",
        ),
    ] {
        let sent = calls.run(&s3("DELETE", path, &[], "")).await;
        assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
        let (_, services) = calls.seen();
        let call = services.last().unwrap();
        assert_eq!(call.path, path);
        let policy: Value = serde_json::from_str(call.policy.as_deref().unwrap()).unwrap();
        let allowed = policy["Statement"][0]["Action"].as_array().unwrap();
        let deletes = ["s3:DeleteObject", "s3:AbortMultipartUpload"];
        let has = |name: &&str| allowed.contains(&json!(name));
        assert_eq!(
            deletes.into_iter().filter(has).collect::<Vec<_>>(),
            [action]
        );
    }
}

#[tokio::test]
async fn a_call_that_could_be_two_operations_asks_nobody() {
    let calls = Box::pin(Calls::new(&[])).await;
    let raw = s3("GET", "/build-artifacts/key?acl&tagging", &[], "");
    let created = calls.create(&raw).await;
    assert_eq!(created.status, StatusCode::FORBIDDEN, "{}", created.body);
    assert!(
        created.body.contains("cannot tell which operation of S3"),
        "{}",
        created.body
    );
    assert_eq!(calls.request_ids().await.len(), 0);
}
