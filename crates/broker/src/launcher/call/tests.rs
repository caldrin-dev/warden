//! What is described of a call.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use warden_broker_proto::launch::call::{Call, Shown};

use super::describe;
use crate::upstream::failure::Failure;

const ISSUES: &str = "/repos/example/service/issues";

/// The payload that creates an issue with the JSON `body`.
fn creating(body: &str) -> Value {
    json!({"repository": "example/service", "method": "POST", "path": ISSUES,
           "body_b64": STANDARD.encode(body)})
}

fn described(payload: &Value) -> Result<Call, Failure> {
    let (repository, call) = describe(payload.to_string().as_bytes())?;
    assert_eq!(repository.as_str(), "example/service");
    assert!(call.check().is_ok(), "it could not be read again");
    Ok(call)
}

#[test]
fn the_query_is_apart_from_the_path() {
    let payload = json!({"repository": "example/service", "method": "GET", "path": ISSUES,
                         "query": "state=open&per_page=5"});
    let Call::Github {
        method,
        path,
        query,
        right,
        body,
    } = described(&payload).unwrap();
    assert_eq!((method.as_str(), path.as_str()), ("GET", ISSUES));
    assert_eq!(query, "state=open&per_page=5");
    assert_eq!(right, "issues:read");
    assert!(body == Shown::of(b""), "it sends no body");
}

/// GitHub gets the JSON that the classifier read, not the text it was read from. So a field that is
/// there twice cannot show one value and send another.
#[test]
fn the_body_is_what_would_be_sent() {
    let body = r#"{ "title": "shown first", "body": "b", "title": "sent" }"#;
    let Call::Github { body, right, .. } = described(&creating(body)).unwrap();
    assert_eq!(right, "issues:write");
    assert!(
        body == Shown::of(br#"{"body":"b","title":"sent"}"#),
        "{:?}",
        body.text
    );
}

#[test]
fn a_body_that_hides_something_is_described_by_size_and_hash() {
    let sent = "{\"title\":\"one\u{200b}two\"}";
    let Call::Github { body, .. } = described(&creating(sent)).unwrap();
    assert_eq!(body.text, None);
    assert!(body == Shown::of(sent.as_bytes()));
}

#[test]
fn what_is_not_classified_has_no_description() {
    let mut payload = creating(r#"{"title":"t"}"#);
    payload["path"] = json!("/repos/example/service/hooks");
    assert!(matches!(described(&payload), Err(Failure::Denied)));
    payload["right"] = json!("issues:write");
    assert!(matches!(described(&payload), Err(Failure::Invalid)));
}
