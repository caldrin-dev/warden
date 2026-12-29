//! What an approval of a call to a service commits to.

use serde_json::{Value, json};

use super::super::{Call, CallAccess, CreateCall, Shown};
use super::{CREATE_API, access, parsed};

/// A sixth vector, computed without this code. A service is on no repository of GitHub, so what is
/// stored has no ID of one.
#[test]
fn a_service_call_is_committed_to_by_all_that_is_sent() {
    let asked: CreateCall = parsed(CREATE_API);
    assert_eq!(
        serde_json::to_string(&asked).unwrap(),
        CREATE_API.trim_end()
    );
    let stored = CallAccess {
        action: asked.call.action(),
        digest: asked.digest.clone(),
        repository_id: None,
        ..access()
    };
    let action = json!({
        "kind": "api", "service": "status-api", "method": "POST", "path": "/v1/status/a",
    });
    assert_eq!(serde_json::to_value(&stored.action).unwrap(), action);
    assert_eq!(stored.action.rights(), None);
    assert_eq!(stored.action.provider_name(), "status-api");
    let whole = stored.commitment(&asked.call).unwrap();
    assert_eq!(
        whole.as_str(),
        "2697044d8fe4d1b9a8362eb31cd6012c77d837ebdd247d800780e1d2d5623302"
    );
    for (at, value) in [
        ("/query", json!("")),
        ("/headers/0/1", json!("text/plain")),
        ("/headers/1/0", json!("x-other")),
        ("/headers", json!([["accept", "application/json"]])),
        ("/body", json!(Shown::of(b"{}"))),
        ("/body", json!(Shown::unshown(b"{\"state\":\"on\"}"))),
    ] {
        let changed = api_with(at, &value).unwrap();
        assert_ne!(stored.commitment(&changed).unwrap(), whole, "{at}");
    }
    for (at, value) in [
        ("/service", "other-api"),
        ("/method", "PUT"),
        ("/path", "/v1/status/b"),
    ] {
        let changed = api_with(at, &json!(value)).unwrap();
        assert!(stored.commitment(&changed).is_err(), "{at}");
    }
}

/// The call of [`CREATE_API`] with `value` in the place of what is at `at` in it.
fn api_with(at: &str, value: &Value) -> Result<Call, serde_json::Error> {
    let mut asked: Value = parsed(CREATE_API);
    let mut call = asked.pointer_mut("/call").unwrap().take();
    call.pointer_mut(at).unwrap().clone_from(value);
    serde_json::from_value(call)
}

/// What is shown of a query and of a header is what is sent, byte for byte.
#[test]
fn a_service_call_has_a_query_and_headers_that_are_sent_as_they_are() {
    let header = |name: &str, value: &str| json!([[name, value]]);
    let many = |count: usize| json!(vec![["x-a", "b"]; count]);
    for (at, value, reads) in [
        ("/query", json!("q=a[0]|{b}~!*(c)?/@:$"), true),
        ("/query", json!("a".repeat(4096)), true),
        ("/query", json!("a".repeat(4097)), false),
        // A URL would have these written in another way, or end there.
        ("/query", json!("q='a'"), false),
        ("/query", json!("q=\"a\""), false),
        ("/query", json!("q=<a>"), false),
        ("/query", json!("q=a#b"), false),
        ("/query", json!("q=a\\b"), false),
        ("/query", json!("q=a b"), false),
        ("/query", json!("q=\u{e9}"), false),
        ("/headers", json!([]), true),
        ("/headers", header("X-Note", ""), true),
        ("/headers", header("x-note", "a  \"b\" \\ c"), true),
        ("/headers", header("", "a"), false),
        ("/headers", header("x note", "a"), false),
        ("/headers", header("x-note:", "a"), false),
        ("/headers", header("x-n\u{f6}te", "a"), false),
        ("/headers", header("x-note", " a"), false),
        ("/headers", header("x-note", "a "), false),
        ("/headers", header("x-note", "a\tb"), false),
        ("/headers", header("x-note", "a\r\nb: c"), false),
        ("/headers", header("x-note", "\u{e9}"), false),
        ("/headers", many(100), true),
        ("/headers", many(101), false),
        ("/headers", header("x-a", &"b".repeat(8189)), true),
        ("/headers", header("x-a", &"b".repeat(8190)), false),
        ("/method", json!("OPTIONS"), false),
        ("/path", json!("/v1/%2e"), false),
        ("/service", json!("Status API"), false),
    ] {
        assert_eq!(api_with(at, &value).is_ok(), reads, "{at}: {value:.60}");
    }
}
