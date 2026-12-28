//! What a call says of itself, and what an approval of it commits to.

use serde_json::{Value, json};

use super::{Call, CallAccess, CallReference, CallStatus, CreateCall, Decided, Shown};
use crate::operation::{Digest, Operation};

const CREATE: &str = include_str!("../../../../../fuzz/seeds/proxy_operation/create_call");
const ACCESS: &str = include_str!("../../../../../fuzz/seeds/proxy_operation/call_access");
const ENVELOPE: &str = include_str!("../../../../../fuzz/seeds/proxy_operation/call");

fn parsed<T: serde::de::DeserializeOwned>(text: &str) -> T {
    serde_json::from_str(text).unwrap()
}

fn asked() -> CreateCall {
    parsed(CREATE)
}

fn access() -> CallAccess {
    parsed(ACCESS)
}

/// Gives `body` this `field`, whether it has one or not.
fn set(body: &mut Value, field: &str, value: Value) {
    let fields = body.as_object_mut().unwrap();
    fields.insert(field.to_owned(), value);
}

/// Whether a request with `value` in the place of what is at `at` can be read.
fn reads_with(at: &str, value: &Value) -> bool {
    let mut body: Value = parsed(CREATE);
    body.pointer_mut(at).unwrap().clone_from(value);
    serde_json::from_value::<CreateCall>(body).is_ok()
}

/// The call of the request with `value` in the place of what is at `at` in it.
fn call_with(at: &str, value: Value) -> Call {
    let mut call = serde_json::to_value(asked().call).unwrap();
    *call.pointer_mut(at).unwrap() = value;
    serde_json::from_value(call).unwrap()
}

#[test]
fn shown_bytes_are_exact_text_or_none() {
    for (bytes, is_shown) in [
        (b"".to_vec(), true),
        (b"{\"a\":\t1}\n".to_vec(), true),
        ("caf\u{e9} \u{1f980}".as_bytes().to_vec(), true),
        (vec![b'a'; Shown::MAX], true),
        (vec![b'a'; Shown::MAX + 1], false),
        (vec![b'a', 0xff], false),
    ] {
        let shown = Shown::of(&bytes);
        assert_eq!(shown.bytes, bytes.len() as u64);
        let text = is_shown.then(|| String::from_utf8(bytes).unwrap());
        assert!(shown.text == text, "{} bytes", shown.bytes);
    }
    assert_eq!(Shown::MAX, 8192);
    assert_eq!(
        Shown::of(b"").sha256.as_str(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

/// Text that would look like other text is not shown as text at all.
#[test]
fn text_that_hides_something_is_not_shown() {
    for hidden in [
        '\0',
        '\r',
        '\u{1b}',
        '\u{7f}',
        '\u{85}',
        '\u{200b}',
        '\u{200d}',
        '\u{202e}',
        '\u{2028}',
        '\u{2066}',
        '\u{feff}',
        '\u{3164}',
        '\u{e0041}',
    ] {
        let shown = Shown::of(format!("main{hidden}").as_bytes());
        assert!(shown.text.is_none(), "U+{:04X}", u32::from(hidden));
        assert_eq!(shown.bytes, 4 + hidden.len_utf8() as u64);
    }
}

/// Whoever claims a text for bytes that are others is refused, and not quoted.
#[test]
fn a_shown_text_is_that_of_its_bytes() {
    let whole = json!({"bytes": 4, "sha256": Shown::of(b"main").sha256, "text": "main"});
    assert!(serde_json::from_value::<Shown>(whole.clone()).unwrap() == Shown::of(b"main"));
    let hidden = "ma\u{202e}n";
    let refused = [
        ("/text", json!("mean")),
        ("/bytes", json!(5)),
        ("/sha256", json!(Shown::of(b"other").sha256)),
    ];
    let mut bodies: Vec<_> = refused
        .into_iter()
        .map(|(at, value)| {
            let mut body = whole.clone();
            *body.pointer_mut(at).unwrap() = value;
            body
        })
        .collect();
    bodies.push(json!({
        "bytes": hidden.len(), "sha256": Shown::of(hidden.as_bytes()).sha256, "text": hidden,
    }));
    bodies.push(json!({"bytes": 4, "sha256": Shown::of(b"main").sha256, "more": 1}));
    for body in bodies {
        let error = serde_json::from_value::<Shown>(body.clone()).err();
        let said = error.unwrap_or_else(|| panic!("{body}")).to_string();
        assert!(!said.contains("mean") && !said.contains(hidden), "{said}");
    }
    let without = json!({"bytes": 9000, "sha256": Shown::of(b"main").sha256});
    let read: Shown = serde_json::from_value(without.clone()).unwrap();
    assert!(read.text.is_none());
    assert_eq!(serde_json::to_value(&read).unwrap(), without);
}

#[test]
fn a_stored_call_has_no_body_or_query() {
    let call = Call::Github {
        method: "GET".to_owned(),
        path: "/repos/example/service/issues".to_owned(),
        query: "creator=private-query".to_owned(),
        right: "issues:read".to_owned(),
        body: Shown::of(b"private-body"),
    };
    let stored = CallAccess {
        action: call.action(),
        ..access()
    };
    let stored = serde_json::to_value(&stored).unwrap();
    assert_eq!(
        stored.get("action"),
        Some(&json!({
            "kind": "github", "method": "GET", "path": "/repos/example/service/issues",
            "right": "issues:read",
        }))
    );
    assert!(!stored.to_string().contains("private"), "{stored}");
    let fields: Vec<_> = stored.as_object().unwrap().keys().collect();
    let mut known = [
        "app",
        "project",
        "project_label",
        "repository",
        "repository_id",
        "session",
        "generation",
        "action",
        "digest",
    ];
    known.sort_unstable();
    let mut fields: Vec<_> = fields.into_iter().map(String::as_str).collect();
    fields.sort_unstable();
    assert_eq!(fields, known);
}

/// The digest was computed without this code, as `docs/proxy-operation.md` describes it.
#[test]
fn an_approval_commits_to_all_that_is_stored_and_shown() {
    let whole = access().commitment(&asked().call).unwrap();
    let envelope = Operation::decode(ENVELOPE.trim_end().as_bytes()).unwrap();
    assert_eq!(envelope.scope().call.as_ref(), Some(&whole));

    let other = |text: &str| Shown::of(text.as_bytes()).sha256;
    let digests = [
        ("/query", json!("page=2")),
        ("/body", json!(Shown::of(b"{\"title\":\"Other\"}"))),
        // The same bytes, of which the text is not shown.
        (
            "/body",
            json!({"bytes": 32, "sha256": Shown::of(b"{\"title\":\"Nightly build failed\"}").sha256}),
        ),
    ]
    .map(|(at, value)| access().commitment(&call_with(at, value)).unwrap());
    for digest in &digests {
        assert_ne!(*digest, whole);
    }

    let id = "8".repeat(32);
    for (field, value) in [
        ("app", json!(id)),
        ("project", json!(id)),
        ("project_label", json!("other")),
        ("repository", json!("example/other")),
        ("repository_id", json!(1002)),
        ("session", json!(id)),
        ("generation", json!(id)),
        ("digest", json!(other("bytes"))),
    ] {
        let mut stored: Value = parsed(ACCESS);
        set(&mut stored, field, value);
        let changed: CallAccess = serde_json::from_value(stored).unwrap();
        assert_ne!(changed.commitment(&asked().call).unwrap(), whole, "{field}");
    }
}

/// What is stored would otherwise name another action than what was shown.
#[test]
fn an_approval_is_of_the_action_that_is_stored() {
    for (at, value) in [
        ("/method", json!("PATCH")),
        ("/path", json!("/repos/example/service/pulls")),
        ("/right", json!("pull_requests:write")),
    ] {
        assert!(access().commitment(&call_with(at, value)).is_err(), "{at}");
    }
}

#[test]
fn a_request_reads_only_as_it_is_written() {
    assert_eq!(serde_json::to_string(&asked()).unwrap(), CREATE.trim_end());
    assert_eq!(serde_json::to_string(&access()).unwrap(), ACCESS.trim_end());
    for (text, places) in [
        (CREATE, ["", "/call", "/call/body"]),
        (ACCESS, ["", "/action", ""]),
    ] {
        for at in places {
            let mut body: Value = parsed(text);
            let object = body.pointer_mut(at).and_then(Value::as_object_mut);
            object.unwrap().insert("note".to_owned(), json!("more"));
            let reads = if text == CREATE {
                serde_json::from_value::<CreateCall>(body).is_ok()
            } else {
                serde_json::from_value::<CallAccess>(body).is_ok()
            };
            assert!(!reads, "{at}");
        }
    }
}

/// The limits are those of the calls that the broker can send.
#[test]
fn a_call_has_the_form_of_one_that_can_be_sent() {
    let longest =
        |first: &str, length: usize| format!("{first}{}", "a".repeat(length - first.len()));
    for (at, value, reads) in [
        ("/call/method", "DELETE".to_owned(), true),
        ("/call/method", "CONNECT".to_owned(), false),
        ("/call/method", "post".to_owned(), false),
        ("/call/method", String::new(), false),
        ("/call/path", longest("/", 512), true),
        ("/call/path", longest("/", 513), false),
        ("/call/path", "repos".to_owned(), false),
        ("/call/path", "/a?b=c".to_owned(), false),
        ("/call/path", "/a%2fb".to_owned(), false),
        ("/call/path", "/a\\b".to_owned(), false),
        ("/call/path", "/a b".to_owned(), false),
        ("/call/path", "/\u{202e}a".to_owned(), false),
        ("/call/query", longest("ref=", 4096), true),
        ("/call/query", longest("ref=", 4097), false),
        ("/call/query", "ref=a#b".to_owned(), false),
        ("/call/query", "ref=\u{202e}".to_owned(), false),
        ("/call/right", "contents:read,issues:write".to_owned(), true),
        (
            "/call/right",
            "issues:write,contents:read".to_owned(),
            false,
        ),
        ("/call/right", "issues:write,issues:write".to_owned(), false),
        ("/call/right", "issues".to_owned(), false),
        ("/call/right", String::new(), false),
        ("/call/kind", "other".to_owned(), false),
        ("/digest", "a".repeat(63), false),
    ] {
        assert_eq!(reads_with(at, &json!(value)), reads, "{at} {value:?}");
    }
    // 21 bytes each with the comma after it.
    let rights = |count: usize| {
        let names = (0..count).map(|n| format!("a{n:03}_permission:read"));
        json!(names.collect::<Vec<_>>().join(","))
    };
    assert!(reads_with("/call/right", &rights(48)));
    assert!(!reads_with("/call/right", &rights(49)));
}

#[test]
fn a_caller_waits_at_most_30_seconds() {
    let reference = |wait: Value| {
        let mut body = json!({"generation": "2".repeat(32), "operation": "4".repeat(32)});
        set(&mut body, "wait", wait);
        serde_json::from_value::<CallReference>(body)
    };
    assert_eq!(reference(json!(0)).unwrap().wait, 0);
    assert_eq!(reference(json!(30)).unwrap().wait, 30);
    assert!(reference(json!(31)).is_err());
    assert!(reference(json!(-1)).is_err());
    let plain = json!({"generation": "2".repeat(32), "operation": "4".repeat(32)});
    let plain: CallReference = serde_json::from_value(plain).unwrap();
    assert_eq!(plain.wait, 0);
}

#[test]
fn an_answer_reads_as_it_is_written() {
    let (operation, request) = ("4".repeat(32), "6".repeat(32));
    for body in [
        json!({"status": "approved", "operation": operation, "request": request,
               "use_before": 1_700_000_300}),
        json!({"status": "approved", "operation": operation, "request": request,
               "rule": "7".repeat(32), "use_before": 1_700_000_300}),
        json!({"status": "waiting", "operation": operation, "request": request,
               "fingerprint": "ab12-cd34-ef56", "expires_at": 1_700_000_300}),
        json!({"status": "refused", "reason": "not_enrolled"}),
    ] {
        let read: Decided = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(serde_json::to_value(&read).unwrap(), body);
        let mut more = body;
        set(&mut more, "note", json!("more"));
        assert!(serde_json::from_value::<Decided>(more).is_err());
    }
    for body in [
        json!({"status": "pending", "request": request}),
        json!({"status": {"never_sent": {"status": 422}}, "request": request,
               "rule": "7".repeat(32), "ended": {"by": "login refused", "reason": "GitHub refused"}}),
        json!({"status": "approved", "request": request, "use_before": 1_700_000_300}),
    ] {
        let read: CallStatus = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(serde_json::to_value(&read).unwrap(), body);
        let mut more = body;
        set(&mut more, "note", json!("more"));
        assert!(serde_json::from_value::<CallStatus>(more).is_err());
    }
    // A digest is no ID: neither can stand for the other.
    assert!("4".repeat(32).parse::<Digest>().is_err());
}
