//! What a call says of itself, and what an approval of it commits to.

use serde_json::{Value, json};

use super::{Call, CallAccess, CallReference, CallStatus, CreateCall, Decided, Shown};
use crate::operation::{Digest, Operation, Scope};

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
        // The presentation selectors, which draw nothing on a letter.
        '\u{fe0e}',
        '\u{fe0f}',
        // Spaces that look like U+0020, like a gap or like nothing.
        '\u{a0}',
        '\u{1680}',
        '\u{2000}',
        '\u{200a}',
        '\u{202f}',
        '\u{205f}',
        '\u{3000}',
        // For private use.
        '\u{e000}',
        '\u{f0000}',
        '\u{10fffd}',
        // Not assigned.
        '\u{378}',
        '\u{ffff}',
    ] {
        let shown = Shown::of(format!("main{hidden}").as_bytes());
        assert!(shown.text.is_none(), "U+{:04X}", u32::from(hidden));
        assert_eq!(shown.bytes, 4 + hidden.len_utf8() as u64);
    }
}

/// A mark needs a character that it can be seen on, and a tower of them draws over other lines.
#[test]
fn marks_show_only_on_a_visible_character() {
    let marks = |base: &str, count: usize| format!("{base}{}", "\u{301}".repeat(count));
    for (text, is_shown) in [
        (marks("e", 4), true),
        (marks("e", 5), false),
        (marks("1\u{20e3}", 3), true),
        (marks("1\u{20e3}", 4), false),
        (marks("eeeee", 4).repeat(3), true),
        (marks("", 1), false),
        (marks("e ", 1), false),
        (marks("e\t", 1), false),
        (marks("e\n", 1), false),
        // Not even where an emoji has one.
        ("\u{2764}\u{fe0f}".to_owned(), false),
        ("\u{2764}".to_owned(), true),
        ("  a:\t\tb  \n\n".to_owned(), true),
        // A screen keeps these in their place, as `docs/proxy-operation.md` says.
        ("\u{5d0} 1:2".to_owned(), true),
    ] {
        let shown = Shown::of(text.as_bytes());
        assert_eq!(shown.text.is_some(), is_shown, "{}", text.escape_unicode());
    }
}

/// Code can build what nobody could have sent. The approval would then be of a call that cannot
/// be stored and read again, or of a text that is not that of the body.
#[test]
fn an_approval_is_never_of_a_call_that_does_not_read() {
    let made = |at: &str, value: &str| {
        let part = |name: &str, valid: &str| if at == name { value } else { valid }.to_owned();
        Call::Github {
            method: part("method", "POST"),
            path: part("path", "/repos/example/service/issues"),
            query: part("query", "page=2"),
            right: part("right", "issues:write"),
            body: Shown::of(b"main"),
        }
    };
    let committed = |call: &Call| {
        let stored = CallAccess {
            action: call.action(),
            ..access()
        };
        stored.commitment(call).map_err(|error| error.to_string())
    };
    committed(&made("", "")).unwrap();
    let long = format!("ref={}", "a".repeat(4093));
    for (at, value) in [
        ("method", "CONNECT"),
        ("path", "/repos/example%2fservice"),
        ("query", &long),
        ("right", "issues:write,contents:read"),
    ] {
        let refused = committed(&made(at, value)).unwrap_err();
        assert!(refused.contains(&format!("{at} must")), "{refused}");
        assert!(!refused.contains(value), "{refused}");
    }

    let main = Shown::of(b"main");
    let hidden = "ma\u{202e}n";
    for body in [
        Shown {
            text: Some("mean".to_owned()),
            ..main.clone()
        },
        Shown {
            bytes: 5,
            ..main.clone()
        },
        Shown {
            sha256: Shown::of(b"other").sha256,
            ..main
        },
        Shown {
            text: Some(hidden.to_owned()),
            ..Shown::of(hidden.as_bytes())
        },
    ] {
        let Call::Github {
            method,
            path,
            query,
            right,
            ..
        } = made("", "");
        let refused = committed(&Call::Github {
            method,
            path,
            query,
            right,
            body,
        });
        assert!(refused.unwrap_err().contains("the text is not that"));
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

/// An app can describe a harmless call and give the digest of the bytes of another.
#[test]
fn bytes_that_make_another_call_than_the_one_described_are_not_sent() {
    const NOW: i64 = 1_700_000_001;
    let described = asked().call;
    let bytes = b"the bytes of the call that is sent";
    let stored = CallAccess {
        digest: Shown::of(bytes).sha256,
        ..access()
    };
    let envelope = Operation::decode(ENVELOPE.trim_end().as_bytes()).unwrap();
    let scope = |call: Digest| Scope {
        call: Some(call),
        ..envelope.scope().clone()
    };
    let asked_for = scope(stored.commitment(&described).unwrap());
    let approved = Operation::bind_bytes(&asked_for, &stored.digest, NOW).unwrap();
    // It agrees with itself, whatever the bytes do.
    approved.verify_bytes(&asked_for, bytes, NOW).unwrap();

    for (at, value) in [
        ("/method", json!("PATCH")),
        ("/path", json!("/repos/example/service/pulls")),
        ("/right", json!("pull_requests:write")),
    ] {
        let refused = stored.live_commitment(&call_with(at, value), bytes);
        let refused = refused.unwrap_err().to_string();
        assert!(refused.contains("not what is stored"), "{at}: {refused}");
    }
    for (at, value) in [
        ("/query", json!("page=2")),
        ("/body", json!(Shown::of(b"{\"title\":\"Other\"}"))),
    ] {
        let derived = call_with(at, value);
        let live = scope(stored.live_commitment(&derived, bytes).unwrap());
        let refused = approved.verify_bytes(&live, bytes, NOW).unwrap_err();
        assert!(refused.to_string().contains("operation changed"), "{at}");
    }
    let refused = stored.live_commitment(&described, b"other").unwrap_err();
    assert!(refused.to_string().contains("not those that were asked"));

    let live = scope(stored.live_commitment(&described, bytes).unwrap());
    approved.verify_bytes(&live, bytes, NOW).unwrap();
}

/// Two values under one name could be read as one by the broker and as the other by a screen.
#[test]
fn a_field_that_is_there_twice_is_refused() {
    let twice = |text: &str, field: &str| {
        let text = text.replacen(field, &format!("{field},{field}"), 1);
        assert_eq!(text.matches(field).count(), 2, "{field}");
        text
    };
    for field in [
        r#""nonce":"55555555555555555555555555555555""#,
        r#""kind":"github""#,
        r#""method":"POST""#,
        r#""bytes":32"#,
    ] {
        let error = serde_json::from_str::<CreateCall>(&twice(CREATE, field)).err();
        let error = error.unwrap_or_else(|| panic!("{field}")).to_string();
        assert!(error.contains("duplicate field"), "{error}");
    }
    for field in [
        r#""project_label":"service""#,
        r#""kind":"github""#,
        r#""right":"issues:write""#,
    ] {
        let error = serde_json::from_str::<CallAccess>(&twice(ACCESS, field)).unwrap_err();
        assert!(error.to_string().contains("duplicate field"), "{error}");
    }
    let refused = r#"{"status":"refused","status":"refused","reason":"not_enrolled"}"#;
    assert!(serde_json::from_str::<Decided>(refused).is_err());
}

#[test]
fn a_request_reads_only_as_it_is_written() {
    assert_eq!(serde_json::to_string(&asked()).unwrap(), CREATE.trim_end());
    assert_eq!(serde_json::to_string(&access()).unwrap(), ACCESS.trim_end());
    for (text, at) in [
        (CREATE, ""),
        (CREATE, "/call"),
        (CREATE, "/call/body"),
        (ACCESS, ""),
        (ACCESS, "/action"),
    ] {
        let mut body: Value = parsed(text);
        set(body.pointer_mut(at).unwrap(), "note", json!("more"));
        let reads = if text == CREATE {
            serde_json::from_value::<CreateCall>(body).is_ok()
        } else {
            serde_json::from_value::<CallAccess>(body).is_ok()
        };
        assert!(!reads, "{at}");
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
        ("/call/path", "/a;b".to_owned(), false),
        ("/call/path", "/a#b".to_owned(), false),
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
        // A stored action has the same parts, but no query.
        let mut stored: Value = parsed(ACCESS);
        if let Some(part) = stored.pointer_mut(&at.replacen("/call", "/action", 1)) {
            *part = json!(value);
            let stored = serde_json::from_value::<CallAccess>(stored);
            assert_eq!(stored.is_ok(), reads, "stored {at} {value:?}");
        }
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
    let mut plain = json!({"generation": "2".repeat(32), "operation": "4".repeat(32)});
    let read: CallReference = serde_json::from_value(plain.clone()).unwrap();
    assert_eq!(read.wait, 0);
    set(&mut plain, "note", json!("more"));
    assert!(serde_json::from_value::<CallReference>(plain).is_err());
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
}
