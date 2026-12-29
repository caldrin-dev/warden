//! What a call says of itself, and what an approval of it commits to.

use serde_json::{Value, json};

use super::{Call, CallAccess, CallReference, CallStatus, CreateCall, Decided, Shown};
use crate::operation::{Digest, Operation, Scope};

const CREATE: &str = include_str!("../../../../../fuzz/seeds/proxy_operation/create_call");
const CREATE_TEXT: &str =
    include_str!("../../../../../fuzz/seeds/proxy_operation/create_call_text");
const CREATE_FETCH: &str =
    include_str!("../../../../../fuzz/seeds/proxy_operation/create_call_fetch");
const CREATE_PUSH_REFS: &str =
    include_str!("../../../../../fuzz/seeds/proxy_operation/create_call_push_refs");
const CREATE_PUSH: &str =
    include_str!("../../../../../fuzz/seeds/proxy_operation/create_call_push");
const CREATE_API: &str = include_str!("../../../../../fuzz/seeds/proxy_operation/create_call_api");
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

/// Fonts draw many combining marks as nothing, so no text that holds one is shown.
#[test]
fn a_text_with_a_combining_mark_is_not_shown() {
    let rows = [
        ("e\u{301}", false),
        ("1\u{20e3}", false),
        // A spacing mark (Mc).
        ("\u{915}\u{93f}", false),
        ("a\u{93f}", false),
        // Marks that draw nothing on a letter.
        ("main\u{2d7f}", false),
        ("main\u{16fe4}", false),
        ("main\u{1107f}", false),
        ("\u{301}", false),
        ("e \u{301}", false),
        ("e\t\u{301}", false),
        ("e\n\u{301}", false),
        // Not even where an emoji has one.
        ("\u{2764}\u{fe0f}", false),
        ("\u{2764}", true),
        // CJK, and accents that are part of their letter.
        ("\u{65e5}\u{672c}\u{8a9e}", true),
        ("caf\u{e9} \u{c5}ngstr\u{f6}m", true),
        // One Hangul syllable, and the letters that make it: two texts of one shape.
        ("\u{ac00}", true),
        ("\u{1100}\u{1161}", true),
        ("  a:\t\tb  \n\n", true),
        // A screen keeps these in their place, as `docs/proxy-operation.md` says.
        ("\u{5d0} 1:2", true),
    ];
    let wrong: Vec<_> = rows
        .into_iter()
        .filter(|(text, is_shown)| Shown::of(text.as_bytes()).text.is_some() != *is_shown)
        .map(|(text, _)| text.escape_unicode().to_string())
        .collect();
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// The rule of a shown text is part of the wire form and names one version of Unicode. A bump of
/// these tables changes the rule: change `docs/proxy-operation.md` with it, and whoever else
/// applies the rule.
#[test]
fn the_rule_of_a_shown_text_is_that_of_unicode_18() {
    assert_eq!(unicode_properties::UNICODE_VERSION, (18, 0, 0));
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
        } = made("", "")
        else {
            panic!("not a call of GitHub")
        };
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

/// A second vector, computed without this code, for what JSON escapes in a shown text and what it
/// writes as it is.
#[test]
fn a_text_is_escaped_in_what_is_committed_to_as_the_document_says() {
    let asked: CreateCall = parsed(CREATE_TEXT);
    assert_eq!(
        serde_json::to_string(&asked).unwrap(),
        CREATE_TEXT.trim_end()
    );
    let Call::Github { body, .. } = &asked.call else {
        panic!("not a call of GitHub")
    };
    let text = "{\n\t\"title\":\"Caf\u{e9} \\ \u{65e5}\u{672c} a/b\"}\n";
    assert!(*body == Shown::of(text.as_bytes()) && body.text.as_deref() == Some(text));
    assert_eq!(
        access().commitment(&asked.call).unwrap().as_str(),
        "72a0f5d167bdb3c1253bdc6e38dac13e6c54d3217485caee38fb2ab19d4cb5e1"
    );
}

/// A third vector, computed without this code. Nothing in it is about what the fetch asks for but
/// the digest of its bytes.
#[test]
fn a_fetch_is_committed_to_by_its_repository_and_the_digest_of_its_bytes() {
    let asked: CreateCall = parsed(CREATE_FETCH);
    assert_eq!(
        serde_json::to_string(&asked).unwrap(),
        CREATE_FETCH.trim_end()
    );
    let stored = CallAccess {
        action: asked.call.action(),
        digest: asked.digest.clone(),
        ..access()
    };
    assert_eq!(stored.action.rights(), Some("contents:read"));
    let approved = stored.commitment(&asked.call).unwrap();
    assert_eq!(
        approved.as_str(),
        "9e600818a101ec87b69c40856a098c7a9dc5f0b321e6f8089fe7fa3ff7e4dd0f"
    );
    let live = |bytes| stored.live_commitment(&Call::Fetch {}, bytes);
    assert_eq!(live(b"advertise"), Ok(approved));
    assert!(live(b"rpc\n").is_err());
    // It is no call of GitHub's API, nor the other way round.
    let github = parsed::<CreateCall>(CREATE).call;
    assert!(stored.commitment(&github).is_err());
    assert!(access().commitment(&Call::Fetch {}).is_err());
    for more in [
        json!({"kind": "fetch", "path": "/"}),
        json!({"kind": "push"}),
    ] {
        assert!(serde_json::from_value::<Call>(more).is_err());
    }
}

/// A fourth and a fifth vector, computed without this code. The same bytes ask for the branches of a
/// fetch and of a push, so only the kind says which was approved.
#[test]
fn a_push_is_committed_to_by_its_branch_its_commits_and_its_pack() {
    let refs = "3588d20a6f689899736a7b14899842b4535255bd639c61e72b191b171a9025f5";
    let push = "989e4139e6dc1b53594a8d37b9ce2d215d24b5b53fc79bd07ab32c65f0120edf";
    for (text, commitment) in [(CREATE_PUSH_REFS, refs), (CREATE_PUSH, push)] {
        let asked: CreateCall = parsed(text);
        assert_eq!(serde_json::to_string(&asked).unwrap(), text.trim_end());
        let stored = CallAccess {
            action: asked.call.action(),
            digest: asked.digest.clone(),
            ..access()
        };
        assert_eq!(stored.action.rights(), Some("contents:write"));
        let approved = stored.commitment(&asked.call).unwrap();
        assert_eq!(approved.as_str(), commitment);
        assert!(stored.commitment(&Call::Fetch {}).is_err());
    }
    let asked: CreateCall = parsed(CREATE_PUSH);
    let action = json!({"kind": "push", "branch": "topic/a"});
    assert_eq!(serde_json::to_value(asked.call.action()).unwrap(), action);
}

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

/// `call` has a push with `value` in the place of what is at `at` in it.
fn push_with(at: &str, value: &Value) -> Result<Call, serde_json::Error> {
    let mut asked: Value = parsed(CREATE_PUSH);
    let mut call = asked.pointer_mut("/call").unwrap().take();
    call.pointer_mut(at).unwrap().clone_from(value);
    serde_json::from_value(call)
}

#[test]
fn a_push_has_the_form_of_one_branch_update() {
    let id = |digit: &str| digit.repeat(40);
    for (at, value, reads) in [
        ("/branch", "topic/A_b-1.2".to_owned(), true),
        ("/branch", "a".repeat(120), true),
        ("/branch", "a".repeat(121), false),
        ("/branch", String::new(), false),
        ("/branch", "HEAD".to_owned(), false),
        ("/branch", "-a".to_owned(), false),
        ("/branch", "/a".to_owned(), false),
        ("/branch", "topic/".to_owned(), false),
        ("/branch", "topic//a".to_owned(), false),
        ("/branch", "topic/../main".to_owned(), false),
        ("/branch", "topic/.a".to_owned(), false),
        ("/branch", "topic/a.lock".to_owned(), false),
        ("/branch", "topic/a b".to_owned(), false),
        ("/branch", "topic/\u{e9}".to_owned(), false),
        ("/old", id("0"), true),
        ("/old", id("A"), false),
        ("/new", id("c"), true),
        ("/new", "a".repeat(39), false),
        ("/new", "a".repeat(64), false),
    ] {
        let read = push_with(at, &json!(value));
        assert_eq!(read.is_ok(), reads, "{at} {value:?}");
    }
    // Text of a pack is never shown, also if it is that of its bytes.
    let shown = Shown::of(b"PACK");
    assert!(shown.text.is_some());
    assert!(push_with("/pack", &json!(shown)).is_err());
    let mut made = push_with("/new", &json!(id("c"))).unwrap();
    assert!(made.check().is_ok());
    let Call::Push { pack, .. } = &mut made else {
        panic!("not a push")
    };
    *pack = shown;
    assert!(made.check().is_err());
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
