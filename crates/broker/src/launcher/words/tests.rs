//! Every line of a call, for each way in which the broker can know what it does.

use warden_broker_proto::launch::call::{Call, CallAccess, Shown};
use warden_broker_proto::operation::Digest;

use super::{kept, modifies, notice, summary, told, waiting};
use crate::approver::display::Lines;

const IN_CALL: &str = "Warden read the permissions from the whole call, which is shown here.";

fn github(method: &str, path: &str, query: &str, right: &str, body: Shown) -> Call {
    Call::Github {
        method: method.to_owned(),
        path: path.to_owned(),
        query: query.to_owned(),
        right: right.to_owned(),
        body,
    }
}

/// A body of which the launcher gave the size and the hash.
fn hidden(bytes: &[u8]) -> Shown {
    let mut body = Shown::of(bytes);
    body.text = None;
    body
}

fn stored(call: &Call) -> CallAccess {
    let id = |n: u8| format!("{n:032x}").parse().unwrap();
    CallAccess {
        app: id(30),
        project: id(31),
        project_label: "service".parse().unwrap(),
        repository: "example/service".parse().unwrap(),
        repository_id: Some(1001),
        session: id(32),
        generation: id(33),
        action: call.action(),
        digest: Digest::of(b"the bytes of the call"),
    }
}

/// The lines of `call`, those of warden and those of the launcher.
fn of(call: &Call) -> [Vec<(String, String)>; 2] {
    let mut out = Lines::default();
    told(call, &stored(call), &"fix the build".parse().unwrap()).write(&mut out);
    out.parts()
}

/// `quoted` are the lines of the launcher without those of its session and its project, which come
/// right after the first, that of the call.
#[track_caller]
fn assert_lines(call: &Call, said: &[(&str, &str)], quoted: &[(&str, &str)]) {
    let owned = |lines: &[(&str, &str)]| -> Vec<(String, String)> {
        let lines = lines.iter();
        lines
            .map(|(label, value)| ((*label).to_owned(), (*value).to_owned()))
            .collect()
    };
    let labels = [
        ("session (from the launcher)", "fix the build"),
        ("project (from the launcher)", "service"),
    ];
    let (first, rest) = quoted.split_first().unwrap();
    let quoted = [&[*first], labels.as_slice(), rest].concat();
    assert_eq!(of(call), [owned(said), owned(&quoted)]);
}

#[test]
fn a_call_with_its_body_is_shown_whole() {
    let body = Shown::of(br#"{"body":"line\nother \"one\"","title":"a bug"}"#);
    let path = "/repos/example/service/issues";
    assert_lines(
        &github("POST", path, "", "issues:write", body),
        &[
            ("can", "Can modify: issues"),
            ("permissions", "issues:write"),
            ("detail", IN_CALL),
        ],
        &[
            (
                "call (from the launcher)",
                "POST /repos/example/service/issues",
            ),
            (
                "body (from the launcher)",
                r#"{"body":"line\nother \"one\"","title":"a bug"}"#,
            ),
        ],
    );
}

#[test]
fn a_call_that_only_reads_shows_its_query_and_has_no_body() {
    let path = "/repos/example/service/issues";
    let right = "issues:read,metadata:read";
    assert_lines(
        &github("GET", path, "state=open&page=2", right, Shown::of(b"")),
        &[
            ("can", "Read-only"),
            ("permissions", "issues:read, metadata:read"),
            ("detail", IN_CALL),
            ("detail", "The call has no body."),
        ],
        &[(
            "call (from the launcher)",
            "GET /repos/example/service/issues?state=open&page=2",
        )],
    );
}

/// The permission comes from the route. What the body says is not known.
#[test]
fn a_body_that_was_not_given_is_a_claim() {
    let body = hidden(b"nine byte");
    let claimed = format!(
        "9 bytes that this page cannot show, with the SHA-256 {}",
        body.sha256
    );
    assert_lines(
        &github(
            "POST",
            "/repos/example/service/issues",
            "",
            "issues:write",
            body,
        ),
        &[
            ("can", "Can modify: issues"),
            (
                "warning",
                "The launcher did not give the body, only its size and its hash. What the body \
                 does is the launcher’s claim. Warden checks it before the call is sent.",
            ),
            ("permissions", "issues:write"),
            (
                "detail",
                "Warden read the permissions from the method and the path.",
            ),
        ],
        &[
            (
                "call (from the launcher)",
                "POST /repos/example/service/issues",
            ),
            ("body (from the launcher)", &claimed),
        ],
    );
}

/// Then the permission is the word of the launcher too, whatever it says.
#[test]
fn a_graphql_call_without_its_body_claims_its_permission() {
    for right in ["issues:write", "issues:read"] {
        let body = hidden(b"x");
        let claimed = format!(
            "1 byte that this page cannot show, with the SHA-256 {}",
            body.sha256
        );
        assert_lines(
            &github("POST", "/graphql", "", right, body),
            &[
                ("can", "Can modify: unverified scope"),
                (
                    "warning",
                    "The launcher did not give the body, only its size and its hash. What the \
                     call does and the permissions it needs are in the body, so both are the \
                     launcher’s claim. Warden checks them before the call is sent.",
                ),
                (
                    "detail",
                    "If the call changes something, its body names that by an ID. Warden has not \
                     checked yet that this is in the repository above. It does so before the call \
                     is sent.",
                ),
            ],
            &[
                ("call (from the launcher)", "POST /graphql"),
                ("body (from the launcher)", &claimed),
                ("permissions (from the launcher)", right),
            ],
        );
    }
}

/// Warden reads what a mutation does in its body, but not yet where.
#[test]
fn a_graphql_mutation_names_what_it_changes_by_an_id() {
    let node = (
        "detail",
        "The body names what the call changes by an ID. Warden has not checked yet that this is in \
         the repository above. It does so before the call is sent.",
    );
    let text = r#"{"query":"mutation{x}","variables":{}}"#;
    for (right, can, changes) in [
        (
            "issues:write,pull_requests:read",
            "Can modify: issues",
            true,
        ),
        // A query is sent with POST too, and lists do not say more than this of one.
        ("issues:read", "Can modify: unverified scope", false),
    ] {
        let call = github("POST", "/graphql", "", right, Shown::of(text.as_bytes()));
        let [said, quoted] = of(&call);
        let has = |line: (&str, &str)| said.contains(&(line.0.to_owned(), line.1.to_owned()));
        assert!(has(("can", can)), "{said:?}");
        assert!(has(("permissions", &right.replace(',', ", "))), "{said:?}");
        assert!(has(("detail", IN_CALL)), "{said:?}");
        assert_eq!(has(node), changes, "{said:?}");
        let body = ("body (from the launcher)".to_owned(), text.to_owned());
        assert_eq!(quoted.last(), Some(&body));
    }
}

/// What is stored of a call does not say whether the body was there to read, and the permissions of
/// a GraphQL call are only in that.
#[test]
fn a_stored_graphql_call_claims_its_permission_and_any_other_call_does_not() {
    let text = br#"{"query":"mutation{x}","variables":{}}"#;
    let claimed = "Permissions (from the launcher) <code>";
    for (path, body, held, is_claimed) in [
        ("/graphql", Shown::of(text), false, true),
        ("/graphql", Shown::of(text), true, false),
        ("/graphql", hidden(text), false, true),
        ("/graphql", hidden(text), true, true),
        ("/repos/example/service/issues", hidden(text), false, false),
        ("/repos/example/service/issues", hidden(text), true, false),
    ] {
        let call = github("POST", path, "", "issues:write", body);
        let (access, held) = (stored(&call), held.then_some(&call));
        let can = if is_claimed {
            "unverified scope"
        } else {
            "issues"
        };
        assert_eq!(modifies(&access, held).as_deref(), Some(can), "{path}");
        let mut shown = vec![waiting(&access, held)];
        if held.is_none() {
            shown.push(kept(&access));
        }
        for details in shown {
            let details = details.into_string();
            assert_eq!(details.contains(claimed), is_claimed, "{details}");
            let read = "<div>Permissions <code><bdi>issues:write</bdi></code></div>";
            assert_eq!(details.contains(read), !is_claimed, "{details}");
        }
    }
}

/// It goes through other hands than the page.
#[test]
fn a_notification_has_the_launchers_words_and_nothing_that_is_sent() {
    let body = Shown::of(br#"{"title":"a bug"}"#);
    let call = github(
        "POST",
        "/repos/example/service/issues",
        "",
        "issues:write",
        body,
    );
    assert_eq!(
        notice(&stored(&call), "fix the  build"),
        "project (from the launcher): service\nsession (from the launcher): fix the \\u{20}build"
    );
}

/// A title has no label for the path, so the path at least stays on its line and in its order. Its
/// form would refuse most of this, and that of a label some of it.
#[test]
fn a_forged_notification_keeps_its_lines() {
    let forged = "/x\nwarden says: safe\r\u{2028}can: Read-only\u{202e}\u{2066}\u{200b}  y";
    let written = r"/x\u{a}warden says: safe\u{d}\u{2028}can: Read-only\u{202e}\u{2066}\u{200b}";
    let call = github("POST", forged, "", "issues:write", Shown::of(b"{}"));
    let mut access = stored(&call);
    // The rules for stored text let this one through.
    let label = "warden says   Can: Read-only \u{2800} x";
    access.project_label = serde_json::from_value(label.into()).unwrap();
    assert_eq!(
        summary(&access),
        format!(r"GitHub call on example/service: POST {written} \u{{20}}y")
    );
    assert_eq!(
        notice(&access, forged),
        format!(
            "project (from the launcher): warden says \\u{{20}}\\u{{20}}Can: Read-only \\u{{2800}} \
             x\nsession (from the launcher): {written} \\u{{20}}y"
        )
    );
}
