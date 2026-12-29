//! Every line of a call, for each way in which the broker can know what it does.

use warden_broker_proto::launch::call::{Call, CallAccess, Shown};
use warden_broker_proto::operation::Digest;

use super::{lines, notice};
use crate::approver::display::Lines;

const PROJECT: &str = "0000000000000000000000000000001f";
const PROJECT_LINE: &str = "Project 0000000000000000000000000000001f";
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
        project: PROJECT.parse().unwrap(),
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
    let mut out = Lines::of_launcher();
    lines(call, &stored(call), &mut out);
    let owned = |(label, value): (&str, &str)| (label.to_owned(), value.to_owned());
    [
        out.said().map(owned).collect(),
        out.quoted().map(owned).collect(),
    ]
}

#[track_caller]
fn assert_lines(call: &Call, said: &[(&str, &str)], quoted: &[(&str, &str)]) {
    let owned = |lines: &[(&str, &str)]| -> Vec<(String, String)> {
        let lines = lines.iter();
        lines
            .map(|(label, value)| ((*label).to_owned(), (*value).to_owned()))
            .collect()
    };
    assert_eq!(of(call), [owned(said), owned(quoted)]);
}

#[test]
fn a_call_with_its_body_is_shown_whole() {
    let body = Shown::of(br#"{"body":"line\nother \"one\"","title":"a bug"}"#);
    let path = "/repos/example/service/issues";
    assert_lines(
        &github("POST", path, "", "issues:write", body),
        &[
            ("access", "GitHub call · repo example/service"),
            ("can", "Can modify: issues"),
            ("permissions", "issues:write"),
            ("detail", IN_CALL),
            ("detail", PROJECT_LINE),
        ],
        &[
            ("project (from the launcher)", "service"),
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
            ("access", "GitHub call · repo example/service"),
            ("can", "Read-only"),
            ("permissions", "issues:read, metadata:read"),
            ("detail", IN_CALL),
            ("detail", "The call has no body."),
            ("detail", PROJECT_LINE),
        ],
        &[
            ("project (from the launcher)", "service"),
            (
                "call (from the launcher)",
                "GET /repos/example/service/issues?state=open&page=2",
            ),
        ],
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
            ("access", "GitHub call · repo example/service"),
            ("can", "Can modify: issues"),
            ("permissions", "issues:write"),
            (
                "warning",
                "The launcher did not give the body, only its size and its hash. What the body \
                 does is the launcher’s claim. Warden checks it when the call is sent.",
            ),
            (
                "detail",
                "Warden read the permissions from the method and the path.",
            ),
            ("detail", PROJECT_LINE),
        ],
        &[
            ("project (from the launcher)", "service"),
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
                ("access", "GitHub call · repo example/service"),
                ("can", "Can modify: unverified scope"),
                (
                    "warning",
                    "The launcher did not give the body, only its size and its hash. What the \
                     call does and the permissions it needs are in the body, so both are the \
                     launcher’s claim. Warden checks them when the call is sent.",
                ),
                (
                    "detail",
                    "If the call changes something, its body names that by an ID. Warden checks \
                     only when the call is sent that this is in the repository above.",
                ),
                ("detail", PROJECT_LINE),
            ],
            &[
                ("permissions (from the launcher)", right),
                ("project (from the launcher)", "service"),
                ("call (from the launcher)", "POST /graphql"),
                ("body (from the launcher)", &claimed),
            ],
        );
    }
}

/// Warden reads what a mutation does in its body, but not yet where.
#[test]
fn a_graphql_mutation_names_what_it_changes_by_an_id() {
    let node = (
        "detail",
        "The body names what the call changes by an ID. Warden checks only when the call is sent \
         that this is in the repository above.",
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
