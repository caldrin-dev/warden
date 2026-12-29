//! Every line of a call, for each way in which the broker can know what it does.

use warden_broker_proto::launch::call::{Call, CallAccess, Shown};
use warden_broker_proto::operation::Digest;

use super::{kept, modifies, notice, summary, told, waiting};
use crate::approver::display::Lines;

mod commit;
mod service;
mod ssh;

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
    told(
        call,
        None,
        None,
        &stored(call),
        &"fix the build".parse().unwrap(),
    )
    .write(&mut out);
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

/// The owner approves the request of git without its content, and is told that.
#[test]
fn a_fetch_says_that_what_it_asks_for_is_not_shown() {
    let fetch = Call::Fetch {};
    assert_lines(
        &fetch,
        &[
            ("can", "Read-only"),
            (
                "detail",
                "What it asks git for is not shown. Warden checks that it only reads.",
            ),
            ("permissions", "contents:read"),
            (
                "detail",
                "This is one request of a git fetch: for the list of branches and tags, or for \
                 commits and files. A whole fetch takes several.",
            ),
            (
                "detail",
                "What this request asks git for is not shown here. It can be anything in this \
                 repository. Warden checks that the request only reads before it is sent.",
            ),
        ],
        &[("call (from the launcher)", "git fetch")],
    );
    let access = stored(&fetch);
    assert!(!super::hides_body(&fetch));
    assert_eq!(modifies(&access, Some(&fetch)), None);
    assert_eq!(modifies(&access, None), None);
    assert_eq!(summary(&access), "git fetch of example/service");
    let over = kept(&access).into_string();
    assert!(over.contains("What it asked git for is not kept."));
    let waits = waiting(&access, Some(&fetch)).into_string();
    for page in [over, waits] {
        assert!(page.contains("git fetch") && page.contains("contents:read"));
        assert!(!page.contains("query") && !page.contains("body"), "{page}");
    }
}

fn push(old: &str) -> Call {
    Call::Push {
        branch: "topic/a".to_owned(),
        old: old.to_owned(),
        new: "a".repeat(40),
        pack: Shown::unshown(b"PACK"),
    }
}

/// The owner sees which branch goes from where to where, and that the commits are not shown. That is
/// no reason to ask for the passkey, as warden checks all that is told.
#[test]
fn a_push_says_which_branch_it_changes_and_that_its_commits_are_not_shown() {
    let (old, new) = ("b".repeat(40), "a".repeat(40));
    let pack = format!(
        "4 bytes that is not shown here, with the SHA-256 {}",
        Digest::of(b"PACK")
    );
    let checked = "Before it is sent, Warden checks that the push changes only this branch, between \
                   these two commits, and that its pack has this size and SHA-256. Warden does not \
                   read the commits.";
    for (from, shown, when) in [
        (
            old.as_str(),
            old.as_str(),
            [
                "Warden sends the push once, and only if the branch is still at the old commit, \
                 GitHub has no protection or rule for it, and it is not the default branch.",
                "It can also remove commits from the branch: Warden does not check that the new \
                 commit follows the old one.",
            ]
            .as_slice(),
        ),
        (
            "0000000000000000000000000000000000000000",
            "none, as the push creates the branch",
            &[
                "Warden sends the push once, and only if the branch does not exist yet, GitHub has \
                 no rule for it, and it is not the default branch.",
            ],
        ),
    ] {
        let mut said = vec![
            ("can", "Can modify: branch topic/a"),
            (
                "detail",
                "This is a git push. What its commits contain is not shown.",
            ),
            ("permissions", "contents:write"),
        ];
        said.extend(when.iter().map(|when| ("detail", *when)));
        said.push(("detail", checked));
        assert_lines(
            &push(from),
            &said,
            &[
                ("call (from the launcher)", "git push topic/a"),
                ("old commit (from the launcher)", shown),
                ("new commit (from the launcher)", &new),
                ("pack (from the launcher)", &pack),
            ],
        );
    }
    let call = push(&old);
    let access = stored(&call);
    assert!(!super::hides_body(&call));
    let can = Some("Can modify: branch topic/a".to_owned());
    assert_eq!(modifies(&access, Some(&call)), can);
    assert_eq!(modifies(&access, None), can);
    assert_eq!(
        summary(&access),
        "git push to example/service, branch topic/a"
    );
    let over = kept(&access).into_string();
    assert!(over.contains("Its commits and the size of its pack are not kept."));
    let waits = waiting(&access, Some(&call)).into_string();
    for page in [over, waits] {
        assert!(page.contains("git push topic/a") && page.contains("contents:write"));
        assert!(!page.contains("query") && !page.contains("body"), "{page}");
    }
}

/// It reads, by a permission to write, and is not the push.
#[test]
fn the_list_for_a_push_says_that_the_push_is_another_call() {
    let call = Call::PushRefs {};
    assert_lines(
        &call,
        &[
            ("can", "Read-only"),
            (
                "detail",
                "It only lists the branches and tags. The push itself needs its own approval.",
            ),
            ("permissions", "contents:write"),
            (
                "detail",
                "This is the first request of a git push: for the list of branches and tags. It \
                 changes nothing.",
            ),
            (
                "detail",
                "GitHub gives this list only to a token that may write. Warden uses the token for \
                 this request alone, and the launcher never gets it.",
            ),
        ],
        &[(
            "call (from the launcher)",
            "list of branches for a git push",
        )],
    );
    let access = stored(&call);
    assert!(!super::hides_body(&call));
    assert_eq!(modifies(&access, None), None);
    assert_eq!(
        summary(&access),
        "list of branches for a git push to example/service"
    );
}

/// The exact bytes are always there, as a unit has only one decimal, which is cut and not rounded.
#[test]
fn a_size_can_be_read_and_is_exact() {
    for (bytes, said) in [
        (0, "0 bytes"),
        (1, "1 byte"),
        (1023, "1023 bytes"),
        (1024, "1 KiB (1024 bytes)"),
        (1536, "1.5 KiB (1536 bytes)"),
        (1_048_575, "1023.9 KiB (1048575 bytes)"),
        (1_048_576, "1 MiB (1048576 bytes)"),
        (16_777_216, "16 MiB (16777216 bytes)"),
        (
            u64::MAX,
            "17592186044415.9 MiB (18446744073709551615 bytes)",
        ),
    ] {
        assert_eq!(super::size(bytes), said);
    }
}

/// The permission comes from the route. What the body says is not known.
#[test]
fn a_body_that_was_not_given_is_a_claim() {
    let body = Shown::unshown(b"nine byte");
    let claimed = format!(
        "9 bytes that is not shown here, with the SHA-256 {}",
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
        let body = Shown::unshown(b"x");
        let warning = format!(
            "The launcher did not give the body. What the call does, and that it needs {right}, is \
             the launcher’s claim. Warden has not checked yet that this is in the repository above. \
             It checks both before the call is sent."
        );
        let claimed = format!(
            "1 byte that is not shown here, with the SHA-256 {}",
            body.sha256
        );
        assert_lines(
            &github("POST", "/graphql", "", right, body),
            &[
                ("can", "Can modify: unverified scope"),
                ("warning", &warning),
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
fn nothing_confirms_the_permission_of_a_stored_graphql_call() {
    let text = br#"{"query":"mutation{x}","variables":{}}"#;
    let read = ("Permissions", "Can modify: issues");
    let claimed = (
        "Permissions (from the launcher)",
        "Can modify: unverified scope",
    );
    let lost = (
        "Permissions (not confirmed here, as Warden does not keep the body)",
        "May modify: not known without the body",
    );
    for (path, body, held, (heading, can)) in [
        ("/graphql", Shown::of(text), false, lost),
        ("/graphql", Shown::of(text), true, read),
        ("/graphql", Shown::unshown(text), false, lost),
        ("/graphql", Shown::unshown(text), true, claimed),
        (
            "/repos/example/service/issues",
            Shown::unshown(text),
            false,
            read,
        ),
        (
            "/repos/example/service/issues",
            Shown::unshown(text),
            true,
            read,
        ),
    ] {
        let call = github("POST", path, "", "issues:write", body);
        let (access, held) = (stored(&call), held.then_some(&call));
        assert_eq!(modifies(&access, held).as_deref(), Some(can), "{path}");
        let mut shown = vec![waiting(&access, held)];
        if held.is_none() {
            shown.push(kept(&access));
        }
        for details in shown {
            let details = details.into_string();
            let said = format!("<div>{heading} <code><bdi>issues:write</bdi></code></div>");
            assert!(details.contains(&said), "{said}: {details}");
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
