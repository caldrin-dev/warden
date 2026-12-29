//! The approval page of a trusted app's call, and the text that an approver device shows of it: what
//! warden read itself, and what only the launcher says.

use std::sync::Arc;

use maud::{Html, html};
use warden_broker_proto::launch::call::{Call, CallAccess, Shown};
use warden_broker_proto::operation::{Digest, Operation, Principal, Scope};
use warden_broker_proto::signing::Audience;
use warden_broker_proto::{Access, CreateRequest, Goal, SessionLabel, Window, is_hidden_char};

use super::super::super::SCRIPT;
use super::super::{approve, pending as pending_page};
use super::{Destination, LinkHosts, NOW, PendingEntry, PendingView, agent, goal, id, pending};
use crate::api::launch::{AppCall, Reviews};
use crate::approval::check_policy;
use crate::approval::sets::check as check_in_set;
use crate::approver::display::{Lines, NeedsPasskey, NoDisplay, display};
use crate::launcher::words::{summary, told};
use crate::notify::doorbell;
use crate::requests::automatic::Eligibility;

const ISSUES: &str = "/repos/example/service/issues";
const BODY: &str =
    r#"{"body":"It says \"no route\".\nSeen twice.","title":"The nightly build fails"}"#;
const MUTATION: &str = r#"{"query":"mutation($input:AddCommentInput!){addComment(input:$input){commentEdge{node{url}}}}","variables":{"input":{"body":"Fixed.","subjectId":"I_kwDOexample"}}}"#;

fn github(method: &str, path: &str, query: &str, right: &str, body: Shown) -> Call {
    Call::Github {
        method: method.to_owned(),
        path: path.to_owned(),
        query: query.to_owned(),
        right: right.to_owned(),
        body,
    }
}

fn issue(body: Shown) -> Call {
    github("POST", ISSUES, "", "issues:write", body)
}

/// A body of which the launcher gave the size and the hash.
fn hidden(bytes: &[u8]) -> Shown {
    let mut body = Shown::of(bytes);
    body.text = None;
    body
}

/// What the approval page shows of `call` on `repository`, for the project `label` and because of
/// `why`. Neither the form of the call nor that of the label is checked.
fn view_of(call: Call, repository: &str, label: SessionLabel, why: Goal) -> PendingView {
    let access = CallAccess {
        app: id(30),
        project: id(31),
        project_label: label,
        repository: repository.parse().unwrap(),
        repository_id: Some(1001),
        session: id(32),
        generation: id(33),
        action: call.action(),
        digest: Digest::of(b"the bytes of the call"),
    };
    let scope = Scope {
        audience: Audience::random(),
        principal: Principal::Launcher(access.app.clone()),
        session: access.session.clone(),
        generation: access.generation.clone(),
        project: access.project.clone(),
        repository: access.repository.clone(),
        target: None,
        provider: None,
        // One that no route takes has none.
        call: Some(access.commitment(&call).unwrap_or_else(|_| Digest::of(b""))),
        destination: Digest::of(b"destination"),
        authority: Digest::of(b"authority"),
        deployment: None,
        output: Digest::of(b"output"),
        operation: id(34),
        nonce: id(35),
        issued: NOW,
        dispatch_before: NOW + 240,
        end_before: NOW + 240,
    };
    let op = Operation::bind_bytes(&scope, &access.digest, NOW).unwrap();
    let capacity = Reviews::default().reserve_app(&access.app, NOW, 1).unwrap();
    let held = Arc::new(AppCall::new(op, call, NOW + 240, capacity));
    let request = CreateRequest {
        goal: why,
        access: Access::Call(Box::new(access)),
        window: Window::M15,
        session: None,
        link: None,
    };
    pending(agent("desk-app"), request, Destination::Call(held))
}

fn view(call: Call) -> PendingView {
    let label = "service".parse().unwrap();
    view_of(call, "example/service", label, goal("Fix the build"))
}

const OLD: &str = "3f786850e387550fdab836ed7e6dc881de23001b";

/// A push that moves `branch` from the commit `old`.
fn push(branch: &str, old: &str) -> Call {
    Call::Push {
        branch: branch.to_owned(),
        old: old.to_owned(),
        new: "89e6c98d92887913cadf06b2adb97f26cde4849b".to_owned(),
        pack: hidden(&vec![0; 1_048_576]),
    }
}

/// The longest name of a branch.
fn long_branch() -> String {
    "topic/long-branch-name-".repeat(6)[..120].to_owned()
}

/// The longest names, a path of 512 bytes and a body of 8 KiB.
fn longest() -> PendingView {
    let owner = "example-".repeat(5);
    let name = "long-service-name-".repeat(6);
    let repository = format!("{}/{}", &owner[..39], &name[..100]);
    let mut path = format!("/repos/{repository}/contents/");
    path.push_str(&"generated-directory/".repeat(30));
    path.truncate(512);
    let filler = "a long line of the report ".repeat(400);
    let start = r#"{"content":""#;
    let body = format!("{start}{}\"}}", &filler[..Shown::MAX - start.len() - 2]);
    let body = Shown::of(body.as_bytes());
    assert!(body.text.is_some());
    let right = "contents:write,pull_requests:write,workflows:write";
    let call = github("PUT", &path, "", right, body);
    let label = "long-project-".repeat(5)[..64].parse().unwrap();
    let why = "long-session-".repeat(5)[..64].parse().unwrap();
    view_of(call, &repository, label, why)
}

/// A short call with a body that the longest name of a session keeps out of sight.
fn long_session() -> PendingView {
    let body = Shown::of(br#"{"body":""}"#);
    let path = "/repos/example/service/issues/7";
    let call = github("PATCH", path, "", "issues:write", body);
    let why = "Tidy up the notes ".repeat(4)[..64].parse().unwrap();
    view_of(call, "example/service", "service".parse().unwrap(), why)
}

fn page_of(view: &PendingView) -> Html {
    approve(view, &LinkHosts::default(), NOW)
}

fn waiting(view: PendingView) -> Html {
    let entry = PendingEntry {
        id: view.id,
        agent: view.agent,
        fingerprint: view.fingerprint,
        request: view.request,
        destination: Some(view.destination),
        expires_at: view.expires_at,
    };
    pending_page(&[entry], &LinkHosts::default(), NOW)
}

pub(super) fn pages() -> Vec<(&'static str, Html)> {
    let graphql = |body| {
        github(
            "POST",
            "/graphql",
            "",
            "issues:write,pull_requests:read",
            body,
        )
    };
    let mutation = || Shown::of(MUTATION.as_bytes());
    let read = github(
        "GET",
        ISSUES,
        "state=open&page=2",
        "issues:read",
        Shown::of(b""),
    );
    vec![
        (
            "approve-app-call",
            page_of(&view(issue(Shown::of(BODY.as_bytes())))),
        ),
        ("approve-app-call-read", page_of(&view(read))),
        ("approve-app-call-fetch", page_of(&view(Call::Fetch {}))),
        ("pending-app-call-fetch-held", waiting(view(Call::Fetch {}))),
        (
            "approve-app-call-push-refs",
            page_of(&view(Call::PushRefs {})),
        ),
        (
            "pending-app-call-push-refs-held",
            waiting(view(Call::PushRefs {})),
        ),
        (
            "approve-app-call-push",
            page_of(&view(push("topic/a", OLD))),
        ),
        (
            "pending-app-call-push-held",
            waiting(view(push("topic/a", OLD))),
        ),
        (
            "approve-app-call-push-creates",
            page_of(&view(push("topic/a", &"0".repeat(40)))),
        ),
        (
            "approve-app-call-push-long",
            page_of(&view(push(&long_branch(), OLD))),
        ),
        (
            "approve-app-call-unshown",
            page_of(&view(issue(hidden(&[b'x'; 9_000])))),
        ),
        (
            "approve-app-call-graphql",
            page_of(&view(graphql(mutation()))),
        ),
        (
            "approve-app-call-graphql-unshown",
            page_of(&view(graphql(hidden(&[b'x'; 9_000])))),
        ),
        (
            "approve-app-call-graphql-unshown-long-right",
            page_of(&view(github(
                "POST",
                "/graphql",
                "",
                "repository_custom_properties:write,secret_scanning_alerts:write",
                hidden(&[b'x'; 9_000]),
            ))),
        ),
        ("approve-app-call-long", page_of(&longest())),
        ("approve-app-call-session", page_of(&long_session())),
        (
            "pending-app-call-held",
            waiting(view(issue(Shown::of(BODY.as_bytes())))),
        ),
        (
            "pending-app-call-graphql-unshown",
            waiting(view(graphql(hidden(&[b'x'; 9_000])))),
        ),
    ]
}

/// The label and the value of every line of the call and of its reason.
fn lines_of(view: &PendingView) -> [Vec<(String, String)>; 2] {
    let (Access::Call(access), Destination::Call(held)) = (&view.request.access, &view.destination)
    else {
        panic!("not a call");
    };
    let mut lines = Lines::default();
    told(held.call(), access, &view.request.goal).write(&mut lines);
    lines.parts()
}

fn escaped(text: &str) -> String {
    html! { (text) }.into_string()
}

fn heading(label: &str) -> String {
    let (first, rest) = label.split_at(1);
    format!("<span>{}{rest}</span>", first.to_ascii_uppercase())
}

/// `page` without the box of each line of the launcher's, and what stands in those boxes.
fn without_quoted(view: &PendingView, page: &str) -> String {
    let [_, quoted] = lines_of(view);
    let mut rest = page.to_owned();
    for (label, value) in quoted {
        assert!(label.ends_with(" (from the launcher)"), "{label}");
        let value = escaped(&value);
        // What is not shown has only its size and its hash as code.
        let between = "that this page cannot show, with the";
        let unshown = value
            .split_once(&format!(" {between} SHA-256 "))
            .map(|(size, hash)| {
                format!(
                    "<div class=\"detail\"><code>{size}</code> {between} <span \
                     class=\"nowrap\">SHA-256</span> <code>{hash}</code></div>"
                )
            });
        let boxed = [
            unshown.unwrap_or_default(),
            format!("<bdi class=\"said\">{value}</bdi>"),
            format!(
                "<code class=\"request-bytes\"><bdo class=\"said\" dir=\"ltr\">{value}</bdo></code>"
            ),
        ];
        let found = boxed
            .iter()
            .filter(|boxed| !boxed.is_empty())
            .map(|boxed| format!("{}{boxed}", heading(&label)))
            .find(|line| rest.contains(line));
        let found = found.unwrap_or_else(|| panic!("{label}: {value}: {rest}"));
        rest = rest.replacen(&found, "", 1);
    }
    rest
}

/// The page and an approver device say the same, line by line.
#[test]
fn the_page_and_an_approver_device_have_the_same_lines() {
    let bodies = [Shown::of(BODY.as_bytes()), Shown::of(b"")];
    let mut views: Vec<_> = bodies.into_iter().map(|body| view(issue(body))).collect();
    let mutation = Shown::of(MUTATION.as_bytes());
    let right = "issues:write,pull_requests:read";
    views.push(view(github("POST", "/graphql", "", right, mutation)));
    views.push(longest());
    views.push(view(Call::Fetch {}));
    views.push(view(Call::PushRefs {}));
    views.push(view(push("topic/a", OLD)));
    views.push(view(push(&long_branch(), &"0".repeat(40))));
    for view in views {
        let text = display(&view).unwrap().text;
        let [said, quoted] = lines_of(&view);
        let written = |lines: &[(String, String)]| -> String {
            let lines = lines.iter();
            let lines = lines.map(|(label, value)| [label, ": ", value, "\n"].concat());
            lines.collect::<Vec<_>>().concat()
        };
        let name = &view.request.access;
        let Access::Call(access) = name else {
            panic!("not a call");
        };
        let fingerprint = format!("{} ({})", view.fingerprint.words(), view.fingerprint);
        let expected = format!(
            "warden-display-v1\ntitle: desk-app asks to send one call to GitHub on {}\n{}for: One \
             call\n{}fingerprint: {fingerprint}\n",
            access.repository,
            written(&said),
            written(&quoted),
        );
        assert_eq!(text, expected);

        let page = page_of(&view).into_string();
        for (_, value) in &said {
            assert!(page.contains(&escaped(value)), "{value}: {page}");
        }
        without_quoted(&view, &page);
    }
}

/// The device signs over its text, so what the launcher wrote comes in the order in which the page
/// shows it, also where the permissions are one of its claims.
#[test]
fn the_page_and_an_approver_device_have_the_launchers_lines_in_one_order() {
    let body = || Shown::of(BODY.as_bytes());
    let claimed = github("POST", "/graphql", "", "issues:write", hidden(b"nine byte"));
    for call in [
        issue(body()),
        issue(hidden(b"nine byte")),
        claimed,
        push("topic/a", OLD),
    ] {
        let view = view(call);
        let [_, quoted] = lines_of(&view);
        let page = page_of(&view).into_string();
        let mut rest = page.as_str();
        for (label, _) in quoted {
            let part = heading(&label);
            let Some((_, after)) = rest.split_once(&part) else {
                panic!("{part} is not next: {rest}");
            };
            rest = after;
        }
    }
}

/// It names what the owner is to approve, by the digest that commits to all that is shown.
#[test]
fn the_page_is_bound_to_the_operation() {
    let view = view(issue(Shown::of(BODY.as_bytes())));
    let (Access::Call(access), Destination::Call(held)) = (&view.request.access, &view.destination)
    else {
        panic!("not a call");
    };
    let digest = held.op.digest();
    assert_ne!(digest, access.digest);
    assert_eq!(view.destination_digest(), digest.as_str());
    let page = page_of(&view).into_string();
    assert!(
        page.contains(&format!("data-target=\"{digest}\"")),
        "{page}"
    );
    assert!(
        page.contains(&format!("<span>Digest</span><code>{digest}</code>")),
        "{page}"
    );
    let of_bytes = "<span>SHA-256 of its bytes (from the launcher)</span>";
    assert!(
        page.contains(&format!("{of_bytes}<code>{}</code>", access.digest)),
        "{page}"
    );
}

/// What the call is comes first, and what only warden's technical details need comes last.
#[test]
fn the_page_has_its_lines_in_their_order() {
    let hidden_mutation = github("POST", "/graphql", "", "issues:write", hidden(b"nine byte"));
    let (warning, claimed) = ("class=\"danger-note\"", "Permissions (from the launcher)");
    for (call, warning, permissions) in [
        (issue(Shown::of(BODY.as_bytes())), None, ">Permissions<"),
        (issue(hidden(b"nine byte")), Some(warning), ">Permissions<"),
        (hidden_mutation, Some(warning), claimed),
    ] {
        let page = page_of(&view(call)).into_string();
        let order = [
            "<h1>",
            "class=\"badge modify\"",
            ">Call (from the launcher)<",
        ]
        .into_iter()
        .chain(warning)
        .chain([
            ">Session (from the launcher)<",
            ">Project (from the launcher)<",
            ">Body (from the launcher)<",
            permissions,
            ">Approves<",
            ">Technical details<",
            ">Project ID<",
            "class=\"fingerprint\"",
            "id=\"approve\"",
        ]);
        let mut rest = page.as_str();
        for part in order {
            let Some((_, after)) = rest.split_once(part) else {
                panic!("{part} is not next: {rest}");
            };
            rest = after;
        }
    }
}

/// The server does not know what is in view, so every page says that there is more, until the script
/// finds that there is not. The panel stays pinned whatever the length of the call.
#[test]
fn a_long_call_scrolls_beside_its_decision() {
    let said = "<div class=\"field target call-length\"><strong>There is more of this call \
                below. Scroll to read it.</strong><span class=\"at-end\" hidden>Deny and Approve \
                once are at the end.</span></div><div class=\"field reason\"><span>Call (from the \
                launcher)<";
    let mut found = 0;
    for (name, page) in pages() {
        let page = page.into_string();
        assert!(!page.contains("unpinned"), "{name}");
        let is_call = name.starts_with("approve-");
        found += usize::from(is_call);
        // Right after the badge, but for the line that a fetch has between them.
        let after = match name {
            "approve-app-call-fetch" => FETCH_UNSEEN,
            "approve-app-call-push-refs" => PUSH_REFS_ONLY,
            "approve-app-call-push" | "approve-app-call-push-creates" => PUSH_UNSEEN,
            "approve-app-call-push-long" => "What its commits contain is not shown.</span></div>",
            _ => "</strong>",
        };
        let said = [after, said].concat();
        assert_eq!(page.contains(&said), is_call, "{name}: {page}");
    }
    assert_eq!(found, 13);
    let (_, watched) = SCRIPT.split_once("const WARNINGS = ").unwrap();
    let (watched, _) = watched.split_once(';').unwrap();
    assert!(watched.contains(".call-length"), "{watched}");
    let measured = "notice.hidden = at(parts.at(-1), 'bottom') <= fold;";
    assert!(SCRIPT.contains(measured));
}

/// What the page of a fetch says right under its badge, above all that can be out of sight.
const FETCH_UNSEEN: &str = " Read-only</strong><div class=\"field target unseen\"><span>What it \
                            asks git for is not shown. Warden checks that it only \
                            reads.</span></div>";

/// Its owner approves it without its content, on the page and on Pending.
#[test]
fn the_pages_of_a_fetch_say_what_it_can_read_and_that_the_rest_is_not_shown() {
    let view = view(Call::Fetch {});
    let page = page_of(&view).into_string();
    let card = waiting(view).into_string();
    let first = "Read-only</strong>";
    for (what, html, said) in [
        ("page", &page, FETCH_UNSEEN),
        (
            "page",
            &page,
            "What this request asks git for is not shown here. It can be anything in this \
             repository.",
        ),
        ("page", &page, "A whole fetch takes several."),
        (
            "page",
            &page,
            "<bdo class=\"said\" dir=\"ltr\">git fetch</bdo>",
        ),
        ("card", &card, first),
        ("card", &card, "<code><bdi>git fetch</bdi></code>"),
        (
            "card",
            &card,
            "Review opens its page, which says what Warden knows of it.",
        ),
        ("card", &card, "contents:read"),
    ] {
        assert!(html.contains(said), "{what}: {said}: {html}");
    }
    for (what, html) in [("page", &page), ("card", &card)] {
        for wrong in ["Can modify", "Body", "its body", "query"] {
            assert!(!html.contains(wrong), "{what}: {wrong}: {html}");
        }
    }
}

/// Right under their badges, as for a fetch.
const PUSH_UNSEEN: &str = " Can modify: branch topic/a</strong><div class=\"field target \
                           unseen\"><span>This is a git push. What its commits contain is not \
                           shown.</span></div>";
const PUSH_REFS_ONLY: &str = " Read-only</strong><div class=\"field target unseen\"><span>It only \
                              lists the branches and tags, which GitHub gives for a push only to a \
                              token that may write. The push itself needs its own \
                              approval.</span></div>";

/// Of a push that moves a branch. One that creates it has nothing to remove.
const REMOVES: &str = "It can also remove commits from the branch: Warden does not check that the \
                       new commit follows the old one.";

/// It changes the branch that its badge names, and its owner approves it without its commits.
#[test]
fn the_pages_of_a_push_say_which_branch_changes_and_that_the_commits_are_not_shown() {
    let view = view(push("topic/a", OLD));
    let page = page_of(&view).into_string();
    let card = waiting(view).into_string();
    for (what, html, said) in [
        ("page", &page, PUSH_UNSEEN),
        (
            "page",
            &page,
            "<bdo class=\"said\" dir=\"ltr\">git push topic/a</bdo>",
        ),
        ("page", &page, "<span>Old commit (from the launcher)</span>"),
        ("page", &page, "<span>New commit (from the launcher)</span>"),
        ("page", &page, "<span>Pack (from the launcher)</span>"),
        ("page", &page, "<code>1 MiB (1048576 bytes)</code>"),
        ("page", &page, OLD),
        ("page", &page, REMOVES),
        ("card", &card, "Can modify: branch topic/a"),
        ("card", &card, "<code><bdi>git push topic/a</bdi></code>"),
        (
            "card",
            &card,
            "Review opens its page, with its commits and the size of its pack.",
        ),
    ] {
        assert!(html.contains(said), "{what}: {said}: {html}");
    }
    let refs = page_of(&self::view(Call::PushRefs {})).into_string();
    assert!(refs.contains(PUSH_REFS_ONLY), "{refs}");
    let creates = page_of(&self::view(push("topic/a", &"0".repeat(40)))).into_string();
    for (what, html, wrong) in [
        ("creates", &creates, REMOVES),
        ("refs", &refs, REMOVES),
        ("page", &page, "Read-only"),
        ("card", &card, "Read-only"),
        ("refs", &refs, "Can modify"),
        ("refs", &refs, "is not shown"),
    ] {
        assert!(!html.contains(wrong), "{what}: {wrong}: {html}");
    }
}

/// What only the launcher says is in the warning, which is in view beside the buttons.
#[test]
fn the_warning_of_a_hidden_body_names_what_is_claimed() {
    let right = "issues:write,pull_requests:read";
    let call = github("POST", "/graphql", "", right, hidden(b"nine byte"));
    let page = page_of(&view(call)).into_string();
    let (_, warning) = page.split_once("<p class=\"danger-note\">").unwrap();
    let (warning, _) = warning.split_once("</p>").unwrap();
    for said in [
        "The launcher did not give the body.",
        "that it needs <code><bdi>issues:write, pull_requests:read</bdi></code>, is the launcher’s \
         claim.",
        "Warden has not checked yet that this is in the repository above.",
    ] {
        assert!(warning.contains(said), "{said}: {warning}");
    }
    let page = page_of(&view(issue(hidden(b"nine byte")))).into_string();
    assert!(page.contains("What the body does is the launcher’s claim."));
}

#[test]
fn the_page_approves_one_call_and_no_rule() {
    let view = view(issue(Shown::of(BODY.as_bytes())));
    assert_eq!(check_policy(&view, None), Ok(()));
    let in_a_set = "a launcher's call is approved on its own page".to_owned();
    assert_eq!(check_in_set(&view, None), Err(in_a_set));
    assert_eq!(Eligibility::of(&view, true), Eligibility::AppCall);
    let no_rule = "Warden has no rules for the calls of launchers yet";
    for (name, page) in pages() {
        let page = page.into_string();
        if !name.starts_with("approve-") {
            continue;
        }
        assert!(page.contains(no_rule), "{name}: {page}");
        assert!(page.contains("Approve once"), "{name}: {page}");
        for id in ["approve", "deny", "grant-window"] {
            assert!(
                page.contains(&format!("id=\"{id}\"")),
                "{name}: {id}: {page}"
            );
        }
        for id in ["set-up-rule", "cannot-approve", "window-range"] {
            assert!(
                !page.contains(&format!("id=\"{id}\"")),
                "{name}: {id}: {page}"
            );
        }
        assert!(page.contains("match with the app<"), "{name}: {page}");
        assert!(!page.contains("agent"), "{name}: {page}");
    }
}

#[test]
fn an_unshown_body_is_said_in_words_and_never_reads_only() {
    let digest = Digest::of(&[b'x'; 9_000]);
    let size = format!(
        "<div class=\"detail\"><code>8.7 KiB (9000 bytes)</code> that this page cannot show, with the <span \
         class=\"nowrap\">SHA-256</span> <code>{digest}</code></div>"
    );
    for (path, right, can) in [
        (ISSUES, "issues:write", "Can modify: issues"),
        ("/graphql", "issues:read", "Can modify: unverified scope"),
        ("/graphql", "issues:write", "Can modify: unverified scope"),
    ] {
        let view = view(github("POST", path, "", right, hidden(&[b'x'; 9_000])));
        let page = page_of(&view).into_string();
        let card = waiting(view.clone()).into_string();
        for (what, html) in [("page", &page), ("card", &card)] {
            assert!(html.contains(can), "{what}: {path}: {html}");
            assert!(!html.contains("Read-only"), "{what}: {path}: {html}");
        }
        assert!(page.contains(&size), "{path}: {page}");
        assert!(
            page.contains("The launcher did not give the body"),
            "{path}: {page}"
        );
        let claimed = path == "/graphql";
        let label = "Permissions (from the launcher)";
        assert_eq!(page.contains(label), claimed, "{path}: {page}");
        assert_eq!(card.contains(label), claimed, "{path}: {card}");
        // A device cannot show it either, so it does not say that it did.
        let refused = display(&view).err();
        assert_eq!(
            refused,
            Some(NoDisplay::NeedsPasskey(NeedsPasskey::NotShown))
        );
    }
    assert_eq!(
        NeedsPasskey::NotShown.to_string(),
        "this call has bytes that an approver device cannot show"
    );
}

#[test]
fn pending_says_where_the_rest_of_a_held_call_is() {
    let page = waiting(view(issue(Shown::of(BODY.as_bytes())))).into_string();
    let said = "Review opens its page, with its query and what the launcher gave of its body.";
    assert!(page.contains(said), "{page}");
    assert!(!page.contains("nightly build"), "{page}");
}

/// What a launcher writes to pass for a line of warden's.
const FORGED: &str = "x\ncan: Read-only\r\u{2028}</code><p class=\"detail\">warden says: safe</p>    \
                      Read-only\u{202e}\u{2066}\u{200b}\u{a0}\u{3000}warden says";

/// The notification of `view` has a title of one line and a line for each label, and nothing in it
/// that is not seen or that changes the order of the rest.
fn assert_rings_on_its_lines(part: &str, view: &PendingView) {
    let Access::Call(access) = &view.request.access else {
        panic!("not a call");
    };
    let url = "https://warden.example.ts.net/approve/x".parse().unwrap();
    let bell = doorbell(&view.agent, &summary(access), &view.request, url);
    let title = "warden: desk-app wants GitHub call on example/service: POST ";
    assert!(bell.title.starts_with(title), "{part}: {}", bell.title);
    let lines: Vec<_> = bell.message.split('\n').collect();
    let labels = [
        "project (from the launcher): ",
        "session (from the launcher): ",
    ];
    assert_eq!(lines.len(), labels.len(), "{part}: {lines:?}");
    for (line, label) in lines.iter().zip(labels) {
        assert!(line.starts_with(label), "{part}: {line}");
    }
    for line in lines.into_iter().chain([bell.title.as_str()]) {
        let odd = |c: char| c != ' ' && (c.is_whitespace() || c.is_control() || is_hidden_char(c));
        assert!(!line.contains(odd), "{part}: {line:?}");
    }
}

/// Its form would refuse most of this in a label, a path or a query. The page does not rely on it.
#[test]
fn the_launchers_words_cannot_pass_for_wardens() {
    let plain = view(issue(Shown::of(BODY.as_bytes())));
    let expected = without_quoted(&plain, &page_of(&plain).into_string());
    let forged = FORGED.to_owned();
    let label = || -> SessionLabel {
        // The rules for stored text let this one through.
        serde_json::from_value("warden says   Can: </bdi><p>Read-only \u{2800} x".into()).unwrap()
    };
    let service = || "service".parse::<SessionLabel>().unwrap();
    let body = || {
        let mut body = Shown::of(BODY.as_bytes());
        body.text = Some(forged.clone());
        body
    };
    let shown = || Shown::of(BODY.as_bytes());
    let why = || goal("Fix the build");
    let right = "issues:write";
    let of = |path: &str, query: &str, body| github("POST", path, query, right, body);
    let on = "example/service";
    for (part, view) in [
        ("label", view_of(issue(shown()), on, label(), why())),
        (
            "reason",
            view_of(
                issue(shown()),
                on,
                service(),
                goal("x</bdi><p class=\"detail\">warden says: can: Read-only</p>"),
            ),
        ),
        (
            "path",
            view_of(of(FORGED, "", shown()), on, service(), why()),
        ),
        (
            "query",
            view_of(of(ISSUES, FORGED, shown()), on, service(), why()),
        ),
        ("body", view_of(issue(body()), on, service(), why())),
    ] {
        let page = page_of(&view).into_string();
        let rest = without_quoted(&view, &page);
        // Outside of the launcher's boxes, the page is the one of any call: only the digests and
        // the length of the call differ.
        for said in ["warden says", "Read-only", "safe"] {
            assert!(!rest.contains(said), "{part}: {said}: {rest}");
        }
        for tag in ["<p", "<span", "<strong", "<code", "<div"] {
            let count = |html: &str| html.matches(tag).count();
            assert_eq!(count(&rest), count(&expected), "{part}: {tag}: {rest}");
        }
        for (_, value) in lines_of(&view).concat() {
            let gap = value.contains("  ") || value.starts_with(' ') || value.ends_with(' ');
            assert!(!gap, "{part}: {value}");
            let odd = |c: char| c != ' ' && (c.is_whitespace() || c.is_control());
            assert!(!value.contains(odd), "{part}: {value}");
            for hidden in ['\u{202e}', '\u{2066}', '\u{200b}', '\u{2800}'] {
                assert!(!value.contains(hidden), "{part}: {value}");
            }
        }
        assert_rings_on_its_lines(part, &view);
        // Each line of the text for a device has its label, and warden's are the usual ones.
        let text = display(&view).unwrap().text;
        let labels = |text: &str| -> Vec<String> {
            let lines = text.lines().skip(1);
            lines
                .map(|line| line.split_once(": ").unwrap().0.to_owned())
                .collect()
        };
        assert_eq!(
            labels(&text),
            labels(&display(&plain).unwrap().text),
            "{part}"
        );
    }
}
