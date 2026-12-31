//! The pages of a call whose command stopped waiting, and of the pass that its approval becomes.

use maud::Html;
use warden_broker_proto::launch::call::Shown;
use warden_broker_proto::{Access, Id};

use super::super::operation_fixtures;
use super::{
    LinkHosts, MUTATION, NOW, OLD, PendingView, commit, github, id, issue, longest, page_of, push,
    rule, service, ssh, view, waiting,
};
use crate::approval::pages::history;
use crate::requests::history::{ApprovedBy, Details};
use crate::requests::passes::{Carried, PassUse};
use crate::requests::{ActiveOperations, HistoryEntry, OpenPass};

/// `view`, once its command left.
fn left(view: PendingView) -> PendingView {
    PendingView {
        is_left: true,
        ..view
    }
}

fn restart() -> PendingView {
    view(ssh::ssh("systemctl restart app", Shown::of(b"")))
}

fn incident() -> PendingView {
    let [_, modifies, _] = service::calls();
    view(modifies)
}

fn signed() -> PendingView {
    let [signed, ..] = commit::calls();
    view(signed)
}

/// Access with the pass of `answered`, which covers something if it `stands`.
fn access(answered: PendingView, stands: bool) -> Html {
    let Access::Call(access) = answered.request.access else {
        unreachable!()
    };
    let calls = ActiveOperations {
        passes: vec![OpenPass {
            request: id(2),
            agent: answered.agent,
            fingerprint: answered.fingerprint,
            goal: answered.request.goal,
            access,
            ends_at: NOW + 420,
            stands,
        }],
        ..ActiveOperations::default()
    };
    operation_fixtures::access(&calls, 3, NOW)
}

/// An approved request in History, which `carried` an answer.
fn past(id: Id, carried: Carried) -> HistoryEntry {
    let asked = restart();
    HistoryEntry {
        id,
        agent: asked.agent,
        fingerprint: asked.fingerprint,
        request: asked.request,
        status: "approved".to_owned(),
        created_at: NOW - 600,
        granted_secs: None,
        details: Details {
            approved_by: Some(ApprovedBy::Passkey),
            carried,
            ..Details::default()
        },
    }
}

/// The call that used an answer, that answer, and others that nothing used.
fn links() -> Html {
    let answer = |pass| Carried {
        is_left: true,
        pass: Some(pass),
        answered: None,
    };
    let entries = [
        past(
            id(41),
            Carried {
                answered: Some(id(42)),
                ..Carried::default()
            },
        ),
        past(id(42), answer(PassUse::By(id(41)))),
        past(id(43), answer(PassUse::Open { until: NOW + 420 })),
        past(id(44), answer(PassUse::Unused)),
    ];
    history(&entries, &LinkHosts::default())
}

pub(in crate::approval::pages::tests) fn pages() -> Vec<(&'static str, Html)> {
    let unshown = || left(view(service::unshown()));
    vec![
        ("approve-app-call-left-ssh", page_of(&left(restart()))),
        // Two lines on the smallest phone.
        (
            "approve-app-call-left-ssh-input",
            page_of(&left(view(ssh::with_input()))),
        ),
        ("approve-app-call-left-commit", page_of(&left(signed()))),
        ("approve-app-call-left-service", page_of(&left(incident()))),
        (
            "approve-app-call-left-push",
            page_of(&left(view(push("topic/a", OLD)))),
        ),
        ("approve-app-call-left-unshown", page_of(&unshown())),
        (
            "approve-app-call-left-graphql-unshown",
            page_of(&left(view(github(
                "POST",
                "/graphql",
                "",
                "issues:write",
                Shown::unshown(&[b'x'; 9_000]),
            )))),
        ),
        (
            "approve-app-call-left-ssh-unshown",
            page_of(&left(view(ssh::ssh(
                "systemctl restart app",
                Shown::unshown(&[b'x'; 9_000]),
            )))),
        ),
        (
            "approve-app-call-left-commit-unshown",
            page_of(&left(view(commit::unshown()))),
        ),
        ("approve-app-call-left-long", page_of(&left(longest()))),
        (
            "automatic-call-ssh-left",
            rule::review_of(&left(restart()), &rule::plan(&restart(), "session")),
        ),
        ("automatic-call-push-left", {
            let push = view(push("topic/a", OLD));
            rule::review_of(&left(push.clone()), &rule::plan(&push, "session"))
        }),
        (
            "automatic-call-commit-left",
            rule::review_of(&left(signed()), &rule::plan(&signed(), "session")),
        ),
        ("pending-app-call-left", waiting(left(restart()))),
        ("pending-app-call-left-unshown", waiting(unshown())),
        ("grants-app-call-pass", access(restart(), true)),
        ("grants-app-call-pass-long", access(longest(), true)),
        ("grants-app-call-pass-void", access(incident(), false)),
        ("history-app-call-left", links()),
    ]
}

/// Each kind of call has its own words for what an approval lets through, on every page alike.
#[test]
fn every_page_says_what_an_approval_of_a_left_call_lets_through() {
    for (call, lets, does, done) in [
        (
            view(push("topic/a", OLD)),
            "the same call through",
            "the same call goes through",
            "the call is sent",
        ),
        (
            incident(),
            "the same call through",
            "the same call goes through",
            "the call is sent",
        ),
        (
            restart(),
            "the same command run",
            "the same command runs",
            "the command runs",
        ),
        (
            signed(),
            "the same commit be signed",
            "the same commit is signed",
            "the commit is signed",
        ),
    ] {
        // No button is named: that of Pending is Review.
        let answers = format!(
            "<span>Approving once lets {lets} one time if this session tries again within 10 \
             minutes.</span>"
        );
        let refused = "If you deny or ignore this, the next try asks you again, unless an approval on Access or a saved rule covers it.";
        let later = format!(
            "If the command that asked stops waiting before {done}, your approval counts for 10 \
             minutes: {does} one time if this session tries again."
        );
        let before = page_of(&call).into_string();
        assert!(before.contains(&later) && !before.contains(&answers));
        assert!(!before.contains(refused), "{before}");
        let call = left(call);
        let after = page_of(&call).into_string();
        assert!(after.contains(&answers) && !after.contains(&later));
        for page in [after, waiting(call.clone()).into_string()] {
            assert!(page.contains(&answers), "{page}");
            let (_, details) = page.split_once("<details").unwrap();
            assert_eq!(details.matches(refused).count(), 1, "{page}");
            assert_eq!(page.matches(refused).count(), 1, "{page}");
        }
        let on_access = format!("If this session tries again, {does} one time without asking you.");
        let access = access(call, true).into_string();
        assert!(access.contains(&on_access), "{access}");
    }
}

/// What cannot be done is left out, and the page says why. The call that waits has the button, as its
/// approval is for that call.
#[test]
fn a_left_call_with_a_part_not_shown_has_nothing_to_approve_once() {
    let waits = page_of(&view(service::unshown())).into_string();
    assert!(waits.contains("id=\"approve\""), "{waits}");
    let gone = left(view(service::unshown()));
    let page = page_of(&gone).into_string();
    let why = "There is nothing to approve once now: a part of this is not shown.";
    assert_eq!(page.matches(why).count(), 1, "{page}");
    assert!(page.contains("id=\"deny\""), "{page}");
    for wrong in ["id=\"approve\"", "Approve once", "with passkey"] {
        assert!(!page.contains(wrong), "{wrong}: {page}");
    }
    let list = waiting(gone).into_string();
    assert_eq!(list.matches(why).count(), 1, "{list}");
    assert!(!list.contains("Approve once"), "{list}");
}

/// Each kind of call that can have a part which is not shown, by the start of its name.
fn each_unshown() -> [(&'static str, PendingView); 5] {
    let hidden = || Shown::unshown(&[b'x'; 9_000]);
    [
        ("a call to GitHub", issue(hidden())),
        (
            "a GraphQL call",
            github("POST", "/graphql", "", "issues:write", hidden()),
        ),
        ("a call to a service", service::unshown()),
        ("a command", ssh::ssh("systemctl restart app", hidden())),
        ("a commit", commit::unshown()),
    ]
    .map(|(name, call)| (name, view(call)))
}

/// Nothing has this call sent, so no sentence says what warden does then. While its command waits, the
/// page has each of them.
#[test]
fn a_left_call_with_a_part_not_shown_does_not_say_that_it_is_sent() {
    let promises = [
        "Approves<",
        "Allow ",
        "Warden sends",
        "Warden connects",
        "Warden signs this commit",
        "signs it once",
        "is sent",
        "command runs, Warden",
        "Before Warden signs it",
        "was signed with",
        "Warden checks",
    ];
    let mut said = [false; 11];
    for (name, view) in each_unshown() {
        let waits = page_of(&view).into_string();
        for (said, promise) in said.iter_mut().zip(promises) {
            *said |= waits.contains(promise);
        }
        let page = page_of(&left(view)).into_string();
        for promise in promises {
            assert!(!page.contains(promise), "{name}: {promise}: {page}");
        }
        let title =
            "<h1><span class=\"prompt\">Request for </span><em><bdi>desk-app</bdi></em> to ";
        assert!(page.contains(title), "{name}: {page}");
        assert!(!page.contains("<span class=\"prompt\">?"), "{name}: {page}");
        // What is still so of it stays.
        assert!(page.contains("The launcher "), "{name}: {page}");
        assert!(page.contains("class=\"danger-note\""), "{name}: {page}");
        assert!(page.contains("SHA-256"), "{name}: {page}");
    }
    assert_eq!(said, [true; 11], "a page of a call that waits says each");
}

/// The rule covers what comes next, and nothing approves the call that it was made of.
#[test]
fn the_review_of_a_rule_for_a_left_call_approves_no_call() {
    let review = |view| rule::review_of(&view, &rule::plan(&restart(), "session")).into_string();
    let approves = "Approves<strong>One command</strong>";
    assert!(review(restart()).contains(approves));
    let gone = review(left(restart()));
    assert!(!gone.contains("Approves<"), "{gone}");
}

/// Each thing that the review of a rule says of a call that waits, as of that one call, and what it
/// says in its place once the command left.
const OF_ONE_AND_OF_LATER: [(&str, &str); 14] = [
    (
        "Warden connects once",
        "Warden connects only to this address",
    ),
    (
        "Warden sends the call once",
        "Warden sends a call only to this address",
    ),
    (
        "Warden sends the push once, and only if the branch is still",
        "Warden sends a push only if",
    ),
    (
        "Warden sends the push once, and only if the branch does not",
        "Warden sends a push that creates a branch only if",
    ),
    ("signs it once", "Warden checks that each is one commit"),
    (
        "Warden signs this commit",
        "Warden does not check what a commit changes, and a signature is valid in any repository.",
    ),
    (
        "this commit was signed",
        "A signature says that its commit was signed",
    ),
    (
        "Before it is sent, Warden checks",
        "Before Warden sends a push, it checks",
    ),
    (
        "Warden checks that it only reads",
        "Warden checks that each only reads",
    ),
    ("before it is sent", "Before Warden sends such a request"),
    ("for this request alone", "for one request alone"),
    ("before the call is sent", "before it sends such a call"),
    ("This runs a command", "This asked to run a command"),
    ("What this request asks git", "What such a request asks git"),
];

/// It says what warden does with the calls that the rule covers, and nothing of this one, which is
/// not sent, its details included.
#[test]
fn the_review_of_a_rule_for_a_left_call_does_not_say_that_it_is_sent_once() {
    let mut said = [false; OF_ONE_AND_OF_LATER.len()];
    let mutation = github(
        "POST",
        "/graphql",
        "",
        "issues:write",
        Shown::of(MUTATION.as_bytes()),
    );
    // A commit ID of zeros is how git names no commit: the push creates its branch.
    let creates = push("topic/b", &"0".repeat(40));
    let others = [("graphql", mutation), ("push-new-branch", creates)];
    for (name, call) in rule::calls().into_iter().chain(others) {
        let review =
            |view: PendingView| rule::review_of(&view, &rule::plan(&view, "session")).into_string();
        let waits = review(view(call.clone()));
        let gone = review(left(view(call)));
        for ((once, later), said) in OF_ONE_AND_OF_LATER.into_iter().zip(&mut said) {
            let has_once = waits.contains(once);
            *said |= has_once;
            assert!(!gone.contains(once), "{name}: {once}: {gone}");
            assert!(!waits.contains(later), "{name}: {later}: {waits}");
            assert_eq!(gone.contains(later), has_once, "{name}: {later}: {gone}");
        }
    }
    assert_eq!(
        said,
        [true; OF_ONE_AND_OF_LATER.len()],
        "a review for a call that waits says each"
    );
}

/// What only the launcher says stays said to be unchecked, on a page that can only deny.
#[test]
fn a_left_graphql_call_with_a_body_not_shown_keeps_its_caution() {
    let call = github(
        "POST",
        "/graphql",
        "",
        "issues:write",
        Shown::unshown(b"nine byte"),
    );
    let page = page_of(&left(view(call))).into_string();
    let (_, warning) = page.split_once("<p class=\"danger-note\">").unwrap();
    let (warning, _) = warning.split_once("</p>").unwrap();
    let caution = "Warden has not checked yet that this is in the repository above.";
    assert!(warning.contains(caution), "{warning}");
    assert!(!warning.contains("before the call is sent"), "{warning}");
}

/// The button of a pass looks like the others that end something on Access.
#[test]
fn a_pass_is_ended_with_the_button_of_every_card() {
    let page = access(restart(), true).into_string();
    let button = "<button class=\"revoke\" type=\"button\" data-remove-rule=";
    assert_eq!(page.matches(button).count(), 1, "{page}");
}

/// A link that stands on its own is as high as a finger needs.
#[test]
fn the_link_to_the_earlier_answer_is_a_text_link() {
    let page = links().into_string();
    let link = format!(
        "<a class=\"text-link\" href=\"/history?request={}\">",
        id(42)
    );
    assert_eq!(page.matches(&link).count(), 1, "{page}");
}

/// The passkey is bound to what the page said, so to whether the command still waited.
#[test]
fn a_left_call_has_another_digest() {
    let waits = restart();
    let gone = left(waits.clone());
    assert_ne!(waits.destination_digest(), gone.destination_digest());
    assert_eq!(waits.digest_before_leaving(), None);

    assert_eq!(
        gone.digest_before_leaving(),
        Some(waits.destination_digest())
    );
}
