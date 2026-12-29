//! The pages of the requests of git, whose content the owner approves without seeing it.

use warden_broker_proto::launch::call::{Call, Shown};

use super::{page_of, view, waiting};

/// The commit that a branch is at before a push.
pub(super) const OLD: &str = "3f786850e387550fdab836ed7e6dc881de23001b";

/// A push that moves `branch` from the commit `old`.
pub(super) fn push(branch: &str, old: &str) -> Call {
    Call::Push {
        branch: branch.to_owned(),
        old: old.to_owned(),
        new: "89e6c98d92887913cadf06b2adb97f26cde4849b".to_owned(),
        pack: Shown::unshown(&vec![0; 1_048_576]),
    }
}

/// The longest name of a branch.
pub(super) fn long_branch() -> String {
    "topic/long-branch-name-".repeat(6)[..120].to_owned()
}

/// What the page of a fetch says right under its badge, above all that can be out of sight.
pub(super) const FETCH_UNSEEN: &str = " Read-only</strong><div class=\"field target unseen\"><span>What it \
                            asks git for is not shown. Warden checks that it only \
                            reads.</span></div>";

/// Right under their badges, as for a fetch.
pub(super) const PUSH_UNSEEN: &str = " Can modify: branch topic/a</strong><div class=\"field target \
                           unseen\"><span>This is a git push. What its commits contain is not \
                           shown.</span></div>";
pub(super) const PUSH_REFS_ONLY: &str = " Read-only</strong><div class=\"field target unseen\"><span>It only \
                              lists the branches and tags, which GitHub gives for a push only to a \
                              token that may write. The push itself needs its own \
                              approval.</span></div>";

/// Of a push that moves a branch. One that creates it has nothing to remove.
const REMOVES: &str = "It can also remove commits from the branch: Warden does not check that the \
                       new commit follows the old one.";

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
