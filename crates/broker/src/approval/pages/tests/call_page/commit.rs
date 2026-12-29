//! The page of a signature on a commit, and when an approver device cannot show one.

use maud::Html;
use warden_broker_proto::launch::call::{Call, Shown};

use super::{escaped, lines_of, page_of, view, waiting, without_quoted};
use crate::approver::display::{NeedsPasskey, NoDisplay, display};

/// The key that signs these commits, as the page names it.
pub(super) const FINGERPRINT: &str = "SHA256:example/of+a+fingerprint";

/// What a page says right under its badge, before anything that can be out of sight.
pub(super) const SIGNS: &str = "<span>Warden signs this commit. It does not check what the commit \
                                changes, and the signature is valid in any \
                                repository.</span></div>";

/// A commit object with `message` that follows `parents`, as git writes it.
fn follows(parents: &[&str], message: &str) -> String {
    let tree = "1a".repeat(20);
    let parents: Vec<_> = parents.iter().map(|id| format!("parent {id}\n")).collect();
    let parents = parents.concat();
    let who = "Builder <builder@example.com> 1800000000 +0000";
    format!("tree {tree}\n{parents}author {who}\ncommitter {who}\n\n{message}\n")
}

fn object(message: &str) -> String {
    follows(&[&"2b".repeat(20)], message)
}

fn commit(message: &str) -> Call {
    Call::Commit {
        object: Shown::of(object(message).as_bytes()),
    }
}

/// One whose message is not in UTF-8, so that the launcher can give only its size and its hash.
fn unshown() -> Call {
    let mut bytes = object("Fix the build").into_bytes();
    bytes.extend_from_slice(b"caf\xe9\n");
    Call::Commit {
        object: Shown::of(&bytes),
    }
}

/// One whose message has many lines and paragraphs.
fn long() -> Call {
    let paragraph = "The build was red since the runner lost its cache.\n\
                     Restore the cache first, and only then start the tests.\n\
                     - keep the old cache for a day\n\
                     - remove what no branch uses\n\n";
    commit(&["Fix the build\n\n", &paragraph.repeat(30)].concat())
}

fn merge() -> Call {
    let parents = [&*"2b".repeat(20), &"3c".repeat(20)];
    Call::Commit {
        object: Shown::of(follows(&parents, "Merge branch 'topic/cache'").as_bytes()),
    }
}

/// The commits that an approver device can show.
pub(super) fn calls() -> [Call; 4] {
    [
        commit("Fix the build"),
        commit("Fix <b>the</b> build"),
        long(),
        merge(),
    ]
}

pub(super) fn pages() -> Vec<(&'static str, Html)> {
    let of = |call| page_of(&view(call));
    vec![
        ("approve-app-call-commit", of(commit("Fix the build"))),
        ("approve-app-call-commit-long", of(long())),
        ("approve-app-call-commit-merge", of(merge())),
        ("approve-app-call-commit-unshown", of(unshown())),
        (
            "pending-app-call-commit-held",
            waiting(view(commit("Fix the build"))),
        ),
        ("pending-app-call-commit-unshown", waiting(view(unshown()))),
    ]
}

#[test]
fn pending_says_where_the_rest_of_a_held_commit_is() {
    let card = waiting(view(commit("canary-message"))).into_string();
    for said in [
        "Review opens its page, with what the launcher gave of the commit.",
        "Can sign one commit",
        "commit signature",
        "<span>One signature</span>",
    ] {
        assert!(card.contains(said), "{said}: {card}");
    }
    assert!(!card.contains("canary-message"), "{card}");
}

/// The badge, what is not checked, and then the commit itself. The key is warden's own word, after
/// all that the launcher wrote.
#[test]
fn the_page_of_a_signature_begins_with_the_commit() {
    for call in calls() {
        let page = page_of(&view(call)).into_string();
        let mut rest = page.as_str();
        for part in [
            "desk-app",
            "Can sign one commit</strong>",
            SIGNS,
            "<span>Commit (from the launcher)</span><code class=\"request-bytes\">",
            "author Builder",
            "<span>Session (from the launcher)</span>",
            "<span>Project (from the launcher)</span>",
            "<strong>Access</strong><code><bdi>commit signature</bdi></code>\
             <strong>Signing key</strong><code><bdi>SHA256:example/of+a+fingerprint</bdi></code>",
            "Approves<strong>One signature</strong>",
        ] {
            let Some((_, after)) = rest.split_once(part) else {
                panic!("{part} is not next: {rest}");
            };
            rest = after;
        }
        for never in ["Read-only", "One call", "Address", "is sent"] {
            assert!(!page.contains(never), "{never}: {page}");
        }
    }
}

/// A device signs that it showed all of a commit.
#[test]
fn a_commit_that_a_device_cannot_show_whole_needs_the_passkey() {
    let needs = |why| Some(NoDisplay::NeedsPasskey(why));
    for (what, call, refused) in [
        ("shown", commit("Fix the build"), None),
        ("hidden", unshown(), needs(NeedsPasskey::NotShown)),
    ] {
        let view = view(call);
        assert_eq!(display(&view).err(), refused, "{what}");
        let page = page_of(&view).into_string();
        let [said, _] = lines_of(&view);
        for (_, value) in &said {
            assert!(page.contains(&escaped(value)), "{value}: {page}");
        }
        without_quoted(&view, &page);
    }
    let page = page_of(&view(unshown())).into_string();
    assert!(page.contains("its author and its message are not shown."));
}
