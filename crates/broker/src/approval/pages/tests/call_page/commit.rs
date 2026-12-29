//! The page of a signature on a commit, and when an approver device cannot show one.

use maud::Html;
use warden_broker_proto::launch::call::{Call, Shown};

use super::{escaped, heading, lines_of, page_of, view, waiting, without_quoted};
use crate::approver::display::{NeedsPasskey, NoDisplay, display};

/// The key that signs these commits, as the page names it.
pub(super) const FINGERPRINT: &str = "SHA256:example/of+a+fingerprint";

/// For whom it signs.
pub(super) const SIGNER: &str = "Builder <builder@example.com>";

const OTHER: &str = "Contributor <contributor@example.com>";

/// The label of each line of a message.
pub(super) const MESSAGE: &str = "message (from the launcher)";

/// What a page says right under its badge, before anything that can be out of sight.
pub(super) const SIGNS: &str = "<span>Warden signs this commit. It does not check what the commit \
                                changes, and the signature is valid in any \
                                repository.</span></div>";

/// A commit object with `message` that follows `parents`, by its author and its committer, as git
/// writes it.
fn written(parents: &[&str], [author, committer]: [&str; 2], message: &str) -> String {
    let tree = "1a".repeat(20);
    let parents: Vec<_> = parents.iter().map(|id| format!("parent {id}\n")).collect();
    let parents = parents.concat();
    let when = "1800000000 +0000";
    format!(
        "tree {tree}\n{parents}author {author} {when}\ncommitter {committer} {when}\n\n{message}\n"
    )
}

fn shown(object: &str) -> Call {
    Call::Commit {
        object: Shown::of(object.as_bytes()),
    }
}

fn made_by(who: [&str; 2], message: &str) -> Call {
    shown(&written(&[&"2b".repeat(20)], who, message))
}

fn commit(message: &str) -> Call {
    made_by([SIGNER; 2], message)
}

/// One whose message is not in UTF-8, so that the launcher can give only its size and its hash.
pub(super) fn unshown() -> Call {
    let object = written(&[&"2b".repeat(20)], [SIGNER; 2], "Fix the build");
    let mut bytes = object.into_bytes();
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

/// One whose message has two paragraphs and a list.
fn list() -> Call {
    commit(
        "Restore the cache before the tests start\n\n\
         The build was red since the runner lost its cache.\n\n\
         The tests now wait until the cache is there. If there is none, they start without it:\n\n\
         - keep the old cache for a day\n\
         - remove what no branch uses\n\
         - say in the log which cache was used",
    )
}

fn merge() -> Call {
    let parents = [&*"2b".repeat(20), &"3c".repeat(20)];
    shown(&written(
        &parents,
        [SIGNER; 2],
        "Merge branch 'topic/cache'",
    ))
}

/// A merge of a tag, which git writes into the commit.
fn merged_tag() -> Call {
    let [first, second] = ["2b".repeat(20), "3c".repeat(20)];
    let object = written(&[&first, &second], [SIGNER; 2], "Merge the tag v1").replacen(
        "\n\n",
        &format!("\nmergetag object {second}\n type commit\n tag v1\n \n Release\n\n"),
        1,
    );
    shown(&object)
}

/// The commits that an approver device can show.
pub(super) fn calls() -> [Call; 9] {
    [
        merged_tag(),
        commit("Fix the build"),
        commit("Fix <b>the</b> build"),
        long(),
        list(),
        merge(),
        made_by([OTHER, SIGNER], "Fix the build"),
        made_by([OTHER; 2], "Fix the build"),
        commit(""),
    ]
}

pub(super) fn pages() -> Vec<(&'static str, Html)> {
    let of = |call| page_of(&view(call));
    vec![
        ("approve-app-call-commit", of(commit("Fix the build"))),
        ("approve-app-call-commit-long", of(long())),
        ("approve-app-call-commit-list", of(list())),
        ("approve-app-call-commit-merge", of(merge())),
        ("approve-app-call-commit-mergetag", of(merged_tag())),
        (
            "approve-app-call-commit-committer",
            of(made_by([OTHER, SIGNER], "Fix the build")),
        ),
        (
            "approve-app-call-commit-signer",
            of(made_by([OTHER; 2], "Fix the build")),
        ),
        ("approve-app-call-commit-empty", of(commit(""))),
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

/// What `page` shows before its details are open, and what is in them.
fn first_view_and_details(page: &str) -> (&str, &str) {
    let opens = "<details class=\"disclosure\"><summary>Details</summary>";
    let (first, rest) = page.split_once(opens).unwrap();
    let (details, _) = rest.split_once("</details>").unwrap();
    assert!(!page.contains("Technical details"), "{page}");
    (first, details)
}

#[track_caller]
fn assert_in_order(page: &str, parts: &[&str]) {
    let mut rest = page;
    for part in parts {
        let Some((_, after)) = rest.split_once(part) else {
            panic!("{part} is not next: {rest}");
        };
        rest = after;
    }
}

/// The badge, what is not checked, and then the commit to read. All that no person decides by is in
/// the details.
#[test]
fn the_page_of_a_signature_begins_with_what_a_person_reads() {
    for call in calls() {
        let page = page_of(&view(call)).into_string();
        let (first, details) = first_view_and_details(&page);
        assert_in_order(
            first,
            &[
                "desk-app",
                "Can sign one commit</strong>",
                SIGNS,
                "<span>Message",
                "<span>Author (from the launcher)</span>",
                "<span>Session (from the launcher)</span>",
                "<span>Project (from the launcher)</span>",
                "Approves<strong>One signature</strong>",
            ],
        );
        assert_in_order(
            details,
            &[
                "<strong>Access</strong><code><bdi>commit signature</bdi></code>\
                 <strong>Signing key</strong><code><bdi>SHA256:example/of+a+fingerprint</bdi></code>",
                "The signature says that this commit was signed with Warden’s key",
                "<span>Tree (from the launcher)</span>",
                "<span>Author date (from the launcher)</span>",
                "<span>Commit (from the launcher)</span><code class=\"request-bytes\">",
                "<span>Digest</span>",
            ],
        );
        for never in ["Read-only", "One call", "Address", "is sent"] {
            assert!(!page.contains(never), "{never}: {page}");
        }
        for hidden in ["1a1a1a1a", "2b2b2b2b", FINGERPRINT, r"\u{a}", "1800000000"] {
            assert!(!first.contains(hidden), "{hidden}: {first}");
        }
    }
}

/// Warden's own lines of a commit stand where a person looks: a committer for whom it does not sign
/// right under the badge's line, and the rest after who made it.
#[test]
fn wardens_notes_of_a_commit_are_in_the_first_view() {
    let not_signer = format!(
        "<p class=\"warning not-signer\">The committer is not {}, for whom Warden’s key signs.</p>",
        escaped(SIGNER)
    );
    let signer_page = page_of(&view(made_by([OTHER; 2], "Fix the build"))).into_string();
    let (first, _) = first_view_and_details(&signer_page);
    assert_in_order(
        first,
        &[
            &[SIGNS, &not_signer].concat(),
            "There is more of this commit below.",
            "<span>Message (from the launcher)</span>",
            "<span>Session (from the launcher)</span>",
        ],
    );

    let page = page_of(&view(merged_tag())).into_string();
    let (first, _) = first_view_and_details(&page);
    assert_in_order(
        first,
        &[
            "<span>Author (from the launcher)</span>",
            "<span>Merges 2 commits</span>",
            "<span>This commit carries the tag that it merged. It is in Details.</span>",
            "<span>Session (from the launcher)</span>",
        ],
    );
    assert!(!page.contains("not-signer"), "{page}");
}

/// The form is the page's, and nothing of the text is one.
#[test]
fn a_message_is_set_as_paragraphs_and_a_list() {
    let read = |line: &str| format!("<bdo class=\"said\" dir=\"ltr\">{line}</bdo>");
    let page = page_of(&view(list())).into_string();
    let wait =
        "The tests now wait until the cache is there. If there is none, they start without it:";
    let set = [
        "<span>Message (from the launcher)</span><div class=\"message\"><p class=\"subject\">",
        &read("Restore the cache before the tests start"),
        "</p><p>",
        &read("The build was red since the runner lost its cache."),
        "</p><p>",
        &read(wait),
        "</p><ul><li>",
        &read("keep the old cache for a day"),
        "</li><li>",
        &read("remove what no branch uses"),
        "</li><li>",
        &read("say in the log which cache was used"),
        "</li></ul></div>",
    ];
    assert!(page.contains(&set.concat()), "{page}");

    let markup = "<script>x</script>\n\n[a](https://example.com) **b** &amp;\n- <img src=x>";
    let page = page_of(&view(commit(markup))).into_string();
    for line in [
        "&lt;script&gt;x&lt;/script&gt;",
        "[a](https://example.com) **b** &amp;amp;",
        "&lt;img src=x&gt;",
    ] {
        assert!(page.contains(&read(line)), "{line}: {page}");
    }
    let plain = page_of(&view(commit("a\n\nb\n- c"))).into_string();
    for tag in ["<script", "<a ", "<img", "<b>"] {
        let count = |page: &str| page.matches(tag).count();
        assert_eq!(count(&page), count(&plain), "{tag}: {page}");
    }
}

/// The device signs over its text, so its lines of a commit, warden's notes too, come in the order
/// of the page. What every commit has in the page's details is left aside.
#[test]
fn the_page_and_an_approver_device_have_a_commit_in_one_order() {
    let of_details = [
        "The signature says",
        "The author, the committer",
        "Warden checks that this is",
    ];
    for call in calls() {
        let view = view(call);
        let [said, quoted] = lines_of(&view);
        let page = page_of(&view).into_string();
        let mut rest = page.as_str();
        let mut above = String::new();
        let read = said
            .into_iter()
            .chain(quoted)
            .skip_while(|(_, value)| !value.starts_with("Warden signs this commit."))
            .filter(|(label, value)| match label.as_str() {
                "detail" => !of_details.iter().any(|start| value.starts_with(start)),
                "message" => true,
                label => label.ends_with(" (from the launcher)"),
            });
        for (label, value) in read {
            if label != "detail" && (label != above || label.starts_with("parent")) {
                let part = heading(&label);
                let (_, after) = rest
                    .split_once(&part)
                    .unwrap_or_else(|| panic!("{part} is not next: {rest}"));
                rest = after;
            }
            // The page draws the start of an item.
            let item = value.strip_prefix("- ").filter(|_| label == MESSAGE);
            let value = format!(">{}<", escaped(item.unwrap_or(&value)));
            let (_, after) = rest
                .split_once(&value)
                .unwrap_or_else(|| panic!("{value} is not next: {rest}"));
            rest = after;
            above = label;
        }
    }
}

/// A device signs that it showed all of a commit.
#[test]
fn a_commit_that_a_device_cannot_show_whole_needs_the_passkey() {
    let needs = |why| Some(NoDisplay::NeedsPasskey(why));
    // It has the message twice: to read, and in all of the commit.
    let too_long = commit(&["Fix the build\n\n", &"a word ".repeat(1_100)].concat());
    for (what, call, refused) in [
        ("shown", commit("Fix the build"), None),
        ("hidden", unshown(), needs(NeedsPasskey::NotShown)),
        ("too long", too_long, needs(NeedsPasskey::TooLong)),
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
