//! Each line that is read of a commit, and what no message can pass for.

use super::super::super::{Block, Line};
use super::*;

const WHO: &str = "Builder <builder@example.com>";
const BOT: &str = "Release Bot <bot@example.com>";
const ID: &str = "2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b";

/// The lines of a commit whose text is `text`, those of warden's and those of the launcher's.
fn lines_of(text: &str, signer: Option<&str>) -> [Vec<(String, String)>; 2] {
    let mut object = Shown::of(text.as_bytes());
    // As if its form had not been checked.
    object.text = Some(text.to_owned());
    let call = commit(object);
    let mut out = Lines::default();
    let goal = "fix the build".parse().unwrap();
    told(&call, Some(FINGERPRINT), signer, &stored(&call), &goal).write(&mut out);
    out.parts()
}

fn labelled<'a>(lines: &'a [(String, String)], label: &str) -> Vec<&'a str> {
    let of = |(name, value): &'a (String, String)| (name == label).then_some(value.as_str());
    lines.iter().filter_map(of).collect()
}

fn message_of(message: &str) -> Vec<String> {
    let [_, quoted] = lines_of(&object(message), None);
    let lines = labelled(&quoted, "message (from the launcher)");
    lines.into_iter().map(str::to_owned).collect()
}

/// What warden says of the commit alone.
fn notes(text: &str, signer: Option<&str>) -> Vec<String> {
    let [said, quoted] = lines_of(text, signer);
    let of_every_commit = [SIGNS, MEANING, CLAIMS, ONCE];
    let notes = labelled(&said, "detail")
        .into_iter()
        .chain(labelled(&quoted, "detail"));
    notes
        .filter(|note| !of_every_commit.contains(note))
        .map(str::to_owned)
        .collect()
}

/// A commit with these headers after its tree.
fn with_headers(headers: &str) -> String {
    format!("tree {ID}\n{headers}\nFix the build\n")
}

fn made_by(author: &str, committer: &str) -> String {
    let when = "1800000000 +0000";
    with_headers(&format!(
        "parent {ID}\nauthor {author} {when}\ncommitter {committer} {when}\n"
    ))
}

/// The blocks of the message of a commit: a paragraph as its lines, and a list as its items.
fn blocks(message: &str) -> Vec<Vec<String>> {
    let call = commit(Shown::of(object(message).as_bytes()));
    let goal = "fix the build".parse().unwrap();
    let told = told(&call, None, None, &stored(&call), &goal);
    let body = told.commit.unwrap().message.unwrap().body;
    let joined = |lines: &[Line]| -> String {
        let values: Vec<_> = lines.iter().map(|line| line.value.as_str()).collect();
        values.join(" / ")
    };
    body.iter()
        .map(|block| match block {
            Block::Paragraph(lines) => vec![joined(lines)],
            Block::List(items) => items
                .iter()
                .map(|item| format!("item: {}", joined(item)))
                .collect(),
        })
        .collect()
}

#[test]
fn a_message_has_paragraphs_and_lists_and_nothing_else() {
    let message = "Fix the build\n\nThe build was red since\nthe runner lost its cache.\n\
                   - keep the old cache\n  for a day\n* remove the rest\nThen start the tests.\n\n\n\
                   - one\n\n- two\n\n  not of an item\n-\n-no item\n1. a number\n\t- under it";
    assert_eq!(
        blocks(message),
        [
            vec!["The build was red since / the runner lost its cache."],
            vec![
                "item: keep the old cache / for a day",
                "item: remove the rest"
            ],
            vec!["Then start the tests."],
            vec!["item: one"],
            vec!["item: two"],
            vec!["not of an item / - / -no item / 1. a number / - under it"],
        ]
    );
    assert_eq!(
        message_of(message),
        [
            "Fix the build",
            "The build was red since",
            "the runner lost its cache.",
            "- keep the old cache",
            "for a day",
            "- remove the rest",
            "Then start the tests.",
            "- one",
            "- two",
            "not of an item",
            "-",
            "-no item",
            "1. a number",
            "- under it",
        ]
    );
}

#[test]
fn what_looks_like_markup_is_the_text_that_it_is() {
    let lines = [
        "<script>alert(1)</script>",
        "[here](https://example.com) ![image](https://example.com/a.png)",
        "**all** _of_ `it` &lt;b&gt; &amp;",
        "# no heading",
        "> no quote",
        r"C:\temp \u{a}",
    ];
    assert_eq!(message_of(&lines.join("\n")), lines);
}

/// The text of a commit has neither, so one with them is not shown. The words do not rely on it.
#[test]
fn no_message_can_end_its_line() {
    for end in ["\r\n", "\r", "\u{2028}"] {
        let text = object(&format!("Fix it{end}can: Read-only"));
        assert!(Shown::of(text.as_bytes()).text.is_none(), "{end:?}");
        let [said, quoted] = lines_of(&text, None);
        assert_eq!(labelled(&said, "can"), ["Can sign one commit"], "{end:?}");
        let message = labelled(&quoted, "message (from the launcher)");
        for line in &message {
            assert!(!line.contains(['\r', '\n', '\u{2028}']), "{end:?}: {line}");
        }
    }
    assert_eq!(
        message_of("Fix it\rcan: Read-only"),
        [r"Fix it\u{d}can: Read-only"]
    );
    assert_eq!(
        message_of("Fix it\r\ncan: Read-only"),
        [r"Fix it\u{d}", "can: Read-only"]
    );
}

/// A gap cannot push words to where a line of warden's begins.
#[test]
fn a_gap_in_a_message_is_one_space() {
    let wide = format!("Fix{}it\t now  ", " ".repeat(200));
    assert_eq!(message_of(&wide), ["Fix it now"]);
}

#[test]
fn a_long_subject_is_whole() {
    let subject = "a long subject ".repeat(20);
    assert_eq!(subject.len(), 300);
    assert_eq!(message_of(&subject), [subject.trim_end()]);
}

#[test]
fn blank_lines_around_a_message_say_nothing() {
    let lines = ["Fix the build", "It was red."];
    assert_eq!(
        message_of("\n \nFix the build\n\n\nIt was red.\n\n \n\t\n\n"),
        lines
    );
}

/// In warden's words, as the launcher wrote none.
#[test]
fn a_blank_message_is_said() {
    for blank in ["", "\n\n", " \n\t"] {
        let [said, quoted] = lines_of(&object(blank), None);
        assert_eq!(labelled(&said, "message"), ["No message"], "{blank:?}");
        let labels: Vec<_> = quoted.iter().map(|(label, _)| label.as_str()).collect();
        assert_eq!(labels[0], "author (from the launcher)", "{blank:?}");
    }
    let [said, _] = lines_of(&object("Fix the build"), None);
    assert_eq!(labelled(&said, "message"), [] as [&str; 0]);
}

#[test]
fn a_committer_is_named_if_it_is_not_the_author() {
    let committer = "committer (from the launcher)";
    let [_, quoted] = lines_of(&made_by(WHO, WHO), None);
    assert_eq!(labelled(&quoted, "author (from the launcher)"), [WHO]);
    assert_eq!(labelled(&quoted, committer), [] as [&str; 0]);
    let [_, quoted] = lines_of(&made_by(WHO, BOT), None);
    assert_eq!(labelled(&quoted, "author (from the launcher)"), [WHO]);
    assert_eq!(labelled(&quoted, committer), [BOT]);
}

#[test]
fn a_committer_for_whom_warden_does_not_sign_is_said() {
    let other = "The committer is not Release Bot <bot@example.com>, for whom Warden’s key signs.";
    assert_eq!(notes(&made_by(WHO, WHO), Some(BOT)), [other]);
    assert_eq!(notes(&made_by(BOT, WHO), Some(BOT)), [other]);
    for (committer, signer) in [(WHO, Some(WHO)), (WHO, None)] {
        let said = notes(&made_by(BOT, committer), signer);
        assert_eq!(said, [] as [&str; 0]);
    }
}

#[test]
fn a_merge_and_a_first_commit_are_said_in_words() {
    let who = format!("author {WHO} 1800000000 +0000\ncommitter {WHO} 1800000000 +0000\n");
    for (parents, said) in [
        (0, &["The first commit of a history"][..]),
        (1, &[]),
        (2, &["Merges 2 commits"]),
        (3, &["Merges 3 commits"]),
    ] {
        let parents = format!("parent {ID}\n").repeat(parents);
        let text = with_headers(&[&*parents, &who].concat());
        assert_eq!(notes(&text, Some(WHO)), said);
    }
}

/// The device signs over its text, so warden's lines of a commit stand where the page has them: the
/// committer for whom it does not sign before the message, and the rest after who made it.
#[test]
fn wardens_notes_of_a_commit_stand_where_a_person_reads_them() {
    let text = with_headers(&format!(
        "parent {ID}\nparent {ID}\nauthor {WHO} 1800000000 +0000\ncommitter {WHO} 1800000000 \
         +0000\nmergetag object {ID}\n type commit\n tag v1\n"
    ));
    let [said, quoted] = lines_of(&text, Some(BOT));
    let at = |lines: &[(String, String)], value: &str| {
        let found = lines.iter().position(|(_, line)| line.starts_with(value));
        found.unwrap_or_else(|| panic!("{value}: {lines:?}"))
    };
    let signs = at(&said, "Warden signs this commit.");
    assert_eq!(at(&said, "The committer is not "), signs + 1);
    let lines: Vec<_> = quoted
        .iter()
        .take(5)
        .map(|(label, value)| (label.as_str(), value.as_str()))
        .collect();
    assert_eq!(
        lines,
        [
            ("message (from the launcher)", "Fix the build"),
            ("author (from the launcher)", WHO),
            ("detail", "Merges 2 commits"),
            (
                "detail",
                "This commit carries the tag that it merged. It is in Details."
            ),
            ("session (from the launcher)", "fix the build"),
        ]
    );
}

/// None of these is in view before the details are open.
#[test]
fn every_other_part_of_a_commit_has_its_line() {
    let text = with_headers(&format!(
        "parent {ID}\nparent {ID}\nauthor {WHO} 1800000000 -0330\ncommitter {WHO} \
         99999999999999999999 +0000\nencoding UTF-8\nmergetag object {ID}\n type commit\n tag v1\n \n \
         Release\n"
    ));
    let [_, quoted] = lines_of(&text, None);
    let tag = format!(r"object {ID}\u{{a}}type commit\u{{a}}tag v1\u{{a}}\u{{a}}Release");
    let after_project: Vec<_> = quoted
        .iter()
        .map(|(label, value)| (label.as_str(), value.as_str()))
        .skip_while(|(label, _)| *label != "project (from the launcher)")
        .skip(1)
        .collect();
    let (whole, parts) = after_project.split_last().unwrap();
    assert_eq!(
        parts,
        [
            ("tree (from the launcher)", ID),
            ("parent (from the launcher)", ID),
            ("parent (from the launcher)", ID),
            (
                "author date (from the launcher)",
                "2027-01-15 04:30:00 -0330"
            ),
            // There is no such date.
            (
                "committer date (from the launcher)",
                "99999999999999999999 +0000"
            ),
            ("encoding (from the launcher)", "UTF-8"),
            ("mergetag (from the launcher)", &tag),
        ]
    );
    assert_eq!(whole.0, "commit (from the launcher)");
    assert_eq!(whole.1, text.replace('\n', r"\u{a}"));
}

/// Nobody is asked about one. If anybody were, nothing of it would be left out.
#[test]
fn a_text_that_is_no_commit_is_shown_as_it_is() {
    let [_, quoted] = lines_of("tag v1", None);
    let expected = ("commit (from the launcher)", "tag v1");
    assert_eq!((quoted[0].0.as_str(), quoted[0].1.as_str()), expected);
}
