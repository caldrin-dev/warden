//! Free text read from storage with the rules of earlier versions, and checked
//! with the stricter ones when an agent sends it.

use serde_json::json;

use crate::{CreateRequest, Goal, SessionLabel, is_hidden_char, plain_line};

/// Accepted before line and paragraph separators and blank fillers were refused.
const STORED_ONLY: [char; 6] = [
    '\u{2028}', '\u{2029}', '\u{3164}', '\u{2800}', '\u{034F}', '\u{FE00}',
];

fn request(goal: &str, session: Option<&str>) -> serde_json::Value {
    let mut value = json!({
        "goal": goal,
        "access": {"kind": "commit_signing"},
        "window": "15m",
    });
    if let Some(session) = session {
        value["session"] = json!(session);
    }
    value
}

#[test]
fn a_stored_goal_with_a_separator_or_filler_still_reads() {
    for c in STORED_ONLY {
        let text = format!("tidy{c}tests");
        let goal: Goal = serde_json::from_value(json!(text)).unwrap();
        assert_eq!(goal.as_str(), text);
        assert!(
            Goal::try_from(text.clone()).is_err(),
            "U+{:04X}",
            u32::from(c)
        );
        let stored: CreateRequest = serde_json::from_value(request(&text, None)).unwrap();
        assert!(stored.check_new().is_err(), "U+{:04X}", u32::from(c));
    }
}

#[test]
fn reading_still_refuses_what_earlier_versions_refused() {
    for text in ["a\nb", "a\u{202e}b", "a\u{200b}b", "", &"g".repeat(501)] {
        assert!(
            serde_json::from_value::<Goal>(json!(text)).is_err(),
            "{text:?}"
        );
    }
    // A label already had to be one line.
    for text in ["a\u{2028}b", "a\u{2029}b", "a\u{202e}b"] {
        assert!(
            serde_json::from_value::<SessionLabel>(json!(text)).is_err(),
            "{text:?}"
        );
    }
}

#[test]
fn a_stored_label_with_a_filler_still_reads() {
    let text = "release\u{3164}work";
    let label: SessionLabel = serde_json::from_value(json!(text)).unwrap();
    assert_eq!(label.as_str(), text);
    assert!(SessionLabel::try_from(text.to_owned()).is_err());
    let stored: CreateRequest = serde_json::from_value(request("tidy", Some(text))).unwrap();
    assert!(stored.check_new().is_err());
}

#[test]
fn a_new_request_with_ordinary_text_passes() {
    let sent: CreateRequest =
        serde_json::from_value(request("fix the ⚠️ deploy 🛠️", Some("ops ❤️"))).unwrap();
    assert!(sent.check_new().is_ok());
}

/// The presentation selectors only choose how an emoji is drawn: emoji text holds
/// them, so they are allowed, and the other variation selectors are not.
#[test]
fn emoji_presentation_selectors_are_allowed() {
    for c in ['\u{FE0E}', '\u{FE0F}'] {
        assert!(!is_hidden_char(c), "U+{:04X}", u32::from(c));
        assert!(Goal::try_from(format!("fix \u{26A0}{c} deploy")).is_ok());
        assert!(SessionLabel::try_from(format!("ops \u{2764}{c}")).is_ok());
    }
    for c in ['\u{FE00}', '\u{FE0D}', '\u{E0100}'] {
        assert!(is_hidden_char(c), "U+{:04X}", u32::from(c));
        assert!(Goal::try_from(format!("fix \u{26A0}{c} deploy")).is_err());
    }
}

/// Spaces that do not collapse can lay one value out like several labelled lines,
/// and a tower of combining marks draws over the lines around it.
#[test]
fn a_new_request_refuses_wide_spaces_and_stacked_marks() {
    let spaces = [
        '\u{a0}', '\u{1680}', '\u{2000}', '\u{2003}', '\u{200a}', '\u{202f}', '\u{205f}',
        '\u{3000}',
    ];
    let mut refused: Vec<String> = spaces.iter().map(|c| format!("tidy{c}tests")).collect();
    refused.push(format!("tidy e{}", "\u{301}".repeat(5)));
    // Nonspacing and enclosing marks count together, selectors included.
    refused.push("tidy 1\u{fe0f}\u{20e3}\u{301}\u{301}\u{301}".to_owned());
    for text in refused {
        assert!(Goal::try_from(text.clone()).is_err(), "{text:?}");
        assert!(SessionLabel::try_from(text.clone()).is_err(), "{text:?}");
        let goal: Goal = serde_json::from_value(json!(text)).unwrap();
        assert_eq!(goal.as_str(), text);
        let label: SessionLabel = serde_json::from_value(json!(text)).unwrap();
        assert_eq!(label.as_str(), text);
        for stored in [request(&text, None), request("tidy", Some(&text))] {
            let stored: CreateRequest = serde_json::from_value(stored).unwrap();
            assert!(stored.check_new().is_err(), "{text:?}");
        }
    }
}

#[test]
fn a_new_request_keeps_the_marks_that_writing_needs() {
    for text in [
        format!("e{}", "\u{301}".repeat(4)),
        // Marks on two characters are two runs.
        format!("e{0}e{0}", "\u{301}".repeat(4)),
        // Decomposed Vietnamese, Thai, pointed Hebrew and an emoji keycap.
        "Vie\u{302}\u{323}t \u{e01}\u{e34}\u{e48} \u{5e9}\u{5c1}\u{5b8}\u{591} 1\u{fe0f}\u{20e3}"
            .to_owned(),
    ] {
        assert!(Goal::try_from(text.clone()).is_ok(), "{text:?}");
    }
}

/// A character that draws nothing between two plain spaces keeps them from
/// collapsing, so it would lay text out as a wide space does.
#[test]
fn a_new_request_refuses_what_draws_nothing_between_spaces() {
    let blanks = [
        // The presentation selectors, and marks with nothing to sit on.
        "\u{fe0f}",
        "\u{fe0e}",
        "\u{301}",
        "\u{2d7f}",
        "\u{16fe4}",
        "\u{20e3}",
        // Blank symbols and letters, and code points no character is assigned to.
        "\u{1d159}",
        "\u{fffc}",
        "\u{13441}",
        "\u{13442}",
        "\u{181a}",
        "\u{fb0f}",
        "\u{ffff}",
    ];
    for blank in blanks {
        for text in [
            blank.to_owned(),
            blank.repeat(3),
            format!("{blank}tidy"),
            format!("tidy {blank} {blank} tests"),
        ] {
            assert!(Goal::try_from(text.clone()).is_err(), "{text:?}");
            assert!(SessionLabel::try_from(text.clone()).is_err(), "{text:?}");
            let stored: CreateRequest = serde_json::from_value(request(&text, None)).unwrap();
            assert_eq!(stored.goal.as_str(), text);
            assert!(stored.check_new().is_err(), "{text:?}");
        }
    }
}

/// Whatever the character and wherever it stands, plain text passes the check for
/// new text, and text that passes is already plain.
#[test]
fn a_plain_line_follows_the_rules_for_new_text() {
    // Planes 0, 1 and 14 and the ends of the private-use planes: the rest holds
    // only ideographs, private-use and unassigned code points.
    let mut checked = String::new();
    for c in ('\0'..='\u{1ffff}')
        .chain('\u{e0000}'..='\u{e0fff}')
        .chain(['\u{f0000}', '\u{ffffd}', '\u{100000}', '\u{10fffd}'])
    {
        let text = format!("{c}x{c}{c} {c} {c}{c}{c}{c}{c}{c}y");
        let plain: String = plain_line(&text).collect();
        // Most characters in a row that are left out leave the same line, which needs one look.
        if plain != checked {
            assert!(Goal::try_from(plain.clone()).is_ok(), "{text:?}");
            assert!(plain_line(&plain).eq(plain.chars()), "{text:?}");
            checked.clone_from(&plain);
        }
        if Goal::try_from(text.clone()).is_ok_and(|goal| goal.as_str() == text) {
            assert_eq!(plain, text);
        }
    }
    let plain: String = plain_line("a\u{a0}b\u{200b}c \u{fe0f}\u{3164} \u{26a0}\u{fe0f}").collect();
    assert_eq!(plain, "a bc  \u{26a0}\u{fe0f}");
}

/// Whitespace keeps words apart in text warden makes plain.
#[test]
fn a_plain_line_turns_all_whitespace_into_plain_spaces() {
    for c in ('\0'..=char::MAX).filter(|c| c.is_whitespace()) {
        let plain: String = plain_line(&format!("do not{c}merge")).collect();
        assert_eq!(plain, "do not merge", "U+{:04X}", u32::from(c));
    }
}

/// A private-use character has no drawing of its own, so it may show nothing.
#[test]
fn a_new_request_refuses_private_use_characters() {
    for c in [
        '\u{e000}',
        '\u{f8ff}',
        '\u{f0000}',
        '\u{ffffd}',
        '\u{100000}',
        '\u{10fffd}',
    ] {
        let text = format!("tidy {c} tests");
        let error = Goal::try_from(text.clone()).unwrap_err().to_string();
        assert!(
            error.ends_with(&format!(
                "must not contain private-use characters: U+{:04X} at character 6",
                u32::from(c)
            )),
            "{error}"
        );
        assert!(SessionLabel::try_from(text.clone()).is_err(), "{text:?}");
        assert_eq!(plain_line(&text).collect::<String>(), "tidy  tests");
        let goal: Goal = serde_json::from_value(json!(text)).unwrap();
        assert_eq!(goal.as_str(), text);
    }
}

/// A character newer than this version's Unicode tables is refused for what it
/// is to warden, not as an invisible one.
#[test]
fn an_unassigned_character_has_its_own_reason() {
    let error = Goal::try_from("a\u{378}".to_owned())
        .unwrap_err()
        .to_string();
    assert!(
        error.ends_with(
            "must not contain a character this version of warden does not know: \
             U+0378 at character 2"
        ),
        "{error}"
    );
}

/// A presentation selector says how the character right before it is drawn.
#[test]
fn a_presentation_selector_needs_its_character() {
    for text in ["x\u{fe0f}\u{fe0f}", "x\u{fe0e}\u{fe0f}", "e\u{301}\u{fe0f}"] {
        assert!(Goal::try_from(text.to_owned()).is_err(), "{text:?}");
    }
    for text in ["1\u{fe0f}\u{20e3} deploy", "\u{26a0}\u{fe0f} deploy"] {
        assert!(Goal::try_from(text.to_owned()).is_ok(), "{text:?}");
    }
}

/// An error names the first character to change and where it is, and quotes
/// nothing else of the text.
#[test]
fn an_error_names_the_character_and_its_position() {
    for (text, found) in [
        ("tidy the\u{202f}tests", "U+202F at character 9"),
        ("tidy \u{fe0f}", "U+FE0F at character 6"),
        ("tidy \u{301}", "U+0301 at character 6"),
        (
            "e\u{301}\u{301}\u{301}\u{301}\u{301}",
            "U+0301 at character 6",
        ),
        ("a\u{fffc}", "U+FFFC at character 2"),
        ("a\u{3164}", "U+3164 at character 2"),
        ("a\u{2028}b", "U+2028 at character 2"),
        ("\u{e9}\u{200b}b", "U+200B at character 2"),
        ("a\nb", "U+000A at character 2"),
        ("a\u{1d159}", "U+1D159 at character 2"),
        // The trimmed text is what is stored, and what is counted.
        ("  a\u{a0}b", "U+00A0 at character 2"),
    ] {
        for error in [
            Goal::try_from(text.to_owned()).unwrap_err().to_string(),
            SessionLabel::try_from(text.to_owned())
                .unwrap_err()
                .to_string(),
        ] {
            assert!(error.ends_with(&format!(": {found}")), "{error}");
            assert!(error.is_ascii() && !error.contains("tidy"), "{error}");
        }
    }
    // The rules for stored text say so too.
    let goal = serde_json::from_value::<Goal>(json!("ab\u{200b}"));
    let label = serde_json::from_value::<SessionLabel>(json!("ab\u{2028}c"));
    for (error, found) in [
        (goal.unwrap_err(), "U+200B at character 3"),
        (label.unwrap_err(), "U+2028 at character 3"),
    ] {
        assert!(
            error.to_string().ends_with(&format!(": {found}")),
            "{error}"
        );
    }
}
