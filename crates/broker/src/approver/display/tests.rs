//! The form of the lines. What they say of each kind of request is tested beside the fixtures of
//! the pages, in `approval::pages::tests::approver_display`.

use serde_json::json;
use warden_broker_proto::approver::DecidedWindow;
use warden_broker_proto::{AgentName, fingerprint};

use super::{Lines, asked_for, windows};
use crate::requests::{Destination, PendingView};

/// The window of its request has no meaning, so there is none to choose.
#[test]
fn a_call_of_a_trusted_app_is_approved_once() {
    let digest = "a".repeat(64);
    let id = |n: u8| format!("{n:032x}");
    let request = json!({"goal": "file the bug", "window": "1d", "access": {
        "kind": "call", "app": id(1), "project": id(2), "project_label": "service",
        "repository": "example/service", "session": id(3), "generation": id(4),
        "digest": digest,
        "action": {"kind": "github", "method": "POST",
                   "path": "/repos/example/service/issues", "right": "issues:write"},
    }});
    let request = serde_json::from_value(request).unwrap();
    let agent: AgentName = "desk-app".parse().unwrap();
    let view = PendingView {
        is_left: false,
        id: id(5).parse().unwrap(),
        fingerprint: fingerprint(&agent, &request),
        agent,
        request,
        destination: Destination::Operation(digest.parse().unwrap()),
        expires_at: 0,
        release: None,
        github: None,
        api: None,
        operation: None,
    };
    assert_eq!(windows(&view), [DecidedWindow::None]);
    assert_eq!(asked_for(&view), "One call");
}

/// Whoever reads the text line by line finds each value whole behind its own label.
#[test]
fn a_value_stays_on_its_line_and_hides_nothing() {
    let mut lines = Lines::default();
    let forged = "a\naccess: x\r\u{2028}can: y\u{202e}\u{200b}\u{0}";
    lines.quote("reason", forged);
    lines.say("detail", forged);
    let shown = r"a\u{a}access: x\u{d}\u{2028}can: y\u{202e}\u{200b}\u{0}";
    assert_eq!(lines.agent, format!("reason (from the agent): {shown}\n"));
    assert_eq!(lines.warden, format!("detail: {shown}\n"));
}

#[test]
fn what_shows_as_itself_is_left_as_it_is() {
    let mut lines = Lines::default();
    lines.quote("reason", r"Déployer C:\web ✔️ now");
    let shown = "reason (from the agent): Déployer C:\\u{5c}web ✔️ now\n";
    assert_eq!(lines.agent, shown);
}

fn quoted(value: &str) -> String {
    let mut lines = Lines::default();
    lines.quote("reason", value);
    let line = lines.agent.strip_prefix("reason (from the agent): ");
    line.unwrap().strip_suffix('\n').unwrap().to_owned()
}

/// Text after a gap that fills the rest of a line would look like another line.
#[test]
fn a_value_has_no_gap_wider_than_one_space() {
    for (value, shown) in [
        ("a b c", "a b c"),
        ("a   can: x", r"a \u{20}\u{20}can: x"),
        (" a ", r"\u{20}a\u{20}"),
        (" ", r"\u{20}"),
        ("  ", r"\u{20}\u{20}"),
        ("", ""),
        (
            "a\u{a0}b\u{1680}c\u{2003}d\u{202f}e\u{205f}f\u{3000}",
            r"a\u{a0}b\u{1680}c\u{2003}d\u{202f}e\u{205f}f\u{3000}",
        ),
        // A presentation selector with nothing to choose for draws nothing.
        ("a \u{fe0f} \u{fe0e}b", r"a \u{fe0f} \u{fe0e}b"),
        ("\u{fe0f}✔\u{fe0f}\u{fe0f}", "\\u{fe0f}✔\u{fe0f}\\u{fe0f}"),
    ] {
        assert_eq!(quoted(value), shown);
    }
}

/// What reads as an escaped character is one.
#[test]
fn a_value_cannot_hold_an_escape_of_its_own() {
    assert_eq!(quoted(r"\u{202e}"), r"\u{5c}u{202e}");
    assert_eq!(quoted("\u{202e}"), r"\u{202e}");
}

/// What is empty leaves no space behind that the text would have to show.
#[test]
fn an_empty_body_or_header_is_only_named() {
    for (part, shown) in [
        ("Body: ", "Body:"),
        ("x-note: ", "x-note:"),
        ("x-note: a: ", "x-note: a: "),
        ("Body: {}", "Body: {}"),
    ] {
        assert_eq!(super::launch::sent(part), shown);
    }
}

/// The bytes that a call sends come escaped, except for their spaces.
#[test]
fn bytes_of_a_call_have_no_wide_gap_and_keep_their_escapes() {
    let mut lines = Lines::default();
    lines.quote_escaped("sends", r"Body: \n\\u{20}  can: x ");
    let shown = r"Body: \n\\u{20} \u{20}can: x\u{20}";
    assert_eq!(lines.agent, format!("sends (from the agent): {shown}\n"));
}
