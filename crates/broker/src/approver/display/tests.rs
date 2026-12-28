//! The form of the lines. What they say of each kind of request is tested beside the fixtures of
//! the pages, in `approval::pages::tests::approver_display`.

use super::Lines;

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
    let shown = "reason (from the agent): Déployer C:\\web ✔️ now\n";
    assert_eq!(lines.agent, shown);
}
