//! An agent's free text stays inside its own box: the pages that show it, and
//! the class that clips it.

use maud::Html;
use warden_broker_proto::{CreateRequest, Window};

use super::super::{approve, grants, history, pending as pending_page};
use super::{
    NOW, active_grants, agent, goal, history_entries, pending, pending_entries, ssh_destination,
    ssh_request, stated_hosts,
};
use crate::policy::SshMode;

/// Towers of combining marks above and below, as a request stored before they
/// were refused may hold them: `marks` of each.
fn stacked<T: serde::de::DeserializeOwned>(before: &str, marks: usize, after: &str) -> T {
    let text = format!(
        "{before}{}{}{after}",
        "\u{30d}".repeat(marks),
        "\u{329}".repeat(marks)
    );
    serde_json::from_value(text.into()).unwrap()
}

fn stacked_request() -> CreateRequest {
    let mut request = ssh_request(goal("replaced below"), Window::M30);
    request.goal = stacked("Deploy the Z", 40, " nightly build");
    request.session = Some(stacked("release Z", 20, " work"));
    request
}

/// The pages that show an agent's free text, with text that would draw over its
/// neighbours if it were not clipped.
pub(super) fn stacked_pages() -> Vec<(&'static str, Html)> {
    let hosts = stated_hosts();
    let view = pending(
        agent("build-agent"),
        stacked_request(),
        ssh_destination(SshMode::Cert),
    );
    let mut entries = pending_entries();
    entries.truncate(2);
    for entry in &mut entries {
        entry.request = stacked_request();
    }
    let mut grant = active_grants().remove(0);
    grant.request = stacked_request();
    let mut history_entry = history_entries().remove(1);
    history_entry.request = stacked_request();
    vec![
        ("approve-stacked-marks", approve(&view, &hosts, NOW)),
        ("pending-stacked-marks", pending_page(&entries, &hosts, NOW)),
        (
            "grants-stacked-marks",
            grants(std::slice::from_ref(&grant), &[], &hosts, NOW, 0),
        ),
        ("history-stacked-marks", history(&[history_entry], &hosts)),
    ]
}

/// The class the stylesheet clips at, so that marks stay inside the text's own box.
#[test]
fn free_text_from_an_agent_is_in_a_clipped_box() {
    let request = stacked_request();
    let goal = format!("<bdi class=\"said\">{}</bdi>", request.goal);
    let session = format!("<bdi class=\"said\">{}</bdi>", request.session.unwrap());
    for (name, page) in stacked_pages() {
        let html = page.into_string();
        assert!(html.contains(&goal), "{name}: {html}");
        assert!(html.contains(&session), "{name}: {html}");
    }
}

/// What makes the class clip, and the script's rows that carry it.
#[test]
fn the_stylesheet_clips_free_text_and_the_script_uses_its_class() {
    let css = include_str!("../../warden.css");
    let (_, rest) = css.split_once("\n.said{").unwrap();
    let (rule, _) = rest.split_once('}').unwrap();
    let declared: Vec<&str> = rule.split(';').collect();
    // `overflow` does nothing on an inline box.
    for declaration in ["display:inline-block", "max-width:100%", "overflow:clip"] {
        assert!(declared.contains(&declaration), "{declaration}: {rule}");
    }
    let script = include_str!("../../warden.js");
    assert!(
        script.contains("el('bdi', 'said', `${call.method} ${call.path}`)"),
        "a call in flight is shown without the class"
    );
}
