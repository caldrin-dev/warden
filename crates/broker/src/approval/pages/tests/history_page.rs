//! The history and enrollment pages.

use maud::Html;
use warden_broker_proto::AppName;

use super::super::{enroll, history, history_filtered};
use super::trusted_app_page::UNBREAKABLE;
use super::{NOW, history_entries, id};
use crate::requests::history::{ApprovedBy, Filter};
use crate::requests::{HistoryEntry, LinkHosts};

/// Entries that cannot be read among others, for the screenshots.
pub(super) fn damaged_page() -> (&'static str, Html) {
    let read = history_entries();
    let damaged = id(9);
    let mut entries: Vec<_> = read.iter().map(Ok).collect();
    entries.insert(0, Err(None));
    entries.insert(2, Err(Some(&damaged)));
    let (hosts, filter) = (LinkHosts::default(), Filter::default());
    let page = history_filtered(&entries, &[], &hosts, &filter, 100, NOW);
    ("history-damaged", page)
}

/// One request approved with the passkey, one by an approver device, and one denied in an app.
fn decided(label: &str, app: &str) -> Vec<HistoryEntry> {
    let app: AppName = app.parse().unwrap();
    let mut entries = history_entries();
    entries[0].details.approved_by = Some(ApprovedBy::Passkey);
    entries[1].details.denied_in = Some(app.clone());
    entries[2].status = "approved".to_owned();
    entries[2].details.approved_by = Some(ApprovedBy::Device {
        label: label.to_owned(),
        app,
    });
    entries.rotate_left(1);
    entries
}

/// Who decided, for the screenshots: with short names, and with the longest ones.
pub(super) fn decided_pages() -> [(&'static str, Html); 2] {
    let page = |label: &str, app| history(&decided(label, app), &LinkHosts::default());
    [
        ("history-decided", page("Test phone", "desk-app")),
        (
            "history-decided-long",
            page(&"Testphone".repeat(7), UNBREAKABLE),
        ),
    ]
}

/// An app can deny without the owner, so the page does not say that the owner did.
#[test]
fn history_says_what_a_request_was_decided_with() {
    let entries = decided("Test <phone>", "desk-app");
    let html = history(&entries, &LinkHosts::default()).into_string();
    for said in [
        "Approved with your passkey.",
        "Approved by the phone <bdi>Test &lt;phone&gt;</bdi>, through the app <bdi>desk-app</bdi>.",
        "Denied in an app",
        "The app <bdi>desk-app</bdi> sent the denial.",
    ] {
        assert_eq!(html.matches(said).count(), 1, "{said}: {html}");
    }
    assert!(!html.contains("Denied by owner"), "{html}");
    let html = history(&history_entries(), &LinkHosts::default()).into_string();
    assert!(html.contains("Denied by owner"), "{html}");
}

#[test]
fn history_labels_every_cell_for_the_phone_cards() {
    let html = history(&history_entries(), &LinkHosts::default()).into_string();
    assert!(html.contains(r#"<table class="history">"#), "{html}");
    for label in ["Agent", "Goal", "Access", "Status", "Details"] {
        assert_eq!(
            html.matches(&format!(r#"data-label="{label}""#)).count(),
            3,
            "{label}: {html}"
        );
        assert!(html.contains(&format!(r#"<th class="label">{label}</th>"#)));
    }
    assert!(
        html.contains(
            r#"<span class="detail"><span class="nowrap">2027-01-15</span> <span class="nowrap">07:00:00 UTC</span></span>"#
        ),
        "{html}"
    );
}

#[test]
fn enroll_page_keeps_the_script_hooks() {
    let html = enroll().into_string();
    for hook in [
        r#"<label class="label" for="code">Enrollment code</label>"#,
        r#"<input class="input" id="code" type="text" autocomplete="one-time-code""#,
        r#"<label class="label" for="label">Name for this passkey</label>"#,
        r#"<input class="input" id="label" type="text" autocomplete="off" maxlength="64""#,
        r#"<button class="btn approve" id="enroll" type="button">"#,
        r#"<p class="result" id="result" role="status"></p>"#,
    ] {
        assert!(html.contains(hook), "{hook}: {html}");
    }
}
