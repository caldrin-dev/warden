//! The owner's pages while the server's clock cannot be read as a date.

use maud::Html;

use super::super::{access, automatic, clock_wrong, history_filtered};
use super::{NOW, active_grants, history_entries, id, idle, pending_entries};
use crate::requests::automatic::{Rule, page_fixture};
use crate::requests::history::{Details, Filter};
use crate::requests::{FAR_FUTURE, HistoryEntry, LinkHosts};

/// A rule with an end date, which such a clock takes to be past.
fn rule() -> Rule {
    let (mut rule, _) = page_fixture();
    rule.scope.expires_at = Some(NOW + 86_400);
    rule
}

/// A grant revoked and a request denied while the clock was wrong, and a grant with an
/// end of its own.
fn past() -> Vec<HistoryEntry> {
    let mut past = history_entries();
    past.rotate_left(1);
    past[0].status = "revoked".to_owned();
    past[0].details = Details {
        grant: Some(id(7)),
        decided_at: Some(NOW - 300),
        revoked_at: Some(FAR_FUTURE),
        revoked_by: Some("owner".to_owned()),
        grant_expires: Some(NOW + 3300),
        ..Details::default()
    };
    past[1].status = "approved".to_owned();
    past[1].details = Details {
        grant: Some(id(8)),
        decided_at: Some(FAR_FUTURE),
        grant_expires: Some(NOW + 780),
        ..Details::default()
    };
    past
}

fn history(entries: &[HistoryEntry], now: i64) -> Html {
    let hosts = LinkHosts::default();
    history_filtered(entries, &[], &hosts, &Filter::default(), 100, now)
}

/// Each state, for the screenshots.
pub(super) fn wrong_clock_pages() -> Vec<(&'static str, Html)> {
    let hosts = LinkHosts::default();
    let grants = active_grants();
    let rules = automatic::saved(&[rule()], FAR_FUTURE);
    vec![
        (
            "pending-clock-wrong",
            super::super::pending(&pending_entries(), &hosts, FAR_FUTURE),
        ),
        (
            "pending-empty-clock-wrong",
            super::super::pending(&[], &hosts, FAR_FUTURE),
        ),
        (
            "grants-clock-wrong",
            access(&grants, &idle(&grants), &hosts, FAR_FUTURE, 0, &rules),
        ),
        (
            "automatic-clock-wrong",
            automatic::page(&[rule()], &[], None, FAR_FUTURE, None),
        ),
        ("history-clock-wrong", history(&past(), FAR_FUTURE)),
        ("history-empty-clock-wrong", history(&[], FAR_FUTURE)),
        ("history-after-clock-wrong", history(&past(), NOW)),
        ("approve-clock-wrong", clock_wrong()),
    ]
}

#[test]
fn every_page_says_so_and_offers_only_what_works() {
    for (name, page) in wrong_clock_pages() {
        let html = page.into_string();
        let is_after = name == "history-after-clock-wrong";
        assert_eq!(
            html.contains("The server's clock is wrong. "),
            !is_after,
            "{name}: {html}"
        );
        for absent in ["9999", "Review</button>", r#"class="renew""#, " min)"] {
            assert!(!html.contains(absent), "{name}: {absent}: {html}");
        }
    }
}

#[test]
fn what_can_be_ended_is_listed_with_the_date_it_was_set_to_end() {
    let hosts = LinkHosts::default();
    let grants = active_grants();
    let html = access(&grants, &[], &hosts, FAR_FUTURE, 0, &Html::default()).into_string();
    assert_eq!(html.matches("Revoke grant</button>").count(), 4, "{html}");
    assert_eq!(
        html.matches("Set to end 2027-01-15 08:30:00 UTC").count(),
        4,
        "{html}"
    );
    assert!(html.contains("May still be active"), "{html}");
    assert!(!html.contains("Only the 100"), "{html}");
    let html = super::super::pending(&pending_entries(), &hosts, FAR_FUTURE).into_string();
    assert_eq!(html.matches(">Deny</button>").count(), 4, "{html}");
    assert!(
        html.contains("Set to expire 2027-01-15 08:02:00 UTC"),
        "{html}"
    );
}

#[test]
fn a_rule_with_an_end_date_can_still_be_paused() {
    let html = automatic::saved(&[rule()], FAR_FUTURE).into_string();
    assert!(!html.contains("Expired"), "{html}");
    assert!(html.contains("Pause rule and revoke"), "{html}");
    let over = automatic::saved(&[rule()], NOW + 86_400).into_string();
    assert!(over.contains("Expired"), "{over}");
}

#[test]
fn history_keeps_saying_what_happened_while_the_clock_was_wrong() {
    for (now, end) in [(FAR_FUTURE, "Set to end"), (NOW, "Expires")] {
        let html = history(&past(), now).into_string();
        for text in [
            "Revoked while the server's clock was wrong · owner",
            "Decided while the server's clock was wrong",
            &format!("{end} 2027-01-15 08:13:00 UTC"),
        ] {
            assert!(html.contains(text), "{text}: {html}");
        }
    }
}
