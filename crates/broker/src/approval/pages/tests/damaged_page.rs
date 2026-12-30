//! The owner's pages with rows that cannot be read from a damaged database.

use maud::Html;

use super::super::{access_page, automatic, history_filtered, operation_access, pending_page};
use super::{NOW, active_grants, history_entries, id, idle, operation_fixtures, pending_entries};
use crate::requests::automatic::{UnreadableRule, page_fixture};
use crate::requests::history::{Filter, Limited};
use crate::requests::{
    ActiveGrants, ActiveOperations, LinkHosts, OperationState, PendingList, UnreadableGrant,
    UnreadableOperation, UnreadableRequest,
};

fn bot() -> warden_broker_proto::AgentName {
    "build-agent".parse().unwrap()
}

/// One rule with an id and one without anything that can be told.
fn rules() -> [UnreadableRule; 2] {
    [
        UnreadableRule {
            id: Some(id(9)),
            agent: Some(bot()),
            agent_revoked: false,
            is_app: false,
        },
        UnreadableRule {
            id: None,
            agent: None,
            agent_revoked: false,
            is_app: false,
        },
    ]
}

fn requests() -> Vec<UnreadableRequest> {
    vec![
        UnreadableRequest {
            id: Some(id(9)),
            agent: Some(bot()),
            is_app: false,
            expires_at: Some(NOW + 300),
        },
        UnreadableRequest {
            id: None,
            agent: Some(bot()),
            is_app: false,
            expires_at: None,
        },
    ]
}

fn access() -> Html {
    let grants = ActiveGrants {
        readable: active_grants().split_off(3),
        unreadable: vec![
            UnreadableGrant {
                grant_id: Some(id(9)),
                agent: Some(bot()),
                not_after: Some(NOW + 3600),
            },
            UnreadableGrant {
                grant_id: None,
                agent: Some(bot()),
                not_after: None,
            },
        ],
    };
    let saved = automatic::saved_rules(&[], &rules(), NOW);
    let live = idle(&grants.readable);
    let calls = ActiveOperations::default();
    access_page(
        &calls,
        &grants,
        &live,
        &LinkHosts::default(),
        NOW,
        0,
        &saved,
    )
}

/// Nothing tells whether a trusted app's call is to be sent, run or signed. An agent's is sent.
#[test]
fn a_call_that_cannot_be_read_does_not_say_what_was_to_be_done() {
    for (is_app, said) in [
        (true, "Approved, not used yet"),
        (false, "Approved, not sent yet"),
    ] {
        let calls = ActiveOperations {
            readable: Vec::new(),
            unreadable: vec![UnreadableOperation {
                request: Some(id(9)),
                agent: Some(bot()),
                is_app,
                state: OperationState::Ready,
                live_until: NOW + 60,
            }],
            passes: Vec::new(),
        };
        let page = operation_fixtures::access(&calls, 1, NOW).into_string();
        let line = format!("<p class=\"detail\">{said}</p>");
        assert!(page.contains(&line), "{said}: {page}");
        // The refresh of the page has the same words.
        for (_, state, call) in calls.states() {
            assert_eq!(operation_access::state_words(state, call), said);
        }
    }
}

fn pending(readable: usize, unreadable: Vec<UnreadableRequest>) -> Html {
    let mut entries = pending_entries();
    entries.truncate(readable);
    let list = PendingList {
        readable: entries,
        unreadable,
        ..PendingList::default()
    };
    pending_page(&list, &LinkHosts::default(), NOW)
}

fn limited() -> Html {
    let read = |id| Limited {
        id,
        agent: bot(),
        created_at: NOW - 60,
        pending: 3,
        rate: 4,
    };
    let limited = [Ok(read(7)), Err(6), Ok(read(5))];
    let (hosts, filter) = (LinkHosts::default(), Filter::default());
    let read = history_entries();
    let entries: Vec<_> = read.iter().take(1).map(Ok).collect();
    history_filtered(&entries, &limited, &hosts, &filter, 2, NOW)
}

/// Each state, for the screenshots.
pub(super) fn damaged_pages() -> Vec<(&'static str, Html)> {
    let (rule, _) = page_fixture();
    vec![
        ("grants-damaged", access()),
        ("pending-damaged", pending(1, requests())),
        ("pending-only-damaged", pending(0, requests())),
        (
            "automatic-damaged",
            automatic::stoppable(&[rule], &rules(), true, NOW),
        ),
        ("history-limited-damaged", limited()),
    ]
}

#[test]
fn every_page_marks_what_it_cannot_read_and_offers_only_what_ends_it() {
    for (name, page) in damaged_pages() {
        let html = page.into_string();
        assert!(html.contains("Unreadable"), "{name}: {html}");
        for absent in ["Nothing waiting", "No saved rules", "No active grants"] {
            assert!(!html.contains(absent), "{name}: {absent}: {html}");
        }
    }
    let html = automatic::stoppable(&[], &rules(), true, NOW).into_string();
    assert_eq!(html.matches("data-remove-rule=").count(), 1, "{html}");
    for offer in ["rule-form", "Edit rule"] {
        assert!(!html.contains(offer), "{offer}: {html}");
    }
}

/// The script asks again for a list without a card it can follow, over and over.
#[test]
fn a_pending_list_is_one_only_with_a_card_that_has_an_id() {
    let list = r#"data-pending="list""#;
    assert!(pending(0, requests()).into_string().contains(list));
    let html = pending(0, requests().split_off(1)).into_string();
    assert!(!html.contains(list), "{html}");
    assert!(html.contains("Unreadable"), "{html}");
    assert!(!html.contains("data-request="), "{html}");
}

/// An unreadable entry is one to go on from too.
#[test]
fn older_rate_limits_go_on_from_an_unreadable_one() {
    let html = limited().into_string();
    assert!(html.contains("Entry 6"), "{html}");
    assert!(html.contains("before_limit=6"), "{html}");
}

/// A damaged time is not shown as a date that nobody set.
#[test]
fn a_damaged_time_is_unknown() {
    for time in [-1, i64::MAX] {
        let mut request = requests().remove(0);
        request.expires_at = Some(time);
        let html = pending(0, vec![request]).into_string();
        assert!(html.contains("Expiry unknown"), "{time}: {html}");
    }
}
