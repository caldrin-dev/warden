//! The cards of approved calls on the Access page.

use maud::{Html, html};
use warden_broker_proto::Id;

use super::{automatic, clock, fingerprint_forms, operation_details, server_clock};
use crate::requests::{ActiveOperation, OperationState, is_unusable};

/// How far a call is, in the words that the page and its refresh share.
pub(in crate::approval) const fn state_words(state: OperationState) -> &'static str {
    match state {
        OperationState::Ready => "Approved, not sent yet",
        OperationState::Running => "Under way",
    }
}

/// How far the call of request `id` is, refreshed by `warden.js` from `GET /grants/live`,
/// and what revoking it does.
pub(super) fn live_area(id: &Id, state: OperationState) -> Html {
    let class = match state {
        OperationState::Ready => "detail",
        OperationState::Running => "live",
    };
    html! {
        div.live-area data-request=(id) data-kind="operation" {
            p class=(class) { (state_words(state)) }
            p.detail { "Revoke stops what is not sent yet. What was already sent may still take effect." }
        }
    }
}

/// When a call ends by itself, unless the clock cannot tell how far off that is.
pub(super) fn end(live_until: i64, now: i64) -> Html {
    html! {
        @if is_unusable(now) {
            span { "Set to end " (server_clock::timestamp(live_until)) }
        } @else {
            span { "Ends " (clock(live_until)) " (in " (((live_until - now).max(0) + 59) / 60) " min)" }
        }
    }
}

/// The card of one approved call.
pub(super) fn card(call: &ActiveOperation, now: i64) -> Html {
    let id = &call.request;
    let (who, named) = (format!("agent-{id}"), format!("request-{id}"));
    html! {
        section.card.grant {
            div.meta {
                span.chip { @if call.access.deployment { "One deployment" } @else { "One call" } }
                @if let Some(linked) = &call.automatic_rule {
                    (automatic::mark(linked, call.auto_approved))
                }
                (end(call.live_until, now))
            }
            div.field.tight {
                span.who #(who) { bdi { (call.agent) } " → " bdi { (call.access.target) } }
                (operation_details::stored_warning(&call.access))
                (operation_details::access(&call.access))
                span.detail { bdi.said { (call.goal) } }
            }
            (live_area(id, call.state))
            div.grant-actions {
                details.disclosure {
                    summary { "Details" }
                    (operation_details::whole_path(&call.access))
                    div { "Fingerprint " (fingerprint_forms(&call.fingerprint)) }
                    span #(named) { "Request " code { (id) } }
                }
                button.revoke type="button" data-request=(id)
                    aria-describedby=(format!("{who} {named}")) { "Revoke" }
            }
        }
    }
}
