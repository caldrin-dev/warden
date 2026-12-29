//! The cards of approved calls on the Access page.

use maud::{Html, html};
use warden_broker_proto::Id;

use super::{app_call, automatic, clock, fingerprint_forms, operation_details, server_clock};
use crate::approval::words::ONE_CALL;
use crate::launcher::words::{self, READY_UNREAD, UNANSWERED_CALL};
use crate::requests::{ActiveOperation, ApprovedCall, KnownCall, OperationState, is_unusable};

/// How far `call` is, in the words that the page and its refresh share.
pub(in crate::approval) fn state_words(state: OperationState, call: KnownCall<'_>) -> &'static str {
    match (state, call) {
        (OperationState::Ready, KnownCall::Read(ApprovedCall::App(stored))) => {
            words::unanswered(&stored.action).ready
        }
        (OperationState::Ready, KnownCall::Read(ApprovedCall::Launch(_)) | KnownCall::OfAgent) => {
            UNANSWERED_CALL.ready
        }
        (OperationState::Ready, KnownCall::OfApp) => READY_UNREAD,
        (OperationState::Running, _) => "Under way",
    }
}

/// What revoking a call does, unless its kind has words of its own.
pub(super) const REVOKES: &str =
    "Revoke stops what is not sent yet. What was already sent may still take effect.";

/// How far the `call` of request `id` is, refreshed by `warden.js` from `GET /grants/live`,
/// and what revoking it does.
pub(super) fn live_area(
    id: &Id,
    state: OperationState,
    call: KnownCall<'_>,
    revokes: &str,
) -> Html {
    let class = match state {
        OperationState::Ready => "detail",
        OperationState::Running => "live",
    };
    html! {
        div.live-area data-request=(id) data-kind="operation" {
            p class=(class) { (state_words(state, call)) }
            p.detail { (revokes) }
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
    let (extent, target, access, details, revokes) = match &call.access {
        ApprovedCall::Launch(stored) => (
            if stored.deployment {
                "One deployment"
            } else {
                ONE_CALL
            },
            stored.target.as_str(),
            html! {
                (operation_details::stored_warning(stored))
                (operation_details::access(stored))
            },
            operation_details::whole_path(stored),
            REVOKES,
        ),
        ApprovedCall::App(stored) => (
            words::extent(stored),
            stored.repository.as_str(),
            html! { (app_call::warning(stored, None))(app_call::access(stored)) },
            words::kept(stored),
            words::revoking(stored).unwrap_or(REVOKES),
        ),
    };
    html! {
        section.card.grant {
            div.meta {
                span.chip { (extent) }
                @if let Some(linked) = &call.automatic_rule {
                    (automatic::mark(linked, call.auto_approved))
                }
                (end(call.live_until, now))
            }
            div.field.tight {
                span.who #(who) { bdi { (call.agent) } " → " bdi { (target) } }
                (access)
                @if matches!(call.access, ApprovedCall::App(_)) {
                    (app_call::session(&call.goal))
                } @else {
                    span.detail { bdi.said { (call.goal) } }
                }
            }
            (live_area(id, call.state, KnownCall::Read(&call.access), revokes))
            div.grant-actions {
                details.disclosure {
                    summary { "Details" }
                    (details)
                    div { "Fingerprint " (fingerprint_forms(&call.fingerprint)) }
                    span #(named) { "Request " code { (id) } }
                }
                button.revoke type="button" data-request=(id)
                    aria-describedby=(format!("{who} {named}")) { "Revoke" }
            }
        }
    }
}
