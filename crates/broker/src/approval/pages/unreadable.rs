//! The cards of what cannot be read from the database: what can still be told, and a way
//! to end it. Nothing stored is shown unless it is a valid id, name or time.

use maud::{Html, html};
use warden_broker_proto::AgentName;

use super::operation_access;
use super::pending::why_ended;
use super::server_clock::timestamp;
use crate::requests::automatic::UnreadableRule;
use crate::requests::{FAR_FUTURE, UnreadableGrant, UnreadableOperation, UnreadableRequest};

fn chip() -> Html {
    html! { span.chip { "Unreadable" } }
}

fn agent_name(agent: Option<&AgentName>) -> Html {
    html! {
        @if let Some(agent) = agent { bdi { (agent) } } @else { "Unknown agent" }
    }
}

/// What ends something whose id is damaged too, so that no button can name it.
fn ends_with_agent(agent: Option<&AgentName>) -> Html {
    html! {
        span.detail {
            "Its id is damaged too, so it cannot be ended here. "
            @if let Some(agent) = agent {
                "On the server, " code { "warden-server agent revoke " (agent) }
                " revokes that agent and ends this with everything else it has."
            } @else {
                "Restore the database from a backup."
            }
        }
    }
}

/// `time` as a date, unless it is damaged or is none.
fn date(time: Option<i64>) -> Option<String> {
    time.filter(|time| (0..FAR_FUTURE).contains(time))
        .map(timestamp)
}

/// The card of a grant. Its live area has nothing to refresh, but lets the script remove
/// the card with its grant.
pub(super) fn grant(grant: &UnreadableGrant) -> Html {
    let note = html! {
        span.detail { "The record of this grant cannot be read, so what it gives is not shown." }
        span.detail {
            "A certificate or token already issued under it can work until it expires, also \
             after you revoke the grant."
        }
    };
    html! {
        section.card.grant {
            div.meta {
                (chip())
                span {
                    @if let Some(end) = date(grant.not_after) { "Set to end " (end) }
                    @else { "End unknown" }
                }
            }
            @if let Some(id) = &grant.grant_id {
                @let (who, named) = (format!("agent-{id}"), format!("grant-{id}"));
                div.field.tight { span.who #(who) { (agent_name(grant.agent.as_ref())) } }
                div.live-area data-grant=(id) data-kind="unreadable" { (note) }
                div.grant-actions {
                    span.detail #(named) { "Grant " code { (id) } }
                    button.revoke type="button" data-grant=(id)
                        aria-describedby=(format!("{who} {named}")) { "Revoke grant" }
                }
            } @else {
                div.field.tight { span.who { (agent_name(grant.agent.as_ref())) } }
                div.field.tight { (note) (ends_with_agent(grant.agent.as_ref())) }
            }
        }
    }
}

/// The card of an approved call, which the owner can end although it cannot be read.
pub(super) fn operation(call: &UnreadableOperation, now: i64) -> Html {
    let note = html! {
        span.detail { "The request for this call cannot be read, so what it does is not shown." }
    };
    html! {
        section.card.grant {
            div.meta { (chip()) (operation_access::end(call.live_until, now)) }
            @if let Some(id) = &call.request {
                @let (who, named) = (format!("agent-{id}"), format!("request-{id}"));
                div.field.tight {
                    span.who #(who) { (agent_name(call.agent.as_ref())) }
                    (note)
                }
                (operation_access::live_area(id, call.state))
                div.grant-actions {
                    span.detail #(named) { "Request " code { (id) } }
                    button.revoke type="button" data-request=(id)
                        aria-describedby=(format!("{who} {named}")) { "Revoke" }
                }
            } @else {
                div.field.tight { span.who { (agent_name(call.agent.as_ref())) } }
                div.field.tight { (note) (ends_with_agent(call.agent.as_ref())) }
            }
        }
    }
}

/// The card of a pending request, which can be denied and not approved. One without an id
/// is not `pending`, so that the script leaves it alone.
pub(super) fn request(request: &UnreadableRequest) -> Html {
    let expiry = date(request.expires_at).map_or_else(
        || "Expiry unknown".to_owned(),
        |expires| format!("Set to expire {expires}"),
    );
    let note = "This request cannot be read, so it cannot be approved.";
    html! {
        @if let Some(id) = &request.id {
            @let (who, named) = (format!("agent-{id}"), format!("request-{id}"));
            section.card.pending data-request=(id) {
                h2.who #(who) { (agent_name(request.agent.as_ref())) }
                div.meta { (chip()) span { (expiry) " " span.remaining {} } }
                div.field.tight {
                    span.detail { (note) }
                    span.detail #(named) { "Request " code { (id) } }
                }
                div.btns {
                    button.btn.deny type="button"
                        aria-describedby=(format!("{who} {named}")) { "Deny" }
                    (why_ended())
                }
            }
        } @else {
            section.card {
                div.field.tight { span.who { (agent_name(request.agent.as_ref())) } }
                (chip())
                div.field.tight {
                    span.detail { (expiry) }
                    span.detail { (note) }
                    (ends_with_agent(request.agent.as_ref()))
                }
            }
        }
    }
}

/// The card of a saved rule, which can only be removed.
pub(super) fn rule(rule: &UnreadableRule) -> Html {
    html! {
        section.card.rule-card {
            (chip())
            h2 { (agent_name(rule.agent.as_ref())) }
            p.detail {
                "This rule cannot be read, so what it allows is not shown. Grants it gave \
                 earlier may still be active."
            }
            @if let Some(id) = &rule.id {
                p.detail { "Rule " code { (id) } }
                div.btns {
                    button.btn.deny type="button" data-remove-rule=(id) { "Remove rule" }
                }
                dialog.rule-confirm data-rule=(id) aria-labelledby=(format!("remove-{id}")) {
                    h2 id=(format!("remove-{id}")) { "Remove this rule?" }
                    p { "This revokes what this rule approved. What was already sent may still take effect. Future requests need approval." }
                    button.btn.deny type="button" data-stop-rule=(format!("/automatic/{id}/delete")) {
                        "Remove rule and revoke access"
                    }
                    form method="dialog" { button.btn.ghost { "Cancel" } }
                    p.result role="status" {}
                }
            } @else {
                p.detail { "Its id is damaged too, so it cannot be removed here. Restore the database from a backup." }
            }
        }
    }
}
