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

/// The name of who asked for a request, which is a trusted app if `is_app`.
fn asker_name(name: Option<&AgentName>, is_app: bool) -> Html {
    if is_app && name.is_none() {
        return html! { "Unknown app" };
    }
    agent_name(name)
}

/// What ends the approved `call`, whose request has a damaged id. No command for agents ends one of
/// a trusted app.
fn call_ends(call: &UnreadableOperation) -> Html {
    match &call.agent {
        Some(app) if call.is_app => html! {
            span.detail {
                "Its id is damaged too, so it cannot be ended here. On the server, "
                code { "warden-server app remove " (app) }
                " removes that app and ends this with everything else it has."
            }
        },
        agent => ends_with_agent(agent.as_ref()),
    }
}

/// What ends the pending `request`, whose id is damaged. That of a trusted app gives nothing and is
/// over soon, so nobody has to remove the app for it, though that ends it too.
fn request_ends(request: &UnreadableRequest) -> Html {
    if request.is_app {
        return html! {
            span.detail {
                "Its id is damaged too, so it cannot be ended here. It ends by itself when it expires."
            }
        };
    }
    ends_with_agent(request.agent.as_ref())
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
                    span.who #(who) { (asker_name(call.agent.as_ref(), call.is_app)) }
                    (note)
                }
                (operation_access::live_area(id, call.state, call.known(), operation_access::REVOKES))
                div.grant-actions {
                    span.detail #(named) { "Request " code { (id) } }
                    button.revoke type="button" data-request=(id)
                        aria-describedby=(format!("{who} {named}")) { "Revoke" }
                }
            } @else {
                div.field.tight { span.who { (asker_name(call.agent.as_ref(), call.is_app)) } }
                div.field.tight { (note) (call_ends(call)) }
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
                h2.who #(who) { (asker_name(request.agent.as_ref(), request.is_app)) }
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
                div.field.tight { span.who { (asker_name(request.agent.as_ref(), request.is_app)) } }
                (chip())
                div.field.tight {
                    span.detail { (expiry) }
                    span.detail { (note) }
                    (request_ends(request))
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
            h2 { (asker_name(rule.agent.as_ref(), rule.is_app)) }
            p.detail {
                "This rule cannot be read, so what it allows is not shown. "
                @if rule.is_app {
                    "It approves nothing. Calls it approved earlier may still go on."
                } @else { "Grants it gave earlier may still be active." }
            }
            @if let Some(id) = &rule.id {
                p.detail { "Rule " code { (id) } }
                div.btns {
                    button.btn.deny type="button" data-remove-rule=(id) { "Remove rule" }
                }
                dialog.rule-confirm data-rule=(id) aria-labelledby=(format!("remove-{id}")) {
                    h2 id=(format!("remove-{id}")) { "Remove this rule?" }
                    p { (super::rule_ending::before(None, "")) }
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
