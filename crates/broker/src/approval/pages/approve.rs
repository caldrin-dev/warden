//! The approval page for a pending request.

use maud::{Html, html};
use warden_broker_proto::{Access, Window};

use super::{
    choose, destination_access, github_token, icon, layout, operation, release, stated_fields,
    window_words,
};
use crate::requests::{Destination, LinkHosts, PendingView};

fn question(view: &PendingView) -> Html {
    html! {
        h1 {
            span.prompt { "Allow " } em { bdi { (view.agent) } }
            @match &view.request.access {
                Access::Ssh { target, .. } => {
                    " to run commands on " em { bdi { (target) } }
                }
                Access::Api { .. } => " to make API calls",
                Access::GithubToken(_) => " to get GitHub tokens",
                Access::CommitSigning {} => " to sign commits",
                Access::Release { .. } => " to publish a release",
                Access::Operation(call) => {
                    " to use " em { bdi { (call.target) } }
                    @if call.deployment { " for one deployment" } @else { " once" }
                }
            }
            span.prompt { "?" }
        }
    }
}

/// The approval token of the page fixtures.
#[cfg(test)]
pub(super) const TOKEN: &str = "example-approval-token";

/// [`for_identity`] of an agent that rules can be made for, for page fixtures.
#[cfg(test)]
pub(super) fn approve(view: &PendingView, hosts: &LinkHosts, now: i64) -> Html {
    for_identity(view, TOKEN, hosts, now, true)
}

/// The page of `view`, which `token` leads to: a whole request or what the owner kept of
/// it. The request and reason scroll independently of the decision on phones.
pub(in crate::approval) fn for_identity(
    view: &PendingView,
    token: &str,
    hosts: &LinkHosts,
    now: i64,
    can_remember: bool,
) -> Html {
    let remaining = (view.expires_at - now).max(0);
    let not_approvable = github_token::not_approvable(view);
    // A rule matches a whole request with all of the default, so none can be made from a
    // part of one, nor from a renewal that goes without some of the default.
    let can_remember = can_remember
        && view.operation.is_none()
        && !choose::is_part(view)
        && !choose::lacks_default(view);
    // The script sends data-target back when approval begins, binding
    // the decision to the destination shown here, and data-keep with it when
    // the page shows a part of the request.
    let content = html! {
        main.split #approval data-target=(view.destination_digest()) data-keep=[choose::keep(view)]
            data-operation=[view.operation.as_ref().map(|_| "once")] {
            div.col {
                span.expiry {
                    "Request "
                    span #countdown data-remaining=(remaining) {
                        "expires in " (remaining / 60) " min"
                    }
                }
                (question(view))
                div.field.tight {
                    @if let (Destination::Api(policy), Some(part)) = (&view.destination, &view.api) {
                        (super::scope_access(policy, &part.kept))
                    } @else {
                        (destination_access(&view.agent, &view.request, &view.destination, view.github.as_ref()))
                    }
                }
                @if let Some(review) = &view.operation { (operation::call(review)) }
                (choose::on_approval(view, token))
                div.field.reason {
                    span { "Reason from " bdi { (view.agent) } }
                    bdi.said { (view.request.goal) }
                }
                @if view.request.session.is_some() || view.request.link.is_some() {
                    details.disclosure {
                        summary { "Agent context" }
                        (stated_fields(&view.request, hosts))
                    }
                }
                @if let (Destination::Release(policy), Some(facts)) = (&view.destination, &view.release) {
                    (release::facts(&view.request, policy, facts))
                }
            }
            div.col {
                @if let Some(message) = &not_approvable {
                    (message)
                } @else if let Some(review) = &view.operation {
                    // The script sends the window of the request, which says nothing here.
                    input #grant-window type="hidden" value=(view.request.window);
                    (operation::details(review))
                } @else {
                    (window_picker(view))
                }
                section.fp {
                    span { "Fingerprint · match with the agent" }
                    code.fingerprint { (view.fingerprint.words()) }
                }
                details.disclosure {
                    summary { "Technical details" }
                    (super::connection_details(&view.request, &view.destination))
                    span.fp-hex { "In hex " code { (view.fingerprint) } }
                }
                div.actions {
                    div.btns {
                        button.btn.deny #deny type="button" { "Deny" }
                        @if not_approvable.is_none() {
                            button.btn.approve #approve type="button" aria-label="Approve once with passkey" {
                                "Approve once"
                            }
                        }
                    }
                    @if can_remember && not_approvable.is_none() {
                        button.btn.ghost #set-up-rule type="button" { "Always approve…" }
                    }
                    p.result #result role="status" {}
                }
            }
        }
    };
    layout("Approve access", None, true, &content)
}

/// The editable window starts at what the agent asked for.
fn window_picker(view: &PendingView) -> Html {
    let requested = view.request.window;
    html! {
        details.duration {
            summary {
                (icon(20, "2", &html! {
                    circle cx="12" cy="12" r="9" {}
                    path d="M12 7v5l3 2" {}
                }))
                "Access for " strong #window-value { (window_words(requested)) }
            }
            fieldset {
                legend.label { "Asked for " (window_words(requested)) "." }
                div.seg {
                    @for preset in [Window::M15, Window::D1, Window::D30] {
                        button type="button" data-window=(preset.to_string())
                            aria-pressed=(if preset == requested { "true" } else { "false" }) {
                            (window_words(preset))
                        }
                    }
                }
                div.window-field {
                    label.label for="grant-window" { "Duration" }
                    input #grant-window type="text" value=(requested.to_string())
                        spellcheck="false" autocapitalize="off" autocomplete="off"
                        aria-describedby="window-range";
                }
                p.detail #window-range { "Use 1m to 365d, e.g. 2h30m." }
            }
        }
    }
}
