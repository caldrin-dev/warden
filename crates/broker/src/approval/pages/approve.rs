//! The approval page for a pending request.

use maud::{Markup, html};
use warden_broker_proto::{Access, Window};

use super::{destination_access, github_token, icon, layout, release, stated_fields, window_words};
use crate::requests::{Destination, LinkHosts, PendingView};

fn question(view: &PendingView) -> Markup {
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
            }
            span.prompt { "?" }
        }
    }
}

/// The request and reason scroll independently of the decision on phones.
#[must_use]
pub fn approve(view: &PendingView, hosts: &LinkHosts, now: i64) -> Markup {
    for_identity(view, hosts, now, true)
}

pub(in crate::approval) fn for_identity(
    view: &PendingView,
    hosts: &LinkHosts,
    now: i64,
    can_remember: bool,
) -> Markup {
    let remaining = (view.expires_at - now).max(0);
    let not_approvable = github_token::not_approvable(view);
    // The script sends data-target back when approval begins, binding
    // the decision to the destination shown here.
    let content = html! {
        main.split #approval data-target=(view.destination_digest()) {
            div.col {
                span.expiry {
                    "Request "
                    span #countdown data-remaining=(remaining) {
                        "expires in " (remaining / 60) " min"
                    }
                }
                (question(view))
                div.field.tight {
                    (destination_access(&view.agent, &view.request, &view.destination, view.github.as_ref()))
                }
                div.field.reason {
                    span { "Reason from " bdi { (view.agent) } }
                    bdi { (view.request.goal) }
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
fn window_picker(view: &PendingView) -> Markup {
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
