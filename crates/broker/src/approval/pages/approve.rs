//! The approval page for a pending request.

use maud::{Html, html};
use warden_broker_proto::{Access, Window};

use super::{
    choose, destination_access, github_token, icon, layout, operation_details, release,
    stated_fields, window_words,
};
use crate::requests::automatic::{ENROLL_COMMAND, Eligibility};
use crate::requests::{Destination, LinkHosts, PendingView};

/// Whether this is a release of a commit that is not on the default branch.
fn is_unmerged(view: &PendingView) -> bool {
    view.release
        .as_ref()
        .is_some_and(|facts| !facts.on_default_branch)
}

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
                Access::Release { .. } if is_unmerged(view) => " to release unmerged code",
                Access::Release { .. } => " to publish a release",
                Access::Operation(call) => {
                    @if call.deployment { " to make one deployment on " } @else { " to send one call to " }
                    em { bdi { (call.target) } }
                }
            }
            span.prompt { "?" }
        }
    }
}

/// The approval token of the page fixtures.
#[cfg(test)]
pub(super) const TOKEN: &str = "example-approval-token";

/// [`for_identity`] on a broker with a passkey, for page fixtures.
#[cfg(test)]
pub(super) fn approve(view: &PendingView, hosts: &LinkHosts, now: i64) -> Html {
    for_identity(view, TOKEN, hosts, now, Eligibility::of(view, true))
}

/// The page of `view`, which `token` leads to: a whole request or what the owner kept of
/// it. The request and reason scroll independently of the decision on phones.
pub(in crate::approval) fn for_identity(
    view: &PendingView,
    token: &str,
    hosts: &LinkHosts,
    now: i64,
    eligibility: Eligibility,
) -> Html {
    let remaining = (view.expires_at - now).max(0);
    let not_approvable = github_token::not_approvable(view);
    let call = match (&view.request.access, &view.operation) {
        (Access::Operation(access), Some(review)) => Some((access, review)),
        _ => None,
    };
    let reason = html! {
        div.field.reason {
            span { "Reason from " bdi { (view.agent) } }
            bdi.said { (view.request.goal) }
        }
    };
    let technical_details = html! {
        details.disclosure {
            summary { "Technical details" }
            (super::connection_details(&view.request, &view.destination))
            @if let Some((_, review)) = call { (operation_details::details(review)) }
            span.fp-hex { "In hex " code { (view.fingerprint) } }
        }
    };
    // The script sends data-target back when approval begins, binding
    // the decision to the destination shown here, and data-keep with it when
    // the page shows a part of the request. A single call is over before the owner could
    // find it under Access, so data-single has its receipt lead to History.
    let content = html! {
        main.split #approval data-target=(view.destination_digest()) data-keep=[choose::keep(view)]
            data-single=[call.filter(|(access, _)| !access.deployment).map(|_| "yes")] {
            div.col {
                span.expiry {
                    "Request "
                    span #countdown data-remaining=(remaining) {
                        "expires in " (remaining / 60) " min"
                    }
                }
                (question(view))
                @if let Some((access, review)) = call {
                    // Both before the reason, which the agent writes: a long one would push
                    // them off a phone's screen.
                    (operation_details::warning(access, review.deployment_log().is_some()))
                    (operation_details::call(review))
                    (reason)
                    (operation_details::consequences(access, review))
                    p.receipt-row { "Approves" strong { (operation_details::extent(access)) } }
                    // Not in the decision panel, which would then cover the call on a small phone.
                    (technical_details)
                } @else {
                    div.field.tight {
                        @if let (Destination::Api(policy), Some(part)) = (&view.destination, &view.api) {
                            (super::scope_access(policy, &part.kept))
                        } @else if let Destination::Release(policy) = &view.destination {
                            (release::access(&view.request, policy, view.release.as_ref()))
                        } @else {
                            (destination_access(&view.agent, &view.request, &view.destination, view.github.as_ref()))
                        }
                    }
                    (choose::on_approval(view, token))
                    (reason)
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
                } @else if call.is_some() {
                    // The script sends the window of the request, which says nothing here.
                    input #grant-window type="hidden" value=(view.request.window);
                } @else {
                    (window_picker(view))
                }
                section.fp {
                    span { "Fingerprint · match with the agent" }
                    code.fingerprint { (view.fingerprint.words()) }
                }
                @if call.is_none() { (technical_details) }
                div.actions {
                    div.btns {
                        button.btn.deny #deny type="button" { "Deny" }
                        @if not_approvable.is_none() {
                            button.btn.approve #approve type="button" aria-label="Approve once with passkey" {
                                "Approve once"
                            }
                        }
                    }
                    // What cannot be approved at all has said so already.
                    @if not_approvable.is_none() {
                        @if let Some(reason) = eligibility.reason() {
                            p.detail #no-rule {
                                @if let Some((before, after)) = reason.split_once(ENROLL_COMMAND) {
                                    (before) code { (ENROLL_COMMAND) } (after)
                                } @else { (reason) }
                            }
                        } @else {
                            button.btn.ghost #set-up-rule type="button" { "Always approve…" }
                        }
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
