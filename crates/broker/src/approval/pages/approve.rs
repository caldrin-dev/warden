//! The approval page for a pending request, and the parts of it that the page of a set has for
//! each of its permissions.

use maud::{Html, html};
use warden_broker_proto::launch::call::CallAccess;
use warden_broker_proto::operation::OperationAccess;
use warden_broker_proto::{Access, AgentName, CreateRequest, Window};

use super::words;
use super::{
    call, choose, destination_access, github_token, icon, layout, operation_details, release,
    release_rule, stated_fields, trusted_app, window_words,
};
use crate::api::launch::{AppCall, Review};
use crate::launcher::words::{carries_over, hides_body, left_asks_again};
use crate::requests::automatic::{ENROLL_COMMAND, Eligibility, offered};
use crate::requests::{Destination, LinkHosts, PendingView};

/// Whether this is a release of a commit that is not on the default branch.
fn is_unmerged(view: &PendingView) -> bool {
    view.release
        .as_ref()
        .is_some_and(|facts| !facts.on_default_branch)
}

/// What `request` asks to be allowed to do, after the name of its agent. `view` is what
/// warden read of it, if it could.
pub(super) fn asks(request: &CreateRequest, view: Option<&PendingView>) -> Html {
    let asks = words::asks(&request.access, view.is_some_and(is_unmerged));
    html! {
        (asks.before)
        @if let Some((to, word)) = asks.to {
            @match to {
                words::To::Provider(to) => { (to) }
                words::To::Named(to) => { em { bdi { (to) } } }
            }
            (word)
        }
        @if let Some(name) = asks.name { em { bdi { (name) } } }
        @for words in asks.after { (words) }
    }
}

fn question(view: &PendingView) -> Html {
    // What is asked for is not for the agent, which the reason names.
    if let Destination::TrustedApp(terms) = &view.destination {
        return trusted_app::question(terms);
    }
    // As the script has it once a request ended: there is nothing to allow.
    let is_asked = !nothing_once(view);
    html! {
        h1 {
            span.prompt { (if is_asked { "Allow " } else { "Request for " }) } em { bdi { (view.agent) } }
            (asks(&view.request, Some(view)))
            @if is_asked { span.prompt { "?" } }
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

/// The call that `view` is for, if it is for one.
fn call_in(view: &PendingView) -> Option<(&OperationAccess, &Review)> {
    match (&view.request.access, &view.operation) {
        (Access::Operation(access), Some(review)) => Some((access, review)),
        _ => None,
    }
}

/// The call of a trusted app that `view` is for, if it is for one.
fn app_call_in(view: &PendingView) -> Option<(&CallAccess, &AppCall)> {
    match (&view.request.access, &view.destination) {
        (Access::Call(access), Destination::Call(held)) => Some((access, held)),
        _ => None,
    }
}

/// Whether `view` is of a call that nothing can approve once any more: its command left, and no later
/// call can be held to an answer to what is not shown.
fn nothing_once(view: &PendingView) -> bool {
    view.is_left && app_call_in(view).is_some_and(|(_, held)| hides_body(held.call()))
}

/// Why `agent` says it needs what `request` asks for.
pub(super) fn reason(agent: &AgentName, request: &CreateRequest) -> Html {
    html! {
        div.field.reason {
            span { "Reason from " bdi { (agent) } }
            bdi.said { (request.goal) }
        }
    }
}

pub(super) fn technical_details(view: &PendingView) -> Html {
    let of_app = app_call_in(view);
    let heading = of_app.map_or("Technical details", |(access, _)| {
        call::details_heading(access)
    });
    let retried = of_app.and_then(|(access, held)| {
        if view.is_left {
            Some(left_asks_again(held.call()).to_owned())
        } else {
            carries_over(access, held.call())
        }
    });
    html! {
        details.disclosure {
            summary { (heading) }
            @if let Some(said) = retried { p.detail { (said) } }
            (in_details(view, false))
        }
    }
}

/// What the details of a request have. `of_left_rule` says that they are those of the review of a
/// rule for a call whose command left.
pub(super) fn in_details(view: &PendingView, of_left_rule: bool) -> Html {
    html! {
        (super::connection_details(&view.request, &view.destination))
        @if let Some((_, review)) = call_in(view) { (operation_details::details(review)) }
        @if let Some((access, held)) = app_call_in(view) {
            (call::details(access, held, &view.request.goal, !nothing_once(view), of_left_rule))
        }
        span.fp-hex { "In hex " code { (view.fingerprint) } }
    }
}

/// What approving `view` would give, with its warnings. A call has more to show than this.
pub(super) fn access_asked(view: &PendingView, now: i64) -> Html {
    html! {
        div.field.tight {
            @if let (Destination::Api(policy), Some(part)) = (&view.destination, &view.api) {
                (super::scope_access(policy, &part.kept))
            } @else if let Destination::Release(policy) = &view.destination {
                (release::access(&view.request, policy, view.release.as_ref()))
            } @else {
                (destination_access(&view.agent, &view.request, &view.destination, view.github.as_ref(), now))
            }
            @if matches!(view.destination, Destination::Permission(_)) {
                // How long is said beside the buttons, which is in view on every phone.
                p.detail {
                    @let [covers, no_once] = words::COVERS_ALL;
                    (covers)
                    span.no-once { (no_once) }
                }
            }
        }
    }
}

/// What the agent says about itself beside its reason, if anything.
pub(super) fn context(request: &CreateRequest, hosts: &LinkHosts) -> Html {
    html! {
        @if request.session.is_some() || request.link.is_some() {
            details.disclosure {
                summary { "Agent context" }
                (stated_fields(request, hosts))
            }
        }
    }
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
    let call = call_in(view);
    let reason = reason(&view.agent, &view.request);
    // The script sends data-target back when approval begins, binding
    // the decision to the destination shown here, and data-keep with it when
    // the page shows a part of the request. A single call is over before the owner could
    // find it under Access, so data-single has its receipt lead to History. Access does not list
    // the apps either. data-request is what the script asks about, to say here how the request
    // ended.
    let is_app = matches!(view.destination, Destination::TrustedApp(_));
    let of_app = app_call_in(view);
    let nothing_once = nothing_once(view);
    let is_single =
        is_app || of_app.is_some() || call.is_some_and(|(access, _)| !access.deployment);
    // For the call of an app, the script looks whether its names leave room above the panel.
    let unpins = call.is_some_and(|(access, review)| operation_details::unpins(access, review));
    let content = html! {
        main.split.unpinned[unpins].whole-names[of_app.is_some()]
            #approval data-target=(view.destination_digest()) data-keep=[choose::keep(view)]
            data-request=(view.id) data-single=[is_single.then_some("yes")] {
            div.col {
                span.expiry {
                    "Request "
                    span #countdown data-remaining=(remaining) {
                        "expires in " (remaining / 60) " min"
                    }
                }
                (question(view))
                @if let Some((access, review)) = call {
                    (operation_details::request(access, review, &reason))
                    // Not in the decision panel, which would then cover the call on a small phone.
                    (technical_details(view))
                } @else if let Some((access, held)) = of_app {
                    (call::request(access, held, &view.request.goal, !nothing_once))
                    (technical_details(view))
                } @else {
                    (access_asked(view, now))
                    // Here alone: a set shows the number that was asked for.
                    @if let Destination::ReleasePermission(terms) = &view.destination {
                        (release_rule::count_field(terms.scope.count))
                    }
                    (choose::on_approval(view, token))
                    (reason)
                }
                (context(&view.request, hosts))
                @if let (Destination::Release(policy), Some(facts)) = (&view.destination, &view.release) {
                    (release::facts(&view.request, policy, facts))
                }
            }
            div.col {
                @if let Some(message) = &not_approvable {
                    (message)
                } @else if call.is_some() || of_app.is_some() {
                    // The script sends the window of the request, which says nothing here.
                    input #grant-window type="hidden" value=(view.request.window);
                } @else {
                    (window_picker(view, view.request.window, ""))
                }
                section.fp {
                    span { "Fingerprint · match with the " (if of_app.is_some() { "app" } else { "agent" }) }
                    code.fingerprint { (view.fingerprint.words()) }
                }
                @if call.is_none() && of_app.is_none() { (technical_details(view)) }
                div.actions {
                    // Beside the buttons, as it says what they do: it is read before them wherever they
                    // are, and what is asked for keeps the first view.
                    @if let Some((access, held)) = of_app.filter(|_| view.is_left) {
                        (call::left(access, Some(held.call())))
                    }
                    div.btns {
                        button.btn.deny #deny type="button" { "Deny" }
                        @if not_approvable.is_none() && !nothing_once {
                            // What saves a rule is for more than once in the time above, and an
                            // app keeps its role for that time.
                            @let how = if is_app || view.destination.saves_rule() { "Approve" } else { "Approve once" };
                            button.btn.approve #approve type="button" aria-label={ (how) " with passkey" } {
                                (how)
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
                            // A rule for the calls of an app reaches as far as the owner says, and at
                            // first no further than it has to.
                            @let reach = of_app.and_then(|(access, _)| offered(access).first());
                            button.btn.ghost #set-up-rule type="button" data-reach=[reach.map(|reach| reach.as_str())] { "Always approve…" }
                        }
                    }
                    p.result #result role="status" {}
                }
            }
        }
    };
    layout("Approve access", None, true, &content)
}

/// The editable window, which starts at `start`. `suffix` keeps its ids apart from those of
/// the others on a page.
pub(super) fn window_picker(view: &PendingView, start: Window, suffix: &str) -> Html {
    let field = format!("grant-window{suffix}");
    let range = format!("window-range{suffix}");
    html! {
        details.duration {
            summary {
                (icon(20, "2", &html! {
                    circle cx="12" cy="12" r="9" {}
                    path d="M12 7v5l3 2" {}
                }))
                @match view.destination {
                    Destination::Permission(_) | Destination::ReleasePermission(_) => "Without asking you for ",
                    Destination::TrustedApp(_) => "Trusted for ",
                    _ => "Access for ",
                }
                strong #{ "window-value" (suffix) } { (window_words(start)) }
            }
            fieldset {
                legend.label { "Asked for " (window_words(view.request.window)) "." }
                @if matches!(view.destination, Destination::ReleasePermission(_)) {
                    p.detail { "The rule ends this long after you approve." }
                }
                div.seg {
                    @for preset in [Window::M15, Window::D1, Window::D30] {
                        button type="button" data-window=(preset.to_string())
                            aria-pressed=(if preset == start { "true" } else { "false" }) {
                            (window_words(preset))
                        }
                    }
                }
                div.window-field {
                    label.label for=(field) { "Duration" }
                    input #(field) type="text" value=(start.to_string())
                        spellcheck="false" autocapitalize="off" autocomplete="off"
                        aria-describedby=(range);
                }
                p.detail #(range) { "Use 1m to 365d, e.g. 2h30m." }
            }
        }
    }
}
