//! A call through `warden launch`: what is stored of it, on every page that lists requests,
//! and all of it on its approval page.

use http::Method;
use maud::{Html, html};
use warden_broker_proto::operation::{OperationAccess, Provider, Transport};

use super::{icon, read_only_badge, warning_icon};
use crate::api::launch::Review;
use crate::operation::nomad::{only_plans, only_reads, only_searches, reach};
use crate::operation::permission::Reach;

/// The worst a call can do, in one line. `None` for one that only reads or plans.
fn danger(call: &OperationAccess) -> Option<&'static str> {
    let path = call.path.as_str();
    let stops = call.method == Method::DELETE.as_str()
        && path
            .strip_prefix("/v1/job/")
            .is_some_and(|id| !id.contains('/'));
    if call.deployment {
        Some("Can run code, keep access or replace the broker")
    } else if call.transport == Transport::WebSocket {
        Some("Runs a command in a task and can return secrets")
    } else if path.starts_with("/v1/client/fs/logs/") {
        Some("Returns logs, which can contain secrets")
    } else if only_reads(&call.effects) || only_plans(&call.effects) {
        None
    } else if only_searches(&call.effects) {
        Some("Searches stored values: repeated searches can find out secrets")
    } else if stops {
        Some("Stops a job")
    } else if path.starts_with("/v1/job") {
        Some("Can run code, keep access or replace the broker")
    } else {
        Some("Unknown to warden: can run code, keep access or replace the broker")
    }
}

/// The worst a call can do, in red, or that it cannot change anything.
/// `returns_log` is whether a deployment gives the agent a log too.
pub(super) fn warning(call: &OperationAccess, returns_log: bool) -> Html {
    html! {
        @if let Some(danger) = danger(call) {
            p.sensitive-note {
                strong { (icon(14, "2.4", &warning_icon())) (danger) }
                // One line on the smallest phone, which has no room for more.
                @if returns_log { br; "The returned log can contain secrets." }
            }
        } @else if only_reads(&call.effects) {
            (read_only_badge())
        }
    }
}

/// The namespace and the region of a call.
fn place(call: &OperationAccess) -> Html {
    let Provider::Nomad { namespace, region } = &call.provider;
    html! {
        @if namespace == "*" { "All namespaces" } @else { "Namespace " bdi { (namespace) } }
        " · region " bdi { (region) }
    }
}

/// What does not limit a call although [`place`] names it.
fn unchecked(call: &OperationAccess) -> Option<&'static str> {
    match reach(call.transport, &call.method, &call.path) {
        Reach::ById => Some("Nomad finds it by ID and does not check this namespace."),
        Reach::ByIdInAnyRegion => {
            Some("Nomad finds it by ID and does not check this namespace, nor always the region.")
        }
        Reach::Namespace | Reach::Cluster | Reach::Unknown => None,
    }
}

/// Characters of the names in [`target`] and of the call that surely fit above the decision
/// panel together, on a screen of 320 × 568 and under the longest warning.
const SEEN_WHOLE: usize = 46;

/// Characters of these names alone that leave room above that panel for the line that says how
/// long the call is.
const SEEN_NAMES: usize = 40;

/// The method and path of the registration that follows the plan of a deployment.
const REGISTRATION: &str = "PUT /v1/jobs";

/// Characters by which both limits are lower when [`unchecked`] adds its lines to [`target`].
const UNCHECKED: usize = 14;

/// Characters of the names that the agent chose for [`target`], with the room that the note of
/// [`unchecked`] takes there.
fn names(access: &OperationAccess, review: &Review) -> usize {
    let Provider::Nomad { namespace, region } = &access.provider;
    let job = review.job.as_deref().unwrap_or_default();
    let note = unchecked(access).map_or(0, |_| UNCHECKED);
    let names = [namespace, region, job].map(|name| name.chars().count());
    names.iter().sum::<usize>() + note
}

/// Whether the names are so long that a pinned decision panel could cover them, or the line
/// below them. The panel then follows the rest of the page instead.
pub(super) fn unpins(access: &OperationAccess, review: &Review) -> bool {
    names(access, review) > SEEN_NAMES
}

/// What approving allows, with the `reason` for it. The agent writes the call and the reason,
/// and a long one pushes what follows off a phone's screen: warden's own words come first.
pub(super) fn request(access: &OperationAccess, review: &Review, reason: &Html) -> Html {
    html! {
        (warning(access, review.deployment_log().is_some()))
        (target(access, review))
        (call(review))
        (reason)
        (consequences(access, review))
        p.receipt-row { "Approves" strong { (extent(access)) } }
    }
}

/// What a request sends, on the review of a rule that is made from it. That page has its own
/// warning and reason.
pub(super) fn sent(access: &OperationAccess, review: &Review) -> Html {
    html! {
        (target(access, review))
        (call(review))
        (consequences(access, review))
    }
}

/// What the call targets, as warden reads it, and how long the call is if a part of it can be
/// out of sight.
fn target(access: &OperationAccess, review: &Review) -> Html {
    let registration = if review.deployment() {
        REGISTRATION.len()
    } else {
        0
    };
    let length = review.line.chars().count() + registration;
    html! {
        div.field.target {
            span {
                (place(access))
                @if let Some(job) = &review.job { " · job " bdi { (job) } }
            }
            @if let Some(said) = unchecked(access) { span.detail { (said) } }
            @if names(access, review) + length > SEEN_WHOLE {
                strong {
                    @if review.deployment() { "These calls have " } @else { "This call has " }
                    (length) " characters. Scroll to read all of "
                    @if review.deployment() { "them." } @else { "it." }
                }
            }
        }
    }
}

/// Where a call goes and which checkout asks for it.
fn scope(call: &OperationAccess) -> Html {
    html! {
        span.detail { (place(call)) " · repo " bdi { (call.repository) } }
        @if let Some(said) = unchecked(call) { span.detail { (said) } }
    }
}

/// The calls that approving allows, one line each: `line`, and the registration that follows
/// the plan of a deployment. Its reads are in the effects.
fn lines(line: &Html, deployment: bool) -> Html {
    html! {
        code { (line) }
        @if deployment { code { (REGISTRATION) } }
    }
}

/// What is stored of the call. A long path is shortened, and [`whole_path`] has the rest.
pub(super) fn access(call: &OperationAccess) -> Html {
    let kind = match call.transport {
        Transport::Http => "",
        Transport::WebSocket => "WebSocket ",
    };
    let shortened = call.shortened_path();
    let line = html! {
        bdi.said { (kind) (call.method) " " (shortened.unwrap_or(&call.path)) }
        @if shortened.is_some() { "…" }
    };
    html! {
        (lines(&line, call.deployment))
        @if shortened.is_some() {
            span.detail { "This path is shortened. The details have all of it." }
        }
        span { bdi { (call.effects) } }
        (scope(call))
    }
}

/// The whole path, for the details of a list whose [`access`] shows the start of it.
pub(super) fn whole_path(call: &OperationAccess) -> Html {
    html! {
        @if call.shortened_path().is_some() {
            div { "Whole path " code { bdi.said { (call.path) } } }
        }
    }
}

/// How much approving allows, where the other kinds have a window.
pub(super) fn extent(call: &OperationAccess) -> &'static str {
    if call.deployment {
        "One deployment, up to 5 minutes from approval"
    } else {
        "One call"
    }
}

/// The call as it will be sent, with its query.
fn call(review: &Review) -> Html {
    let line = html! { bdi.said { (review.line) } };
    html! {
        div.field.tight { (lines(&line, review.deployment())) }
    }
}

/// What the call does and what the agent gets back.
fn consequences(access: &OperationAccess, review: &Review) -> Html {
    html! {
        div.field.tight {
            span { bdi { (review.effects) } }
            span.detail { "Repo " bdi { (access.repository) } }
        }
        div.field.tight {
            strong { "The agent gets back" }
            span { (review.disclosure) }
            @if let Some(log) = review.deployment_log() {
                span {
                    "Also one " bdi { (log.stream) } " log of task " bdi { (log.task) }
                    ", up to 1 MiB, from the first allocation that Nomad lists. That one may not \
                     have the task."
                }
            }
        }
        @if review.device_wide() {
            div.field.tight {
                strong { "Any process on this device can ask for this" }
                span.detail { "The project and the repository are what that process says." }
            }
        }
    }
}

/// Every byte that is not in [`call()`], and the identities the approval is bound to.
pub(super) fn details(review: &Review) -> Html {
    let scope = review.op.scope();
    html! {
        div.field {
            span { "Headers and body, escaped" }
            code.request-bytes { bdi { (review.details.as_str()) } }
            span { "Sent to" } code { bdi { (review.origin()) } }
            span { "Project" } code { (scope.project) }
            span { "Session" } code { (scope.session) }
            span { "Launch" } code { (scope.generation) }
            span { "Digest" } code { (review.op.digest()) }
        }
    }
}
