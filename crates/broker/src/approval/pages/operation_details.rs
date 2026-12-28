//! A call through `warden launch`: what is stored of it, on every page that lists requests,
//! and all of it on its approval page. What the call can do is said by its [`Action`] alone.

use maud::{Html, html};
use warden_broker_proto::operation::{OperationAccess, Provider, Transport};

use super::{icon, read_only_badge, warning_icon};
use crate::api::launch::Review;
use crate::operation::permission::{Action, Reach};

/// The worst of a deployment that gives the agent a log too.
const LOG_DANGER: &str = "The log can contain secrets.";

/// The worst that `action` can do, in red, or that it only reads. `logs` is whether a
/// deployment gives the agent a log too.
fn warning(action: &Action, logs: bool) -> Html {
    html! {
        @if let Some(danger) = action.danger() {
            p.danger-note {
                strong {
                    (icon(14, "2.4", &warning_icon()))
                    span { (danger) @if logs { " " (LOG_DANGER) } }
                }
            }
        } @else {
            (read_only_badge())
            @if let Some(note) = action.note() { p.detail { (note) } }
        }
    }
}

/// [`warning`], and what else there is to know of any call of `action`, or of a rule for it on
/// `resource`.
pub(super) fn whole_warning(action: &Action, resource: Option<&str>, logs: bool) -> Html {
    html! {
        (warning(action, logs))
        @if let Some(more) = action.more(resource) { p.detail { (more) } }
    }
}

/// [`whole_warning`] of a stored call.
pub(super) fn stored_warning(call: &OperationAccess) -> Html {
    whole_warning(&Action::of(call), None, call.logs)
}

/// [`warning`] of a stored call in plain text, for History, where nothing can be decided.
pub(super) fn past_warning(call: &OperationAccess) -> Html {
    let action = Action::of(call);
    html! {
        span.detail {
            (action.danger().unwrap_or("Read-only"))
            @if let Some(note) = action.note() { ". " (note) }
            @if call.logs { " " (LOG_DANGER) }
        }
    }
}

/// What one call of `action` does, to `job` if its body names one, as a line of its own.
fn does(action: &Action, job: Option<&str>) -> Html {
    let (said, job) = action.does(job);
    let (first, rest) = said.split_at(1);
    html! {
        span {
            (first.to_ascii_uppercase()) (rest)
            @if let Some(job) = job { " " bdi { (job) } }
        }
    }
}

/// The namespace and the region that a call names, unless it is not held to them at all, or its
/// tailnet.
fn place(provider: &Provider, reach: Reach) -> Html {
    let (namespace, region) = match provider {
        Provider::Nomad { namespace, region } => (namespace, region),
        Provider::Tailscale { tailnet } => return html! { "Tailnet " bdi { (tailnet) } },
    };
    html! {
        @if reach == Reach::Cluster {
            "Region " bdi { (region) }
        } @else {
            @if namespace == "*" { "All namespaces" } @else { "Namespace " bdi { (namespace) } }
            @if reach == Reach::EveryRegion {
                " · every region"
            } @else {
                " · region " bdi { (region) }
            }
        }
    }
}

/// What the owner is told of [`Reach::OfCredential`], under the tailnet of the target.
pub(super) const OTHER_TAILNET: &str = "The credential can be for another tailnet.";

/// What may not limit a call although [`place`] names it.
const fn unchecked(reach: Reach) -> Option<&'static str> {
    match reach {
        Reach::ById => Some("Nomad finds it by ID and does not check this namespace."),
        Reach::ByIdInAnyRegion => {
            Some("Nomad finds it by ID and does not check this namespace, nor always the region.")
        }
        Reach::OfCredential => Some(OTHER_TAILNET),
        Reach::Unknown => Some("Warden cannot tell whether that limits it."),
        Reach::Namespace | Reach::EveryRegion | Reach::Cluster | Reach::Tailnet => None,
    }
}

/// Characters of the names in the question and in [`target`], and of the call, that surely fit
/// above the decision panel together, on a screen of 320 × 568 and under the longest warning.
const SEEN_WHOLE: usize = 64;

/// Characters of these names alone that leave room above that panel for the line that says how
/// long the call is.
const SEEN_NAMES: usize = 52;

/// The method and path of the registration that follows the plan of a deployment.
const REGISTRATION: &str = "PUT /v1/jobs";

/// Characters by which both limits are lower when [`unchecked`] adds its lines to [`target`].
const UNCHECKED: usize = 8;

/// Characters of the name of an agent or a target. The question has them in large type, where an
/// `m` or a `w` is about as wide as two others. Neither name has capitals.
fn asked(name: &str) -> usize {
    name.len() + name.matches(['m', 'w']).count()
}

/// Characters of the names above the call, of its agent and what it targets, with the room
/// that the note of [`unchecked`] takes there.
fn names(access: &OperationAccess, review: &Review) -> usize {
    let (place, within) = match &access.provider {
        Provider::Nomad { namespace, region } => (namespace.as_str(), region.as_str()),
        Provider::Tailscale { tailnet } => (tailnet.as_str(), ""),
    };
    let job = review.job.as_deref().unwrap_or_default();
    let note = unchecked(review.permission.action.reach()).map_or(0, |_| UNCHECKED);
    let question = asked(review.agent().as_str()) + asked(access.target.as_str());
    let names = [place, within, job].map(|name| name.chars().count());
    question + names.iter().sum::<usize>() + note
}

/// Whether the names are so long that a pinned decision panel could cover them, or the line
/// below them. The panel then follows the rest of the page instead.
pub(super) fn unpins(access: &OperationAccess, review: &Review) -> bool {
    names(access, review) > SEEN_NAMES
}

/// What approving allows, with the `reason` for it. The agent writes the call and the reason,
/// and a long one pushes what follows off a phone's screen: warden's own words come first.
pub(super) fn request(access: &OperationAccess, review: &Review, reason: &Html) -> Html {
    let logs = review.deployment_log().is_some();
    html! {
        (warning(&review.permission.action, logs))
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
/// out of sight. What its body asks of a key is a part of it.
fn target(access: &OperationAccess, review: &Review) -> Html {
    let reach = review.permission.action.reach();
    let registration = if review.deployment() {
        REGISTRATION.len()
    } else {
        0
    };
    let quoted = if review.permission.action.quotes_body() {
        review.effects.chars().count()
    } else {
        0
    };
    let length = review.line.chars().count() + registration + quoted;
    html! {
        div.field.target {
            span {
                (place(&access.provider, reach))
                @if let Some(job) = &review.job { " · job " bdi { (job) } }
            }
            @if let Some(said) = unchecked(reach) { span.detail { (said) } }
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
fn scope(call: &OperationAccess, reach: Reach) -> Html {
    html! {
        span.detail { (place(&call.provider, reach)) " · repo " bdi { (call.repository) } }
        @if let Some(said) = unchecked(reach) { span.detail { (said) } }
    }
}

/// The calls that approving allows, one line each: `line`, and the registration that follows
/// the plan of a deployment. The approval page also says how many reads follow.
fn lines(line: &Html, deployment: bool) -> Html {
    html! {
        code { (line) }
        @if deployment { code { (REGISTRATION) } }
    }
}

/// What is stored of the call. A long path is shortened, and [`whole_path`] has the rest.
pub(super) fn access(call: &OperationAccess) -> Html {
    let action = Action::of(call);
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
        (does(&action, call.job.as_deref()))
        (lines(&line, call.deployment))
        @if shortened.is_some() {
            span.detail { "This path is shortened. The details have all of it." }
        }
        (scope(call, action.reach()))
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
            (does(&review.permission.action, review.job.as_deref()))
            @if !review.effects.is_empty() { span { bdi { (review.effects) } } }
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
