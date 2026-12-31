//! A call through `warden launch`: what is stored of it, on every page that lists requests,
//! and all of it on its approval page. What the call can do is said by its [`Action`] and its
//! [`Place`] alone.

use std::borrow::Cow;

use maud::{Html, html};
use warden_broker_proto::operation::{OperationAccess, Provider, Transport};

pub(super) use super::words::extent;
use super::words::{DEVICE_WIDE, LOG_DANGER, LOG_EXTENT, REGISTRATION, unchecked};
use super::{icon, modify_badge, read_only_badge, warning_icon};
use crate::api::launch::Review;
use crate::operation::permission::{Action, Place, Reach, Severity};

/// What `action` can do in `place`, the worst first and in red, or that it only reads. `logs` is
/// whether a deployment gives the agent a log too.
fn warning(action: &Action, place: &Place, logs: bool) -> Html {
    let warnings = action.warnings(place);
    let of = |severity| warnings.iter().filter(move |w| w.severity == severity);
    html! {
        @if of(Severity::Danger).next().is_some() {
            p.danger-note {
                @for danger in of(Severity::Danger) {
                    strong {
                        (icon(14, "2.4", &warning_icon()))
                        span { (danger.text) @if logs { " " (LOG_DANGER) } }
                    }
                }
            }
        }
        @for change in of(Severity::Change) { (modify_badge(&change.text)) }
        @for note in of(Severity::Note) { p.reads { (note.text) } }
        @if warnings.is_empty() {
            (read_only_badge())
            @if let Some(note) = action.note() { p.detail { (note) } }
        }
    }
}

/// [`warning`], and what else there is to know of any call of `action` in `place`, or of a rule for
/// it on `resource`.
pub(super) fn whole_warning(
    action: &Action,
    place: &Place,
    resource: Option<&str>,
    logs: bool,
) -> Html {
    html! {
        (warning(action, place, logs))
        @if let Some(more) = action.more(place, resource) { p.detail { (more) } }
    }
}

/// [`whole_warning`] of a stored call.
pub(super) fn stored_warning(call: &OperationAccess) -> Html {
    let action = Action::of(call);
    whole_warning(&action, &action.place(&call.provider), None, call.logs)
}

/// [`warning`] of a stored call in plain text, for History, where nothing can be decided.
pub(super) fn past_warning(call: &OperationAccess) -> Html {
    let action = Action::of(call);
    let warnings = action.warnings(&action.place(&call.provider));
    html! {
        span.detail {
            @for (index, warning) in warnings.iter().enumerate() {
                @if index > 0 { " " }
                (warning.text)
            }
            @if warnings.is_empty() { "Read-only" }
            @if let Some(note) = action.note() { ". " (note) }
            @if call.logs { " " (LOG_DANGER) }
        }
    }
}

/// What one call of `action` does, to `job` if its body names one, as a line of its own.
fn does(action: &Action, job: Option<&str>) -> Html {
    let (said, name) = action.does(job);
    does_to(said, name.as_deref(), false)
}

/// The line of [`does`], for a call that `said` tells of `name`, whose end is missing if
/// `shortened`.
fn does_to(said: &str, name: Option<&str>, shortened: bool) -> Html {
    let (first, rest) = said.split_at(1);
    html! {
        span {
            (first.to_ascii_uppercase()) (rest)
            @if let Some(name) = name { " " bdi { (name) } @if shortened { "…" } }
        }
    }
}

/// The start of the name of the operation of `action`, if a list has no room for all of it.
fn shortened_name(action: &Action) -> Option<String> {
    match action {
        Action::Aws(call) => call.shortened_name(),
        Action::Nomad(_) | Action::Tailscale(_) | Action::Cloudflare { .. } => None,
    }
}

/// The namespace and the region that a call names, unless it is not held to them at all, or its
/// tailnet.
fn place(provider: &Provider, reach: Reach) -> Html {
    let (namespace, region) = match provider {
        Provider::Nomad { namespace, region } => (namespace, region),
        Provider::Aws {
            account,
            role,
            region,
        } => {
            return html! {
                "AWS account " bdi { (account) } " · role " bdi { (role) }
                " · region " bdi { (region) }
            };
        }
        Provider::Tailscale { tailnet } => return html! { "Tailnet " bdi { (tailnet) } },
        Provider::Cloudflare { account } => {
            return html! { "Cloudflare account " bdi { (account) } };
        }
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

/// Characters of the names in the question and in [`target`], and of the call, that surely fit
/// above the decision panel together, on a screen of 320 × 568 and under the longest warning.
const SEEN_WHOLE: usize = 64;

/// Characters of these names alone that leave room above that panel for the line that says how
/// long the call is.
const SEEN_NAMES: usize = 52;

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
        Provider::Aws { role, region, .. } => (role.as_str(), region.as_str()),
        Provider::Tailscale { tailnet } => (tailnet.as_str(), ""),
        Provider::Cloudflare { account } => (account.as_str(), ""),
    };
    let job = review.job.as_deref().unwrap_or_default();
    let note = unchecked(review.permission.action.reach()).map_or(0, |_| UNCHECKED);
    let question = asked(review.agent().as_str()) + asked(access.target.as_str());
    let names = [place, within, job].map(|name| name.chars().count());
    question + names.iter().sum::<usize>() + note
}

/// Whether the names are so long that a pinned decision panel could cover them, or the line
/// below them. The panel then follows the rest of the page instead. So it does for AWS, where a
/// call can have several warnings, a long name and a body to read.
pub(super) fn unpins(access: &OperationAccess, review: &Review) -> bool {
    is_of_aws(review) || names(access, review) > SEEN_NAMES
}

/// Whether the line of the call can say little of it: most calls to AWS are a `POST /`, whose
/// operation and body tell what they do. The page then shows both.
const fn is_of_aws(review: &Review) -> bool {
    matches!(review.permission.action, Action::Aws(_))
}

/// What approving allows, with the `reason` for it. The agent writes the call and the reason,
/// and a long one pushes what follows off a phone's screen: warden's own words come first.
pub(super) fn request(access: &OperationAccess, review: &Review, reason: &Html) -> Html {
    let logs = review.deployment_log().is_some();
    let action = &review.permission.action;
    html! {
        (warning(action, &action.place(&access.provider), logs))
        (target(access, review))
        (call(review))
        (body(review))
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
        (body(review))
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
    let action = &review.permission.action;
    // The agent wrote the name of an operation that warden does not know, and it can be long.
    let (known, unknown) = match action {
        Action::Aws(call) if call.is_known() => (true, 0),
        Action::Aws(call) => (false, call.name().len()),
        Action::Nomad(_) | Action::Tailscale(_) | Action::Cloudflare { .. } => (false, 0),
    };
    let body = escaped_body(review).map_or(0, str::len);
    let length = review.line.chars().count() + registration + quoted + unknown + body;
    html! {
        div.field.target {
            @if known { (does(action, None)) }
            span {
                (place(&access.provider, reach))
                @if let Some(job) = &review.job { " · job " bdi { (job) } }
            }
            @if unknown > 0 { (does(action, None)) }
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
    let short_name = shortened_name(&action);
    let (said, name) = action.does(call.job.as_deref());
    let name = short_name.as_deref().map(Cow::Borrowed).or(name);
    html! {
        (does_to(said, name.as_deref(), short_name.is_some()))
        (lines(&line, call.deployment))
        @if shortened.is_some() {
            span.detail { "This path is shortened. The details have all of it." }
        } @else if short_name.is_some() {
            span.detail { "This name is shortened. The details have all of it." }
        }
        (scope(call, action.reach()))
    }
}

/// The whole path and the whole name of the operation, for the details of a list whose [`access`]
/// shows the start of it.
pub(super) fn whole_path(call: &OperationAccess) -> Html {
    let action = Action::of(call);
    html! {
        @if shortened_name(&action).is_some() {
            @let (_, name) = action.does(None);
            div { "Whole operation " code { bdi.said { (name.unwrap_or_default()) } } }
        }
        @if call.shortened_path().is_some() {
            div { "Whole path " code { bdi.said { (call.path) } } }
        }
    }
}

/// The call as it will be sent, with its query.
fn call(review: &Review) -> Html {
    let line = html! { bdi.said { (review.line) } };
    html! {
        div.field.tight { (lines(&line, review.deployment())) }
    }
}

/// Longest part of a body that the page of a call to AWS shows before its details, in bytes.
const SEEN_BODY: usize = 1000;

/// The body of a call to AWS as the details have it, escaped or in Base64. `None` if it has none.
fn escaped_body(review: &Review) -> Option<&str> {
    // Each header is on a line of its own, with a name in lower case, and the body is on the last.
    let last = review
        .details
        .lines()
        .filter(|_| is_of_aws(review))
        .last()?;
    let (_, body) = last.strip_prefix("Body")?.split_once(": ")?;
    Some(body).filter(|body| !body.is_empty())
}

/// What a call to AWS says beside its line: its body, or the start of a long one.
fn body(review: &Review) -> Html {
    html! {
        @if let Some(body) = escaped_body(review) {
            @let start = body.get(..SEEN_BODY).filter(|start| start.len() < body.len());
            div.field.tight {
                span { "Its body, escaped" }
                code.request-bytes { bdi { (start.unwrap_or(body)) } @if start.is_some() { "…" } }
                @if start.is_some() {
                    span.detail { "This body is shortened. Technical details have all of it." }
                }
            }
        }
    }
}

/// What the call does and what the agent gets back.
fn consequences(access: &OperationAccess, review: &Review) -> Html {
    html! {
        div.field.tight {
            @if !is_of_aws(review) {
                (does(&review.permission.action, review.job.as_deref()))
            }
            @if !review.effects.is_empty() { span { bdi { (review.effects) } } }
            span.detail { "Repo " bdi { (access.repository) } }
        }
        div.field.tight {
            strong { "The agent gets back" }
            span { (review.disclosure) }
            @if let Some(log) = review.deployment_log() {
                span {
                    "Also one " bdi { (log.stream) } " log of task " bdi { (log.task) }
                    (LOG_EXTENT)
                }
            }
        }
        @if review.device_wide() {
            div.field.tight {
                @let [who, what_it_says] = DEVICE_WIDE;
                strong { (who) }
                span.detail { (what_it_says) }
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
