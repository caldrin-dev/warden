//! A call through `warden launch`: what is stored of it, on every page that lists requests,
//! and all of it on its approval page.

use http::Method;
use maud::{Html, html};
use warden_broker_proto::operation::{OperationAccess, Provider, Transport};

use super::{icon, read_only_badge, warning_icon};
use crate::api::launch::Review;
use crate::operation::nomad::{only_plans, only_reads, only_searches, reach};
use crate::operation::permission::Reach;
use crate::requests::history::{CallOutcome, Sent};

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
                @if returns_log { br; "It also returns a log, which can contain secrets." }
            }
        } @else if only_reads(&call.effects) {
            (read_only_badge())
        }
    }
}

/// Where a call goes and which checkout asks for it.
fn scope(call: &OperationAccess) -> Html {
    let Provider::Nomad { namespace, region } = &call.provider;
    let reach = reach(call.transport, &call.method, &call.path);
    html! {
        span.detail {
            @if namespace == "*" { "All namespaces" } @else { "Namespace " bdi { (namespace) } }
            " · region " bdi { (region) } " · repo " bdi { (call.repository) }
        }
        @match reach {
            Reach::ById => span.detail {
                "Nomad finds it by ID and does not check this namespace: it can be in any."
            },
            Reach::ByIdInAnyRegion => span.detail {
                "Nomad finds it by ID and does not check this namespace: it can be in any. It \
                 can also be in another region."
            },
            Reach::Namespace | Reach::Cluster | Reach::Unknown => {}
        }
    }
}

/// What is stored of the call.
pub(super) fn access(call: &OperationAccess) -> Html {
    html! {
        code { bdi.said { (call.summary()) } }
        span { bdi { (call.effects) } }
        (scope(call))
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

/// What became of an approved call, for History. Unanswered means that nobody knows whether
/// it took effect once nothing more can happen to it.
pub(super) fn outcome(call: &CallOutcome, deployment: bool) -> Html {
    let unanswered = if call.over {
        "outcome unknown: it may have been carried out"
    } else {
        "started, no answer yet"
    };
    let said = match (call.sent, call.registration) {
        (_, Sent::Unanswered) => format!("Registration {unanswered}"),
        (_, Sent::Answered) => {
            let unit = if call.reads == 1 { "read" } else { "reads" };
            format!("Registration completed, then {} {unit}", call.reads)
        }
        (Sent::No, _) if call.over => "Never sent".to_owned(),
        (Sent::No, _) => "Not sent yet".to_owned(),
        // Only an answered plan allows the registration. A plan itself changes nothing.
        (Sent::Unanswered, _) if deployment && call.over => {
            "Plan outcome unknown, job never registered".to_owned()
        }
        (Sent::Unanswered, _) if deployment => format!("Plan {unanswered}"),
        (Sent::Unanswered, _) => format!("Call {unanswered}"),
        (Sent::Answered, _) if deployment && call.over => {
            "Planned, job never registered".to_owned()
        }
        (Sent::Answered, _) if deployment => "Planned, not registered yet".to_owned(),
        (Sent::Answered, _) => "Completed".to_owned(),
    };
    html! { span { (said) } }
}

/// The call as it will be sent, what it does and what the agent gets back.
pub(super) fn call(access: &OperationAccess, review: &Review) -> Html {
    html! {
        div.field.tight {
            code { bdi.said { (review.line) } }
            @if review.deployment() { code { "PUT /v1/jobs" } }
            span { bdi { (review.effects) } }
            (scope(access))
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

/// Every byte that is not in [`call`], and the identities the approval is bound to.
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
