//! A call through `warden launch`: what is stored of it, on every page that lists requests,
//! and all of it on its approval page.

use maud::{Html, html};
use warden_broker_proto::operation::{OperationAccess, Provider};

use crate::api::launch::Review;

/// What is stored of the call.
pub(super) fn access(call: &OperationAccess) -> Html {
    let Provider::Nomad { namespace, region } = &call.provider;
    html! {
        code { bdi { (call.summary()) } }
        span { (call.effects) }
        span.detail {
            "Repo " bdi { (call.repository) } " · region " bdi { (region) } " · "
            @if namespace == "*" { "all namespaces" } @else { "namespace " bdi { (namespace) } }
        }
    }
}

/// How much approving allows, where the other kinds have a window.
pub(super) fn extent(call: &OperationAccess) -> &'static str {
    if call.deployment {
        "One deployment"
    } else {
        "One call"
    }
}

/// The call as it will be sent, what it does and what the agent gets back.
pub(super) fn call(review: &Review) -> Html {
    html! {
        div.field.tight {
            strong { @if review.deployment() { "One deployment" } @else { "One call" } }
            code { bdi { (review.line) } }
            span { bdi { (review.effects) } }
            span.detail { "Returns " (review.disclosure) }
        }
        @if let Some(log) = review.deployment_log() {
            div.field.tight {
                strong { "Logs may contain secrets. " }
                span {
                    "One " bdi { (log.stream) } " log for task " bdi { (log.task) }
                    ", up to 1 MiB. Only the first allocation in a returned evaluation list is eligible. It may lack this task."
                }
            }
        }
        @if review.device_wide() {
            div.field.tight {
                strong { "Any process on this device can request access." }
                span.detail { "The caller supplies the project and repository labels." }
            }
        }
    }
}

/// Every byte that is not in [`call`], and the identities the approval is bound to.
pub(super) fn details(review: &Review) -> Html {
    let scope = review.op.scope();
    html! {
        details.disclosure {
            summary { "Headers and body" }
            div.field {
                span { "Escaped bytes" }
                code.request-bytes { bdi { (review.details.as_str()) } }
                span { "Sent to" } code { bdi { (review.origin()) } }
                span { "Project" } code { (scope.project) }
                span { "Session" } code { (scope.session) }
                span { "Launch" } code { (scope.generation) }
                span { "Digest" } code { (review.op.digest()) }
            }
        }
    }
}
