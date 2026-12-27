//! What a rule for the calls of `warden launch` lets its agent do.

use maud::{Html, html};
use warden_broker_proto::AgentName;

use super::format::utc_parts;
use super::operation_details::warning;
use crate::operation::permission::Reach;
use crate::requests::automatic::{OperationScope, Rule};

/// The permission as one sentence, where it applies and the worst it can do.
pub(super) fn permission(agent: &AgentName, scope: &OperationScope) -> Html {
    let action = &scope.permission.action;
    let (before, after) = action.words().rule;
    let reach = action.reach();
    let namespace = html! {
        @match scope.place.namespace.as_deref() {
            Some("*") => "every namespace",
            Some(name) => { "namespace " bdi { (name) } }
            None => "any namespace",
        }
    };
    html! {
        h2 {
            bdi { (agent) } " can " (before)
            @if let Some((method, path)) = action.unclassified() {
                " " code { (method) " " bdi { (path) } }
            }
            @if let Some(resource) = &scope.permission.resource { " " bdi { (resource) } }
            @if !after.is_empty() { " " (after) }
            @match reach {
                Reach::Namespace | Reach::EveryRegion => { " in " (namespace) }
                Reach::ById => { " of " (namespace) }
                Reach::ByIdInAnyRegion => { " of " (namespace) " and any region" }
                Reach::Cluster | Reach::Tailnet | Reach::Unknown => "",
            }
            @if scope.logs { ", and read one log of each deployment" }
        }
        p.detail {
            "On " bdi { (scope.target) }
            @if let Some(region) = &scope.place.region { " · region " bdi { (region) } }
            " · repo " bdi { (scope.repository) }
        }
        @match reach {
            Reach::ById => p.detail {
                "Nomad finds it by ID, whatever namespace the call names."
            },
            Reach::ByIdInAnyRegion => p.detail {
                "Nomad finds it by ID, whatever namespace the call names. It can also be in \
                 another region than the call names."
            },
            Reach::Unknown => p.detail {
                "The rule is for calls that name " (namespace) " and this region. Warden cannot \
                 tell whether that limits them."
            },
            Reach::Namespace | Reach::EveryRegion | Reach::Cluster | Reach::Tailnet => {}
        }
        (warning(action, scope.logs))
    }
}

/// Which saved rule approving a permission replaces, if there is one for the same calls.
pub(super) fn replaced(rule: Option<&Rule>) -> Html {
    html! {
        @if let Some(rule) = rule {
            p.detail.replaced-rule {
                "Approving this replaces your rule for the same calls, which "
                @if rule.needs_review() {
                    "needs your review."
                } @else if !rule.is_enabled() {
                    "is paused."
                } @else if let Some(end) = rule.scope.expires_at {
                    @let (date, time) = utc_parts(end);
                    "has the end date " (date) " " (time) "."
                } @else {
                    "has no end date."
                }
                " Calls that it approved and that have not finished end."
            }
        }
    }
}

/// What the rule is bound to beyond what [`permission`] shows.
pub(super) fn identity(scope: &OperationScope) -> Html {
    html! {
        p.detail { "Sent to " code { bdi { (scope.origin) } } }
        p.detail { "Project " code { (scope.project) } }
        p.detail { "Launcher policy version " (scope.policy_revision) }
    }
}
