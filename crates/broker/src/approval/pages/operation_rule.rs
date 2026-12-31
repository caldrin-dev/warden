//! What a rule for the calls of `warden launch` lets its agent do.

use maud::{Html, html};
use warden_broker_proto::AgentName;

use super::format::utc_parts;
use super::operation_details::whole_warning;
use super::words::OTHER_TAILNET;
use crate::operation::permission::{Action, Reach};
use crate::requests::automatic::{OperationScope, Rule};

/// Longest name in the sentence of a rule that leaves the warning below it in sight on a phone, in
/// bytes. It is the longest name of a job. The agent chooses a path or the line of a key, and
/// either can be longer.
const SEEN_ABOVE_WARNING: usize = 128;

/// The permission as one sentence, where it applies and the worst it can do. The worst comes first
/// if the sentence is long.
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
    let resource = scope.permission.resource.as_deref();
    let named = resource.or(action.unclassified().map(|(_, path)| path));
    let operation = match action {
        Action::Aws(call) => Some(call.operation.as_str()),
        Action::Nomad(_) | Action::Tailscale(_) | Action::Cloudflare { .. } => None,
    };
    let long = named
        .or(operation)
        .is_some_and(|name| name.len() > SEEN_ABOVE_WARNING);
    let warning = whole_warning(action, &scope.place, resource, scope.logs);
    if let Action::Aws(call) = action {
        return html! {
            @if long { (warning) (place(scope)) }
            h2 {
                bdi { (agent) } " can " (before) " " bdi { (call.name()) } " " (after) " in "
                bdi { (scope.place.region.as_deref().unwrap_or_default()) }
                ", on anything the role "
                bdi { (scope.place.role.as_deref().unwrap_or_default()) } " can reach"
            }
            @if !long { (place(scope)) (warning) }
            p.detail { (call.covers()) }
        };
    }
    html! {
        @if long { (warning) }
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
                Reach::Cluster | Reach::Role | Reach::Tailnet | Reach::OfCredential
                | Reach::Unknown => "",
            }
            @if scope.logs { ", and read one log of each deployment" }
        }
        (place(scope))
        @match reach {
            Reach::ById => p.detail {
                "Nomad finds it by ID, whatever namespace the call names."
            },
            Reach::ByIdInAnyRegion => p.detail {
                "Nomad finds it by ID, whatever namespace the call names. It can also be in \
                 another region than the call names."
            },
            Reach::OfCredential => p.detail { (OTHER_TAILNET) },
            Reach::Unknown => p.detail {
                "The rule is for calls that name " (namespace) " and this region. Warden cannot \
                 tell whether that limits them."
            },
            Reach::Namespace | Reach::EveryRegion | Reach::Cluster | Reach::Role
            | Reach::Tailnet => {}
        }
        @if !long { (warning) }
    }
}

/// The target of a rule, and what else limits where its calls go.
fn place(scope: &OperationScope) -> Html {
    let place = &scope.place;
    html! {
        p.detail {
            "On " bdi { (scope.target) }
            @if let Some(account) = &place.account { " · AWS account " bdi { (account) } }
            @if let Some(role) = &place.role { " · role " bdi { (role) } }
            @if let Some(region) = &place.region { " · region " bdi { (region) } }
            @if let Some(tailnet) = &place.tailnet { " · tailnet " bdi { (tailnet) } }
            " · repo " bdi { (scope.repository) }
        }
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
