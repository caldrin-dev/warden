//! What a rule for the calls of `warden launch` lets its agent do.

use maud::{Html, html};
use warden_broker_proto::AgentName;

use super::{icon, read_only_badge, warning_icon};
use crate::operation::permission::{Reach, Warning};
use crate::requests::automatic::OperationScope;

/// The permission as one sentence, where it applies and the worst it can do.
pub(super) fn permission(agent: &AgentName, scope: &OperationScope) -> Html {
    let action = &scope.permission.action;
    let (before, after) = action.words();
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
                Reach::Namespace => { " in " (namespace) }
                Reach::ById | Reach::ByIdInAnyRegion => { " of " (namespace) }
                Reach::Cluster | Reach::Unknown => "",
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
            Reach::Namespace | Reach::Cluster => {}
        }
        @if action.warning() == Warning::None {
            (read_only_badge())
        }
        @if let Some(danger) = action.danger() {
            p.danger-note {
                strong { (icon(14, "2.4", &warning_icon())) span { (danger) } }
                @if scope.logs { " Its logs can contain secrets." }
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
