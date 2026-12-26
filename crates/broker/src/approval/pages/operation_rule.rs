//! What a rule for the calls of `warden launch` lets its agent do.

use maud::{Html, html};
use warden_broker_proto::AgentName;
use warden_broker_proto::operation::Provider;

use super::{icon, read_only_badge, warning_icon};
use crate::operation::permission::{Reach, Warning};
use crate::requests::automatic::OperationScope;

/// The permission as one sentence, where it applies and the worst it can do.
pub(super) fn permission(agent: &AgentName, scope: &OperationScope) -> Html {
    let Provider::Nomad { namespace, region } = &scope.provider;
    let action = &scope.permission.action;
    let (before, after) = action.words();
    let reach = action.reach();
    let everywhere = namespace == "*";
    // The rule is found by it, also where it does not limit what a call can do.
    let named = html! {
        "The rule is for calls that name "
        @if everywhere { "every namespace" } @else { "namespace " bdi { (namespace) } }
        "."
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
                Reach::Namespace if everywhere => " in every namespace",
                Reach::Namespace => { " in namespace " bdi { (namespace) } }
                Reach::AnyNamespace => " in any namespace",
                Reach::Cluster | Reach::Unknown => "",
            }
            @if scope.logs { ", and read one log of each deployment" }
        }
        p.detail {
            "On " bdi { (scope.target) } " · region " bdi { (region) }
            " · repo " bdi { (scope.repository) }
        }
        @match reach {
            Reach::AnyNamespace => p.detail {
                "Nomad finds these by ID, in whatever namespace they are. " (named)
            },
            Reach::Unknown | Reach::Cluster => p.detail { (named) },
            Reach::Namespace => {}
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
