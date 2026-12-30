//! What the pages say of a rule for the next releases of a repository. The owner sees none of them
//! before it is made, so the page says that beside what each one does.

use maud::{Html, html};
use warden_broker_proto::AgentName;
use warden_broker_proto::release::ReleaseCount;

use super::{icon, warning_icon};
use crate::requests::ReleaseSettings;
use crate::requests::automatic::ReleasesScope;

/// What a rule of `scope` lets `agent` do. `left` is how many releases a saved one can still
/// approve.
pub(super) fn permission(agent: &AgentName, scope: &ReleasesScope, left: Option<u8>) -> Html {
    html! {
        h2 { bdi { (agent) } " can release " bdi { (scope.repository) } }
        p {
            @match (left, scope.count.get()) {
                (Some(left), count) => { (left) " of " (count) " releases left" }
                (None, 1) => "The next release",
                (None, count) => { "The next " (count) " releases" }
            }
        }
        p.detail {
            "Each one: sign and create the tag"
            @if let Some(pattern) = &scope.manifest { ", sign " code { bdi { (pattern) } } }
            @if scope.publish { ", publish the draft" }
            "."
        }
        p.detail {
            "Only commits on the default branch. Key " code { (scope.key_fingerprint) } "."
        }
        (warning(agent))
    }
}

/// What signs the releases of a rule of `scope` with `settings`: the key and the name on the tags.
pub(super) fn identity(scope: &ReleasesScope, settings: &ReleaseSettings) -> Html {
    html! {
        p.detail { "Signing key " code { (scope.key_fingerprint) } }
        p.detail {
            "Tagger " bdi { (settings.tagger_name) } " " code { bdi { (settings.tagger_email) } }
        }
    }
}

/// The field for how many releases the rule of `scope` approves from now on. `left` is as in
/// [`permission`].
pub(super) fn number(scope: &ReleasesScope, left: Option<u8>) -> Html {
    let (min, max) = (ReleaseCount::MIN.get(), ReleaseCount::MAX.get());
    let shown = left.unwrap_or_else(|| scope.count.get()).max(min);
    html! {
        label.label for="rule-releases" { "Releases left from now on" }
        input #rule-releases name="releases" type="number" min=(min) max=(max) required
            value=(shown);
    }
}

/// What saving a new version does to the releases that the rule already approved.
pub(super) fn ends_grants() -> Html {
    html! {
        p.warning {
            "Saving this ends the release grants that the rule gave. A release in progress \
             stops, and its remaining steps need your approval."
        }
    }
}

/// The red warning that the owner agrees to releases of `agent` that nobody can show yet.
pub(super) fn warning(agent: &AgentName) -> Html {
    html! {
        div.sensitive-note role="note" {
            strong {
                (icon(14, "2.4", &warning_icon()))
                "You will not see a release before it is made"
            }
            p {
                "Not its version, its commit or its changelog. Whatever reaches the default \
                 branch can be released by " bdi { (agent) } " until this ends. A published \
                 release cannot be recalled."
            }
        }
    }
}
