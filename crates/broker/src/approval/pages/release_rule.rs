//! What the pages say of a rule for the next releases of a repository. The owner sees none of them
//! before it is made, so the page says that beside what each one does.

use maud::{Html, html};
use warden_broker_proto::AgentName;
use warden_broker_proto::release::ReleaseCount;

use super::automatic::plain_token_note;
use super::format::utc_parts;
use super::{icon, warning_icon};
use crate::requests::automatic::{ReleasePermissionTerms, ReleasesScope, Rule, RuleTarget};
use crate::requests::{ReleaseSettings, over_by};

/// What a rule of `scope` lets `agent` do. `left` is how many releases a saved one can still
/// approve.
pub(super) fn permission(agent: &AgentName, scope: &ReleasesScope, left: Option<u8>) -> Html {
    html! {
        h2 { bdi { (agent) } " can release " bdi { (scope.repository) } }
        p {
            @match left {
                Some(left) => { (left) " of " (scope.count.get()) " releases left" }
                None => (next(scope.count)),
            }
        }
        (covered(scope))
        (warning(agent))
    }
}

/// What approving a request of `agent` for `terms` lets it do. The warnings come before the steps,
/// which a phone can push out of sight.
pub(super) fn request(agent: &AgentName, terms: &ReleasePermissionTerms) -> Html {
    let scope = &terms.scope;
    html! {
        // The script follows the field for the number here.
        h2 {
            span.release-words data-ended-words="The next releases" { (next(scope.count)) }
            " of " bdi { (scope.repository) }
        }
        (request_warnings(agent, terms))
        (covered(scope))
    }
}

/// All that a request of `agent` for `terms` has to warn of.
pub(super) fn request_warnings(agent: &AgentName, terms: &ReleasePermissionTerms) -> Html {
    html! {
        (warning(agent))
        @if terms.uses_plain_token() { (plain_token_note()) }
    }
}

fn next(count: ReleaseCount) -> Html {
    html! {
        @match count.get() {
            1 => "The next release",
            count => { "The next " (count) " releases" }
        }
    }
}

/// What each release of `scope` does, and which commits count.
fn covered(scope: &ReleasesScope) -> Html {
    html! {
        p.detail {
            "Each one: sign and create the tag"
            @if let Some(pattern) = &scope.manifest { ", sign " code { bdi { (pattern) } } }
            @if scope.publish { ", publish the draft" }
            "."
        }
        p.detail {
            "Only commits on the default branch. Key " code { (scope.key_fingerprint) } "."
        }
    }
}

/// What approving replaces, with what that rule had left unless it ended by `now`.
pub(super) fn replaced(rule: Option<&Rule>, now: i64) -> Html {
    html! {
        @if let Some(rule) = rule {
            @let end = rule.scope.expires_at.map(|end| (end <= over_by(now), utc_parts(end)));
            p.detail.replaced-rule {
                "Approving this replaces your rule for this repository"
                @if let Some((true, (date, time))) = &end {
                    ", which ended " (date) " " (time)
                } @else if let (RuleTarget::Releases(old), Some(left)) =
                    (&rule.scope.target, rule.releases_left())
                {
                    ", which "
                    @if rule.needs_review() { "needs your review and " }
                    @else if !rule.is_enabled() { "is paused and " }
                    "has " (left) " of " (old.count.get()) " releases left"
                    @if let Some((false, (date, time))) = &end && rule.is_enabled() {
                        " and ends " (date) " " (time)
                    }
                }
                ". Nothing carries over. Release grants that it gave end: a release in progress \
                 stops, and its remaining steps need your approval."
            }
        }
    }
}

/// The number of releases, which the owner can change. The script takes this away once nothing is
/// left to decide.
pub(super) fn count_field(asked: ReleaseCount) -> Html {
    let (min, max) = (ReleaseCount::MIN.get(), ReleaseCount::MAX.get());
    html! {
        div.release-number {
            div.window-field {
                label.label for="release-count" { "Releases" }
                input #release-count type="number" min=(min) max=(max) required value=(asked.get())
                    autocomplete="off" aria-describedby="release-range";
            }
            p.detail #release-range { "From " (min) " to " (max) "." }
        }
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
fn warning(agent: &AgentName) -> Html {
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
