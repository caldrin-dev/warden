//! The saved rules as the owner's lists show them, each with what ends or changes it.

use maud::{Html, html};

use super::super::{rule_ending, unreadable};
use super::call_card;
use super::{duration, identity, in_force, key_note, permission, without_its_key};
use crate::requests::automatic::{BoundKey, NEW_REQUEST_NEEDED, Rule, RuleTarget, UnreadableRule};
use crate::requests::is_unusable;

/// [`saved_rules`] of rules that can all be read, for page fixtures.
#[cfg(test)]
pub(in crate::approval) fn saved(rules: &[Rule], now: i64) -> Html {
    saved_rules(rules, &[], now)
}

/// The saved rules as the Access page lists them.
pub(in crate::approval) fn saved_rules(
    rules: &[Rule],
    unreadable: &[UnreadableRule],
    now: i64,
) -> Html {
    // As on the page that would change them.
    let changeable = !is_unusable(now) && unreadable.is_empty();
    html! {
        @if rules.is_empty() && unreadable.is_empty() {
            p.detail { "No saved rules." }
        } @else {
            (cards(rules, changeable, now))
            @for rule in unreadable { (unreadable::rule(rule)) }
            p.detail { "Revoking a grant leaves its rule in place." }
        }
        a.btn.ghost href="/automatic" { "Manage automatic approvals" }
    }
}

pub(in crate::approval) fn with_device_reads(
    saved: &Html,
    reads: &[(String, Option<(String, String)>)],
) -> Html {
    html! {
        (saved)
        @if !reads.is_empty() {
            h2 { "Operator-approved GETs" }
            p.detail { "These exact URLs are set on the broker. Removing a saved rule leaves them in place." }
            @for (agent, read) in reads {
                section.card {
                    @if let Some((secret, url)) = read {
                        strong { bdi { (agent) } " · " bdi { (secret) } }
                        p { "GET " code { bdi { (url) } } }
                    } @else {
                        span.chip { "Unreadable" }
                        strong { bdi { (agent) } }
                        p.detail { "This entry cannot be read, so it allows nothing." }
                    }
                }
            }
        }
    }
}

/// The rules, each with a way to end it and, if `changeable`, to change or enable it.
pub(super) fn cards(rules: &[Rule], changeable: bool, now: i64) -> Html {
    html! {
        @for rule in rules {
            // Over only by a usable clock: until then the rule can still be paused.
            @let enabled = in_force(rule.state == "enabled", &rule.scope, now);
            @match &rule.scope.target {
                RuleTarget::Call(covers) => (call_card::card(rule, covers, enabled)),
                RuleTarget::Installation { .. }
                | RuleTarget::Github(_)
                | RuleTarget::Exact(_)
                | RuleTarget::Operation(_)
                | RuleTarget::Releases(_) => (card(rule, changeable, enabled)),
            }
        }
    }
}

/// Why `rule` gives nothing now, if it does not, in a word or two.
pub(super) fn state_chip(rule: &Rule, enabled: bool) -> Html {
    html! {
        @if rule.key == BoundKey::Revoked {
            span.chip { (without_its_key(&rule.scope.target).0) }
        } @else if !enabled {
            span.chip {
                @match rule.state.as_str() {
                    "paused" => "Paused",
                    "enabled" => "Expired",
                    _ => "Needs review",
                }
            }
        }
    }
}

/// The card of a `rule` for an agent.
fn card(rule: &Rule, changeable: bool, enabled: bool) -> Html {
    html! {
        section.card.rule-card {
            (state_chip(rule, enabled))
            @if rule.asked_ahead { span.chip { "Asked ahead" } }
            @let earlier = rule.scope.target.has_earlier_reach() && rule.key != BoundKey::Revoked;
            (permission(&rule.scope, rule.releases_left()))
            (duration(&rule.scope))
            @if earlier { p.detail { "Saved before rules could cover every permission of the GitHub App. Other requests wait for you until you review this rule and save it again." } }
            (key_note(&rule.scope, rule.key, enabled))
            @if enabled && matches!(rule.scope.target, RuleTarget::Installation { .. }) {
                button.btn.deny type="button" data-stop-rule=(format!("/automatic/{}/pause", rule.id)) { "Turn off and revoke" }
            }
            @if rule.needs_new_request() { p.detail { (NEW_REQUEST_NEEDED) } }
            div.btns {
                @if changeable && rule.key != BoundKey::Revoked && !rule.needs_new_request() && !matches!(rule.scope.target, RuleTarget::Installation {file_owner: Some(_), ..}) {
                    a.btn.ghost href=(format!("/automatic?edit={}", rule.id)) {
                        @if !enabled { "Review and enable" } @else if earlier { "Review wider access" } @else { "Edit rule" }
                    }
                } @else if changeable && earlier {
                    // The entry of the configuration file, first on that page, leads to its review.
                    a.btn.ghost href="/automatic" { "Review wider access" }
                }
                button.btn.deny type="button" data-remove-rule=(rule.id) { "Remove rule" }
            }
            details {
                summary { "Rule details" }
                (identity(&rule.scope))
                a.btn.ghost href=(format!("/history?rule={}", rule.id)) { "View history" }
                @if enabled && !matches!(rule.scope.target, RuleTarget::Installation { .. }) {
                    button.btn.deny type="button" data-stop-rule=(format!("/automatic/{}/pause", rule.id)) {
                        "Pause rule and revoke"
                    }
                }
            }
            dialog.rule-confirm data-rule=(rule.id) aria-labelledby=(format!("remove-{}", rule.id)) {
                h2 id=(format!("remove-{}", rule.id)) { "Remove this rule?" }
                (permission(&rule.scope, rule.releases_left()))
                p { (rule_ending::before(Some(&rule.scope.target), &rule.scope.key_fingerprint)) }
                button.btn.deny type="button" data-stop-rule=(format!("/automatic/{}/delete", rule.id)) {
                    "Remove rule and revoke access"
                }
                form method="dialog" { button.btn.ghost { "Cancel" } }
                p.result role="status" {}
            }
        }
    }
}
