//! The card of a saved rule for the calls of a trusted app: what goes on without asking, where, and
//! until when, with what stops it. Such a rule is saved only with a call, so nothing here changes it
//! or enables it again, and the card of a stopped one says how to get it back.

use maud::{Html, html};

use super::super::{call_rule, end_date, rule_ending};
use super::cards::state_chip;
use super::{identity, key_note};
use crate::launcher::words::{
    FROM_LAUNCHER, TitlePart, UNTIL_YOU_REMOVE, USE_AGAIN, rule_lets, rule_limits, rule_reveals,
    rule_title, rule_where,
};
use crate::requests::automatic::{BoundKey, CallPermission, CallScope, Rule, RuleScope};

/// The card of `rule`, which `covers` calls and is `enabled` or stopped.
pub(super) fn card(rule: &Rule, covers: &CallScope, enabled: bool) -> Html {
    let (id, scope) = (&rule.id, &rule.scope);
    let title = title(&covers.permission);
    let is_on = enabled && rule.key == BoundKey::Live;
    html! {
        section.card.rule-card {
            (state_chip(rule, enabled))
            h2 { (title) }
            (place(rule, covers))
            @if is_on {
                @if let Some((what, more)) = rule_reveals(&covers.permission) {
                    (call_rule::danger(&what, more))
                }
                p.detail { "For " bdi { (scope.agent) } " · " (until(scope)) }
            } @else {
                p.detail { "For " bdi { (scope.agent) } }
                (key_note(scope, rule.key, false))
                @if rule.key != BoundKey::Revoked { p.detail { (USE_AGAIN) } }
            }
            div.btns {
                @if enabled && rule.key != BoundKey::Revoked {
                    button.btn.ghost type="button" data-stop-rule=(format!("/automatic/{id}/pause")) { "Pause" }
                }
                button.btn.deny type="button" data-remove-rule=(id) { "Remove" }
            }
            details {
                summary { "Details" }
                p { (rule_lets(&scope.agent, covers)) "." }
                ul { @for limit in rule_limits(covers) { li { (limit) } } }
                (identity(scope))
                a.text-link href=(format!("/history?rule={id}")) { "View history" }
            }
            dialog.rule-confirm data-rule=(id) aria-labelledby=(format!("remove-{id}")) {
                h2 id=(format!("remove-{id}")) { "Remove this rule?" }
                p { strong { (title) } }
                (place(rule, covers))
                p { (rule_ending::before(Some(&scope.target), &scope.key_fingerprint)) }
                button.btn.deny type="button" data-stop-rule=(format!("/automatic/{id}/delete")) { "Remove rule" }
                form method="dialog" { button.btn.ghost { "Cancel" } }
                p.result role="status" {}
            }
        }
    }
}

/// For which sessions the rule is.
fn place(rule: &Rule, covers: &CallScope) -> Html {
    let (before, name, after) = rule_where(&covers.reach, rule.label.as_deref());
    html! {
        p {
            (before)
            @if let Some(name) = name { " " bdi.said { (name) } " " (FROM_LAUNCHER) }
            (after)
        }
    }
}

/// What the rule lets the app do, with each name whole on its line.
fn title(permission: &CallPermission) -> Html {
    html! {
        @for part in rule_title(permission) {
            @match part {
                TitlePart::Said(words) => (words),
                TitlePart::Name(name) => bdi.name { (name) },
            }
        }
    }
}

fn until(scope: &RuleScope) -> Html {
    html! {
        @if let Some(end) = scope.expires_at { "Until " (end_date(end)) }
        @else { (UNTIL_YOU_REMOVE) }
    }
}
