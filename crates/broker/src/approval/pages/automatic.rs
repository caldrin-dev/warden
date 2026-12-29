//! Passkey-bound review and management of remembered permissions.
use maud::{Html, html};
use warden_broker_proto::github_permissions::PermissionSet;
use warden_broker_proto::{Access, Id, Window};

use super::{
    Nav, call_rule, icon, layout, operation_details, operation_rule, rule_changes, utc_parts,
    warning_icon, window_words,
};
use crate::agents::AgentInfo;
use crate::launcher::words::{
    APP_REMOVED, NEW_KEY_GETS_NOTHING, REMOVED_APP_GETS_NOTHING, rule_lets,
};
use crate::requests::automatic::{
    BoundKey, CallPermission, ExactDetails, InstallationPermissions, NEW_REQUEST_NEEDED, Rule,
    RulePlan, RuleScope, RuleTarget, RuleVersion, UnreadableRule,
};
use crate::requests::{Destination, LinkedRule, PendingView, is_unusable, over_by};

/// The link to the version of the rule behind a decision.
pub(super) fn version_link(linked: &LinkedRule) -> Html {
    html! {
        a href=(format!("/automatic/{}/versions/{}", linked.rule, linked.revision)) {
            "Rule version " (linked.revision)
        }
    }
}

/// What Access says of the rule behind a grant or a call: it `approved` that without asking the
/// owner, or the owner saved it with the approval.
pub(super) fn mark(linked: &LinkedRule, approved: bool) -> Html {
    html! {
        span.chip { @if approved { "Auto-approved" } @else { "Rule linked" } }
        (version_link(linked))
    }
}

/// The page by a usable clock, with everything it needs read; else see [`stoppable`].
pub(in crate::approval) fn page(
    rules: &[Rule],
    agents: &[AgentInfo],
    edit: Option<&Rule>,
    now: i64,
    entries: Option<&[crate::requests::automatic::FileEntry]>,
) -> Html {
    let scope = edit.map(|rule| &rule.scope);
    let content = html! {
        main.wide {
            h1 { "Automatic approvals" }
            a.text-link href="/grants" { "Back to Access" }
            @if let Some(rows) = entries {
                @if rows.is_empty() {
                    p.detail { "GitHub installation approvals are off. No active entries in the broker file." }
                }
                @for (index, entry) in rows.iter().enumerate() {
                    @let approved = rules.iter().any(|r| r.state == "enabled" && entry.is_saved_as(&r.scope));
                    section.card {
                            p.label { @if approved { "GitHub · Saved" } @else { "GitHub · Review needed" } }
                            h2 { (entry.agent) " · " (entry.owner) }
                            p.detail { "From the broker configuration · 15 minutes per grant" }
                            a.btn.ghost href=(format!("/automatic?review={index}")) { @if approved { "Review binding" } @else { "Review increase" } }
                    }
                }
            } @else if edit.is_none() {
                details.card.rule-config {
                    summary { "GitHub approvals" }
                    form.rule-form action="/automatic/review" method="get" {
                        p.detail { "Applies to all current and future repositories in one installation." }
                        label.label for="installation-agent" { "Agent or device" }
                        select #installation-agent name="agent" required { (agent_options(agents)) }
                        input type="hidden" name="repositories" value="";
                        label.label for="installation" { "GitHub owner to look up the installation" }
                        input #installation name="installation" required spellcheck="false" autocapitalize="off";
                        label.label for="installation-mode" { "Automatic approvals" }
                        select #installation-mode name="scheduled" {
                            option value="selected" { "Selected only" }
                            option value="all" { "Allow all, now and later" }
                        }
                        (picker(true))
                        p.detail { "Allow all covers current and future permissions, including administration and workflow changes within broker and App limits. Selected rules stay active when you turn off Allow all." }
                        input type="hidden" name="cap" value="15m";
                        button.btn.ghost.all-review type="submit" { "Review all permissions" }
                    }
                }
            }
            details.card.rule-config open[edit.is_some() || (entries.is_none() && rules.is_empty())] {
                summary { @if edit.is_some() { "Edit limits" } @else if entries.is_some() { "Repository-specific rules" } @else { "Add a GitHub rule" } }
                form.rule-form action="/automatic/review" method="get" {
                    @if let Some(rule) = edit {
                        (permission(&rule.scope))
                        @if rule.needs_review() {
                            p.detail { "This is the access as you saved it. The next page shows what changed since." }
                        }
                        @if rule.scope.target.has_earlier_reach() {
                            p.detail { "Saving this rule again also lets it cover more. The next page shows what." }
                        }
                        input type="hidden" name="replace" value=(rule.id);
                        input type="hidden" name="agent" value=(rule.scope.agent);
                        input type="hidden" name="repositories" value="";
                        input type="hidden" name="extras" value="";
                    } @else {
                        label.label for="rule-agent" { "Agent or device" }
                        select #rule-agent name="agent" required { (agent_options(agents)) }
                        label.label for="rule-repositories" { "Repositories" }
                        input #rule-repositories name="repositories" type="text" required placeholder="owner/repo" spellcheck="false" autocapitalize="off";
                        p.detail { "One rule per repository, up to ten." }
                        label.label for="rule-mode" { "GitHub access" }
                        select #rule-mode name="scheduled" {
                            option value="" { "Defaults and extras" }
                            option value="reviews" { "Read · PRs and checks" }
                            option value="issues" { "Read · PRs, checks, issues" }
                        }
                        p.detail.read-help { "Scheduled reads stop when the rule ends. No write access." }
                    }
                    (limits(scope))
                    @if edit.is_none() { (picker(false)) }
                    button.btn.ghost type="submit" {
                        @if edit.is_none() { "Review without extras" } @else { "Review rule" }
                    }
                }
            }
            @if edit.is_none() { (cards(rules, true, now)) }
            p.result #result role="status" {}
        }
    };
    layout("Automatic approvals", Some(Nav::Automatic), true, &content)
}

/// The agents that a rule can be for.
fn agent_options(agents: &[AgentInfo]) -> Html {
    html! {
        @for agent in agents.iter().filter(|agent| agent.revoked_at.is_none()) {
            option value=(agent.name) { (agent.name) }
        }
    }
}

/// What a rule means for an agent that has a bearer key. Such a rule can be used by whoever
/// copies the key, which warden cannot tell from the agent.
fn token_warning(scope: &RuleScope) -> Html {
    html! {
        @if scope.uses_plain_token() {
            p.danger-note {
                strong {
                    (icon(14, "2.4", &warning_icon()))
                    span { "This agent uses a plain token." }
                }
                " Whoever copies it gets what this rule allows without asking you; to end \
                 that, remove the rule or revoke the agent."
            }
        }
    }
}

/// Whether an `enabled` rule still gives access at `now`: its own end may have passed.
fn in_force(enabled: bool, scope: &RuleScope, now: i64) -> bool {
    enabled && scope.expires_at.is_none_or(|end| end > over_by(now))
}

/// What a saved rule, or a version of one, means for the key that its agent has now: the
/// warning of a plain token while that key gets the access, and else that it gives nothing.
/// Of a rule that is not `in_force`, whoever shows it says why.
fn key_note(scope: &RuleScope, key: BoundKey, in_force: bool) -> Html {
    let (_, revoked, replaced) = without_its_key(&scope.target);
    match key {
        BoundKey::Live if in_force => token_warning(scope),
        BoundKey::Live => html! {},
        BoundKey::Replaced => html! { p.detail { (replaced) } },
        BoundKey::Revoked => html! { p.detail { (revoked) } },
    }
}

/// What is said of a rule for `target` whose agent or app is gone, in short and in a sentence, and
/// of one whose agent or app has a new key.
const fn without_its_key(target: &RuleTarget) -> (&'static str, &'static str, &'static str) {
    match target {
        RuleTarget::Installation { .. }
        | RuleTarget::Github(_)
        | RuleTarget::Exact(_)
        | RuleTarget::Operation(_) => (
            "Agent revoked",
            "This agent is revoked, so the rule gives nothing.",
            "The agent's key changed, so this gives nothing to the new key.",
        ),
        RuleTarget::Call(_) => (APP_REMOVED, REMOVED_APP_GETS_NOTHING, NEW_KEY_GETS_NOTHING),
    }
}

/// The page while the server's clock is wrong: no rule can be added, changed or
/// enabled, only paused or removed. So it is too when something it needs is `damaged`,
/// such as the `unreadable` rules.
pub(in crate::approval) fn stoppable(
    rules: &[Rule],
    unreadable: &[UnreadableRule],
    damaged: bool,
    now: i64,
) -> Html {
    let content = html! {
        main.wide {
            h1 { "Automatic approvals" }
            (super::server_clock::warning(now, "You can still pause or remove rules."))
            @if damaged {
                p.warning role="alert" {
                    strong { "Not everything here can be read. " }
                    "Until that is repaired on the server, this page cannot add or change \
                     rules. You can still pause or remove them. The server's log says what is \
                     damaged."
                }
            }
            a.text-link href="/grants" { "Back to Access" }
            @if rules.is_empty() && unreadable.is_empty() { p.detail { "No saved rules." } }
            (cards(rules, false, now))
            @for rule in unreadable { (super::unreadable::rule(rule)) }
            p.result #result role="status" {}
        }
    };
    layout("Automatic approvals", Some(Nav::Automatic), true, &content)
}

fn picker(installation: bool) -> Html {
    let id = if installation {
        "install-picker"
    } else {
        "repository-picker"
    };
    html! {
        input type="hidden" name="extras" value="" autocomplete="off";
        input type="hidden" name="catalogue_revision" value="" autocomplete="off";
        button.btn.ghost.picker-open type="button" aria-haspopup="dialog" aria-controls=(id) {
            @if installation { "Choose GitHub permissions" } @else { "Add GitHub permissions" }
        }
        dialog.github-picker id=(id) aria-labelledby=(format!("{id}-title")) {
            div.picker-layout {
                div.picker-top {
                    div.picker-line {
                        h2 id=(format!("{id}-title")) { "GitHub approval" }
                        button.picker-close type="button" { "Cancel" }
                    }
                    div.picker-line {
                        div { strong.picker-target {} p.detail.picker-agent {} }
                        button.picker-refresh type="button" { "Refresh" }
                    }
                    p.detail.picker-status role="status" {}
                    input.picker-search type="search" placeholder="Search permissions" aria-label="Search permissions" autocomplete="off";
                    div.picker-filters role="group" aria-label="Filter permissions" {
                        @for label in ["All","Available","Missing","Selected"] {
                            button type="button" aria-pressed=[(label=="All").then_some("true")] { (label) }
                        }
                    }
                }
                div.picker-list tabindex="0" role="region" aria-label="GitHub permissions" {}
                div.picker-line.picker-foot {
                    strong.picker-count aria-live="polite" { "0 selected" }
                    button.btn.approve.picker-review type="submit" disabled { "Review rule" }
                }
            }
        }
    }
}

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
            @for rule in unreadable { (super::unreadable::rule(rule)) }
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
fn cards(rules: &[Rule], changeable: bool, now: i64) -> Html {
    html! {
        @for rule in rules {
            // Over only by a usable clock: until then the rule can still be paused.
            @let enabled = in_force(rule.state == "enabled", &rule.scope, now);
            section.card.rule-card {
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
                @if rule.asked_ahead { span.chip { "Asked ahead" } }
                @let earlier = rule.scope.target.has_earlier_reach() && rule.key != BoundKey::Revoked;
                (permission(&rule.scope))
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
                    (permission(&rule.scope))
                    p { (super::rule_ending::before(Some(&rule.scope.target), &rule.scope.key_fingerprint)) }
                    button.btn.deny type="button" data-stop-rule=(format!("/automatic/{}/delete", rule.id)) {
                        "Remove rule and revoke access"
                    }
                    form method="dialog" { button.btn.ghost { "Cancel" } }
                    p.result role="status" {}
                }
            }
        }
    }
}

pub(in crate::approval) fn review(
    plan: &RulePlan,
    digest: &str,
    input: &str,
    approval: Option<(Window, &PendingView, &str)>,
) -> Html {
    let content = html! {
        main.review {
            @let managed = plan.scopes.iter().any(|s| matches!(s.target, RuleTarget::Installation { file_owner: Some(_), .. }));
            h1 { @if managed { (managed_heading(&plan.scopes[0])) } @else { "Always approve this access?" } }
            (super::github_token::sensitive_line(&named_permissions(&plan.scopes)))
            // Above the access, which can fill a phone. Every scope of a plan is for one agent.
            @if let Some(scope) = plan.scopes.first() { (token_warning(scope)) }
            @if let Some(replaced) = plan.replaced() { (wider_reach(replaced, &plan.scopes)) }
            @for scope in &plan.scopes {
                section.card.rule-review {
                    (permission(scope))
                    (duration(scope))
                    details {
                        summary { "Technical details" }
                        (identity(scope))
                    }
                }
            }
            @if let Some(replaced) = plan.replaced() {
                @if let Some((_, view, _)) = approval { (replacing(&view.destination, &replaced.target)) }
                @for scope in &plan.scopes { (rule_changes::section(replaced, scope, plan.current())) }
            }
            @if plan.scopes.iter().any(|scope| scope.longest_grant() > Window::H1) {
                p.warning { "Each automatic approval lasts longer than an hour." }
            }
            @if plan.scopes.iter().any(|scope| scope.longest_grant() < scope.cap) {
                p.detail { "Each scheduled read lasts at most an hour, also under a longer limit." }
            }
            @if let Some((window, view, _)) = approval {
                @if let (Access::Operation(access), Some(call)) = (&view.request.access, &view.operation) {
                    p { "Approves now: " strong { (operation_details::extent(access)) } }
                    details.disclosure {
                        summary { "What this request sends" }
                        (operation_details::sent(access, call))
                    }
                } @else if !matches!(view.destination, Destination::Permission(_)) {
                    p { "Approve this request for " strong { (window_words(window)) } "." }
                }
                p.detail { "Reason from " bdi { (view.agent) } }
                p { bdi.said { (view.request.goal) } }
                @if let Some(github) = &view.github {
                    @for replacement in &github.replaces {
                        p { "Ends grant " code { (replacement.grant_id) } "." }
                    }
                }
                @if let (Destination::Release(policy), Some(facts)) = (&view.destination, &view.release) {
                    (super::release::facts(&view.request, policy, facts))
                }
                @if let [scope] = plan.scopes.as_slice() {
                    details.card.rule-config {
                        summary { "Change future limits" }
                        form.rule-form action="" method="get" {
                            input type="hidden" name="window" value=(window);
                            (limits(Some(scope)))
                            button.btn.ghost type="submit" { "Review new limits" }
                        }
                    }
                }
                section.fp {
                    span.label { "Match with the agent" }
                    code.fingerprint { (view.fingerprint.words()) }
                }
            }
            p.detail {
                @if plan.scopes.iter().any(|scope| scope.target.is_for_calls()) {
                    "Matching calls are approved without asking you, whatever else they say."
                } @else {
                    "Matching requests are approved even if the reason changes or the agent revokes a grant."
                }
            }
            div.actions {
                button.btn.approve #enable-rule type="button" data-input=(input) data-digest=(digest) {
                    @if managed { "Approve with passkey" } @else if approval.is_some() { "Approve and save rule" } @else { "Enable with passkey" }
                }
                @if let Some((_, _, token)) = approval {
                    a.btn.ghost href=(format!("/approve/{token}")) { "Back" }
                } @else {
                    @if managed { a.btn.ghost href="/automatic" { "Not now" } }
                    @else { a.btn.ghost href="/grants" { "Cancel" } }
                }
                p.result #result role="status" {}
            }
        }
    };
    layout(
        "Review automatic approval",
        Some(Nav::Automatic),
        true,
        &content,
    )
}

/// The rule of `plan` as the page of a set shows it beside its permission. The duration that
/// the owner chooses there, `window` at first, is its longest grant too: the script keeps the
/// text and the warning current.
pub(super) fn in_set(plan: &RulePlan, window: Window) -> Html {
    html! {
        @for scope in &plan.scopes {
            (token_warning(scope))
            @if scope.target.is_for_calls() {
                p.detail { "Matching calls are approved without asking you, until you pause or remove the rule. The duration above does not apply." }
            } @else {
                p.detail {
                    "Matching requests are approved without asking you, each for up to "
                    strong.rule-window { (window_words(window)) }
                    ", until you pause or remove the rule."
                }
                p.warning.rule-long hidden[window <= Window::H1] {
                    "Each automatic approval lasts longer than an hour."
                }
            }
            details.disclosure {
                summary { "What the rule covers" }
                (permission(scope))
                (identity(scope))
            }
        }
        @if let Some(replaced) = plan.replaced() {
            (wider_reach(replaced, &plan.scopes))
            @match &replaced.target {
                // What a permission replaces is said above the choices, as each of them does it.
                RuleTarget::Operation(_) => {},
                RuleTarget::Installation { .. }
                | RuleTarget::Github(_)
                | RuleTarget::Exact(_)
                | RuleTarget::Call(_) => p { (replaces(&replaced.target)) },
            }
            @for scope in &plan.scopes { (rule_changes::section(replaced, scope, plan.current())) }
        }
    }
}

/// What approving the request for `destination` with a rule does to the one for `replaced`.
fn replacing(destination: &Destination, replaced: &RuleTarget) -> Html {
    match destination {
        Destination::Permission(terms) => operation_rule::replaced(terms.replaces.as_ref()),
        Destination::Ssh(_)
        | Destination::Api(_)
        | Destination::CommitSigning(_)
        | Destination::GithubToken(_)
        | Destination::Release(_)
        | Destination::Operation(_)
        | Destination::Call(_)
        | Destination::TrustedApp(_) => html! { p { (replaces(replaced)) } },
    }
}

/// What saving a rule with the approval of a request does to the one for `replaced`. That of an agent
/// is replaced so only while it needs review, and that of an app whatever its state is.
pub(super) const fn replaces(replaced: &RuleTarget) -> &'static str {
    match replaced {
        RuleTarget::Installation { .. }
        | RuleTarget::Github(_)
        | RuleTarget::Exact(_)
        | RuleTarget::Operation(_) => "This replaces the saved rule that needs review.",
        RuleTarget::Call(_) => {
            "This replaces the rule that you saved for the same calls before, and ends what that \
             rule approved."
        }
    }
}

/// Every GitHub permission that `scopes` name. A rule that allows all names none: its
/// first sentence says that it includes administration.
pub(super) fn named_permissions(scopes: &[RuleScope]) -> PermissionSet {
    scopes
        .iter()
        .filter_map(|scope| match &scope.target {
            RuleTarget::Github(github) => Some(&github.permissions),
            RuleTarget::Installation {
                permissions: InstallationPermissions::Selected(set),
                ..
            } => Some(set),
            RuleTarget::Call(call) => match &call.permission {
                CallPermission::Github { rights } => Some(rights),
                CallPermission::Fetch {}
                | CallPermission::Push { .. }
                | CallPermission::Api { .. }
                | CallPermission::Ssh { .. }
                | CallPermission::Commit {} => None,
            },
            RuleTarget::Installation { .. } | RuleTarget::Exact(_) | RuleTarget::Operation(_) => {
                None
            }
        })
        .fold(PermissionSet::metadata_only(), |all, set| all.union(set))
}

/// What an installation rule covers while it keeps its earlier reach.
const EARLIER_REACH: &str = "the default permissions that are not sensitive, and the extras that \
                             the GitHub App\u{2019}s item lists";

/// The warning that saving `scopes` in place of `replaced` gives it the full reach: the
/// owner may only have come to change its limits.
fn wider_reach(replaced: &RuleScope, scopes: &[RuleScope]) -> Html {
    let widened = scopes
        .iter()
        .find(|scope| !scope.target.has_earlier_reach())
        .filter(|_| replaced.target.has_earlier_reach());
    html! {
        @if let Some(RuleScope { target: RuleTarget::Installation { permissions, .. }, .. }) = widened {
            p.warning {
                strong { "Saving this rule lets it cover more. " }
                "Until now it covers only " (EARLIER_REACH) ". Saved again, it covers "
                @match permissions {
                    InstallationPermissions::All => "every permission that the App holds, now and later",
                    InstallationPermissions::Selected(_) => "each permission below that the App holds",
                }
                ", unless the item sets a limit."
            }
        }
    }
}

/// The fields for the limits of a new rule, or of the one with `scope`.
pub(super) fn limits(scope: Option<&RuleScope>) -> Html {
    let cap = scope.map_or(Window::M15, |scope| scope.cap);
    let expires_at = scope.and_then(|scope| scope.expires_at);
    html! {
        @if scope.is_some_and(|scope| scope.target.is_for_calls()) {
            // A call is approved once, so there is no time to choose.
            input type="hidden" name="cap" value=(cap);
        } @else {
            fieldset {
                legend.label { "Longest approval each time" }
                div.seg {
                    @for preset in [Window::M15, Window::D1, Window::D30] {
                        button type="button" data-window=(preset)
                            aria-pressed=(if preset == cap { "true" } else { "false" }) {
                            (window_words(preset))
                        }
                    }
                }
            }
            label.label for="rule-cap" { "Duration" }
            input #rule-cap name="cap" type="text" value=(cap) required spellcheck="false"
                autocapitalize="off" autocomplete="off" aria-describedby="rule-cap-range";
            p.detail #rule-cap-range { "Use 1m to 365d, e.g. 2h30m." }
        }
        label.label for="rule-end" { "End date (optional)" }
        input #rule-end type="datetime-local" data-end=[expires_at];
        input type="hidden" name="expires_at" disabled;
    }
}

pub(super) fn duration(scope: &RuleScope) -> Html {
    html! {
        p.detail {
            @if !scope.target.is_for_calls() {
                "Up to " (window_words(scope.longest_grant())) " each time · "
            }
            @if let Some(expires) = scope.expires_at {
                @let (date, time) = utc_parts(expires);
                "Until " (date) " " (time)
            } @else { "Until paused or removed" }
        }
    }
}

pub(super) fn identity(scope: &RuleScope) -> Html {
    html! {
        @if let RuleTarget::Exact(exact) = &scope.target
            && let ExactDetails::Ssh { host, port, .. } = &exact.details {
            p.detail { "Server " code { (host) ":" (port) } }
        }
        p.detail { "Identity " code { (scope.key_fingerprint) } }
        @if let RuleTarget::Github(github) = &scope.target {
            @for repo in &github.repositories { p.detail { (repo.name) " · ID " (repo.id) } }
        }
        @if let RuleTarget::Operation(call) = &scope.target { (operation_rule::identity(call)) }
        @if let RuleTarget::Call(call) = &scope.target { (call_rule::identity(&call.reach)) }
    }
}

fn managed_heading(scope: &RuleScope) -> &'static str {
    match &scope.target {
        RuleTarget::Installation {
            permissions: InstallationPermissions::All,
            ..
        } => "Allow all GitHub permissions?",
        RuleTarget::Installation {
            permissions: InstallationPermissions::Selected(set),
            ..
        } if set
            .iter()
            .filter(|p| p.name() != "metadata")
            .map(|p| p.to_string())
            .eq(["pull_requests:write"]) =>
        {
            "Allow pull request writes?"
        }
        _ => "Allow this GitHub access?",
    }
}

fn permission(scope: &RuleScope) -> Html {
    html! {
        // Its sentence names the agent.
        @if !scope.target.is_for_calls() { h2 { bdi { (scope.agent) } } }
        @if scope.key_fingerprint.starts_with("device:") {
            p.detail { "Any process on this enrolled device can request this access." }
        }
        @match &scope.target {
            RuleTarget::Operation(call) => (operation_rule::permission(&scope.agent, call)),
            RuleTarget::Call(call) => p { (rule_lets(&scope.agent, call)) "." },
            RuleTarget::Installation { file_owner, installation_id, permissions, .. } => {
                @if let Some(owner) = file_owner {
                    p.label { "GitHub · " (owner) " · Broker configuration" }
                }
                p.detail { "Every current and future repository in GitHub installation " (installation_id) }
                @if let InstallationPermissions::Selected(set) = permissions {
                    @if file_owner.is_some() {
                        @for p in set.iter().filter(|p| p.name() != "metadata") {
                            @if p.name() == "pull_requests" && p.level() == warden_broker_proto::github_permissions::Level::Write {
                                strong { "Pull requests · Write" }
                                p.detail { "Can open and edit pull requests." }
                            } @else {
                                div { strong { (p.name().replace('_', " ")) " · " (p.level()) } }
                            }
                        }
                    } @else {
                        p { "Only requests fully covered by " code { (set) } }
                    }
                    @if scope.target.has_earlier_reach() { p { "Of these, only " (EARLIER_REACH) "." } }
                } @else if scope.target.has_earlier_reach() {
                    p { "Allow " (EARLIER_REACH) "." }
                } @else {
                    p { "Allow all current and future permissions, including administration and workflow changes." }
                }
                p.detail { "Any process using this identity can request access. Turning off revokes grants. Issued tokens may last up to an hour." }
            },
            RuleTarget::Github(github) => {
                @for repo in &github.repositories { div { strong { bdi { (repo.name) } } } }
                @if github.scheduled.is_some() { strong { "Scheduled reads only" } }
                @let extras = github.extras.as_ref().map_or_else(Vec::new, |set| set.extras_beyond(&PermissionSet::metadata_only()).iter().collect());
                (super::github_token::permissions(&github.permissions, &extras, "beyond the default"))
                p.detail { "Issued GitHub tokens may last up to an hour after minting." }
            },
            RuleTarget::Exact(exact) => @match (&exact.access, &exact.details) {
                (Access::Ssh { user, target, .. }, ExactDetails::Ssh { relay, .. }) => {
                    p { "Run commands on " strong { (target) } " as " strong { (user) } " via SSH" }
                    (super::can_modify_badge("files and services"))
                    @if *relay {
                        p.detail { "Revocation closes relay sessions." }
                    } @else {
                        p.detail { "Issued certificates work until expiry. Direct sessions may stay open." }
                    }
                },
                (Access::Api { .. }, ExactDetails::Api(api)) => {
                    p { (super::api_access(api)) }
                    @match crate::policy::ApiScope::try_from(api) {
                        Ok(scope) => (super::modify_line(&scope)),
                        Err(_) => (super::can_modify_badge("unverified scope")),
                    }
                },
                (Access::CommitSigning {}, ExactDetails::CommitSigning(key)) =>
                    (super::commit_signing::access(&key.key_fingerprint)),
                (Access::Release { repository, tag, commit }, ExactDetails::Release { manifest, publish, tag_in_place, off_default_branch, .. }) => {
                    @if *off_default_branch { (super::release::unmerged_note()) }
                    p { "Release " (repository) " " bdi { (tag) } " at " code { (commit) } }
                    (super::release::look_alike_note(tag))
                    @if !tag_in_place { p { "Sign and create the tag." } }
                    @if let Some(name) = manifest { p { "Sign " (name) "." } }
                    @if *publish { p { "Publish the draft." } }
                },
                _ => "Unrecognized permission",
            },
        }
    }
}

pub(in crate::approval) fn version(
    id: &Id,
    revision: i64,
    version: &RuleVersion,
    now: i64,
) -> Html {
    let RuleVersion {
        scope,
        key,
        enabled,
    } = version;
    let in_force = in_force(*enabled, scope, now);
    let content = html! {
        main.wide {
            h1 { "Automatic approval rule version " (revision) }
            section.card.rule-review {
                @if !in_force && *key == BoundKey::Live {
                    p.detail { "This version gives nothing now." }
                }
                (key_note(scope, *key, in_force))
                (permission(scope))
                (duration(scope))
                (identity(scope))
                a.text-link href=(format!("/history?rule={id}")) { "View rule history" }
            }
        }
    };
    layout(
        "Automatic approval rule version",
        Some(Nav::History),
        false,
        &content,
    )
}
