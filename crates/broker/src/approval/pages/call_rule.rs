//! The review of a rule that is saved with the approval of a call of a trusted app: what will go on
//! without asking, and the call that the same passkey approves, as its own page shows it. The words
//! are those of [`crate::launcher::words`].

use maud::{Html, html};
use warden_broker_proto::Access;
use warden_broker_proto::launch::call::CallAccess;

use super::{
    Nav, approve, automatic, call, github_token, icon, layout, rule_changes, warning_icon,
};
use crate::api::launch::AppCall;
use crate::launcher::words::{
    NO_RULE_UNSHOWN, RuleNote, approves_now, reach_name, rule_does, rule_lets, rule_limits,
    rule_note,
};
use crate::requests::automatic::{
    CallReach, CallScope, ReachKind, RulePlan, RuleScope, RuleTarget, offered,
};
use crate::requests::{Destination, PendingView};

const TITLE: &str = "Review automatic approval";

/// A call that waits, and the rule that its approval would save.
pub(in crate::approval) struct ForCall<'a> {
    view: &'a PendingView,
    access: &'a CallAccess,
    held: &'a AppCall,
    rule: &'a RuleScope,
    covers: &'a CallScope,
    /// The rule for the same calls that it takes the place of.
    replaced: Option<&'a RuleScope>,
}

impl<'a> ForCall<'a> {
    /// `None` if `view` is no call of a trusted app, whose review is that of agents.
    pub(in crate::approval) fn of(plan: &'a RulePlan, view: &'a PendingView) -> Option<Self> {
        let (Access::Call(access), Destination::Call(held)) =
            (&view.request.access, &view.destination)
        else {
            return None;
        };
        let [rule] = plan.scopes.as_slice() else {
            return None;
        };
        let covers = match &rule.target {
            RuleTarget::Call(covers) => covers,
            RuleTarget::Installation { .. }
            | RuleTarget::Github(_)
            | RuleTarget::Exact(_)
            | RuleTarget::Operation(_) => return None,
        };
        Some(Self {
            view,
            access,
            held,
            rule,
            covers,
            replaced: plan.replaced(),
        })
    }

    /// The page behind the approval `token`. The passkey signs `digest`, for what `input` says: this
    /// reach and this end, so another one has a page of its own.
    pub(in crate::approval) fn review(&self, token: &str, digest: &str, input: &str) -> Html {
        let Self { view, rule, .. } = self;
        let (goal, reach) = (&view.request.goal, self.covers.reach.kind());
        let content = html! {
            main.review {
                h1 {
                    span.prompt { "Let " } em { bdi { (view.agent) } } " "
                    bdi { (rule_does(&self.covers.permission)) }
                    span.prompt { " without asking you?" }
                }
                (github_token::sensitive_line(&automatic::named_permissions(std::slice::from_ref(rule))))
                (note(&rule_note(&self.covers.permission)))
                section.card.rule-review {
                    p { (rule_lets(&view.agent, self.covers)) "." }
                    (call::whose(self.access, goal, reach))
                    (automatic::duration(rule))
                    (self.reaches(reach))
                    details {
                        summary { "Details" }
                        @for limit in rule_limits(self.covers) { p.detail { (limit) } }
                        (automatic::identity(rule))
                    }
                }
                @if let Some(replaced) = self.replaced {
                    p { (automatic::replaces(&replaced.target)) }
                    @if replaced != *rule { (rule_changes::section(replaced, rule, None)) }
                }
                section.card.rule-review {
                    h2 { (approves_now(self.access)) }
                    (call::in_review(self.access, self.held, goal, reach))
                    (approve::details_under("Details", view))
                }
                details.card.rule-config {
                    summary { "End date" }
                    form.rule-form action="" method="get" {
                        input type="hidden" name="reach" value=(reach.as_str());
                        (automatic::limits(Some(rule)))
                        button.btn.ghost type="submit" { "Review new end date" }
                    }
                }
                section.fp {
                    span.label { "Fingerprint · match with the app" }
                    code.fingerprint { (view.fingerprint.words()) }
                }
                div.actions {
                    button.btn.approve #enable-rule type="button" data-input=(input) data-digest=(digest) {
                        "Approve and save rule"
                    }
                    a.btn.ghost href=(format!("/approve/{token}")) { "Back" }
                    p.result #result role="status" {}
                }
            }
        };
        layout(TITLE, Some(Nav::Automatic), true, &content)
    }

    /// How far a rule for this call can reach. Each but the `chosen` one is a link to its own review.
    fn reaches(&self, chosen: ReachKind) -> Html {
        let until = self.rule.expires_at;
        let until = until.map_or_else(String::new, |end| format!("&expires_at={end}"));
        html! {
            ul {
                @for reach in offered(self.access) {
                    li {
                        @if *reach == chosen {
                            strong aria-current="true" { (reach_name(*reach)) }
                        } @else {
                            a.text-link href=(format!("?reach={}{until}", reach.as_str())) {
                                (reach_name(*reach))
                            }
                        }
                    }
                }
            }
        }
    }
}

/// What tells the repository, the project and the session of a rule from others of the same name.
/// Only a repository on GitHub has an ID that the launcher did not make up.
pub(super) fn identity(reach: &CallReach) -> Html {
    let (repository, project, session) = match reach {
        CallReach::Session {
            project,
            repository,
            repository_id,
            session,
        } => (
            Some((repository, repository_id)),
            Some(project),
            Some(session),
        ),
        CallReach::Repository {
            project,
            repository,
            repository_id,
        } => (Some((repository, repository_id)), Some(project), None),
        CallReach::Project {
            project,
            account: _,
        } => (None, Some(project), None),
        CallReach::AllSessions { account: _ } => (None, None, None),
    };
    html! {
        @if let Some((name, id)) = repository {
            p.detail { (name) @if let Some(id) = id { " · ID " (id) } }
        }
        @if let Some(project) = project { p.detail { "Project ID " code { (project) } } }
        @if let Some(session) = session {
            p.detail { "Session ID (from the launcher) " code { (session) } }
        }
    }
}

/// What the owner will not see, as loud as it has to be.
fn note(note: &RuleNote) -> Html {
    html! {
        @match note {
            RuleNote::Calm(said) => p.detail { (said) },
            RuleNote::Warning(said) => p.warning { (said) },
            RuleNote::Danger(said) => p.danger-note {
                strong { (icon(14, "2.4", &warning_icon())) span { (said) } }
            },
        }
    }
}

/// In place of the review, for the call behind `token` of which a part is not shown.
pub(in crate::approval) fn not_possible(token: &str) -> Html {
    let content = html! {
        main.review {
            h1 { "No rule for this call" }
            p { (NO_RULE_UNSHOWN) }
            div.actions {
                a.btn.ghost href=(format!("/approve/{token}")) { "Back" }
            }
        }
    };
    layout(TITLE, Some(Nav::Automatic), false, &content)
}
