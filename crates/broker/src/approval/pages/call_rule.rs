//! The review of a rule that is saved with the approval of a call of a trusted app: what will go on
//! without asking, how far, and until when. The call that the same passkey approves is in the
//! details, as the owner comes from its own page. The words are those of [`crate::launcher::words`].

use maud::{Html, html};
use warden_broker_proto::Access;
use warden_broker_proto::launch::call::CallAccess;

use super::{
    Nav, approve, automatic, call, github_token, icon, layout, rule_changes, warning_icon,
};
use crate::api::launch::AppCall;
use crate::launcher::words::{
    ALSO_APPROVES, CHOOSE_LATER, END_IS_OVER, FROM_LAUNCHER, LEFT_ASKED, LEFT_NOT_SENT,
    NO_RULE_UNSHOWN, RuleNote, UNTIL_REMOVED, approves_now, reach_name, rule_does, rule_lets,
    rule_limits, rule_note, whose,
};
use crate::requests::automatic::{
    CallReach, CallScope, ReachKind, RulePlan, RuleScope, RuleTarget, offered,
};
use crate::requests::{Destination, PendingView};

const TITLE: &str = "Review automatic approval";

/// Opens a review at the end of what its chosen reach says.
const CHOSEN: &str = "#chosen";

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
            | RuleTarget::Releases(_)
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
        let permission = &self.covers.permission;
        let (does, name) = rule_does(permission);
        let content = html! {
            main.review.of-call {
                h1 {
                    span.prompt { "Let " } em { bdi { (view.agent) } } " " bdi { (does) }
                    @if let Some(name) = name { " " em { bdi { (name) } } }
                    span.prompt { " without asking you?" }
                }
                (github_token::sensitive_line(&automatic::named_permissions(std::slice::from_ref(rule))))
                (note(&rule_note(permission)))
                @if let Some(replaced) = self.replaced {
                    p.detail { (automatic::replaces(&replaced.target)) }
                }
                (self.reaches())
                (self.end())
                (self.details())
                div.actions {
                    section.fp {
                        span { "Fingerprint · match with the app" }
                        code.fingerprint { (view.fingerprint.words()) }
                    }
                    p.detail { (if view.is_left { LEFT_NOT_SENT } else { ALSO_APPROVES }) }
                    div.btns {
                        a.btn.ghost href=(format!("/approve/{token}")) { "Back" }
                        @let save = if view.is_left { "Save rule" } else { "Approve and save rule" };
                        button.btn.approve #enable-rule type="button" data-input=(input) data-digest=(digest)
                            aria-label={ (save) " with passkey" } { (save) }
                    }
                    p.result #result role="status" {}
                }
            }
        };
        layout(TITLE, Some(Nav::Automatic), true, &content)
    }

    /// How far a rule for this call can reach, the narrowest first. Each but the chosen one is a link
    /// to its own review, and that one says what it covers.
    fn reaches(&self) -> Html {
        let chosen = self.covers.reach.kind();
        let until = self.rule.expires_at;
        let until = until.map_or_else(String::new, |end| format!("&expires_at={end}"));
        html! {
            div.reach role="group" aria-label="Where the rule applies" {
                @for reach in offered(self.access) {
                    @if *reach == chosen {
                        div.choice aria-current="true" {
                            span.radio {}
                            div {
                                strong { (reach_name(*reach)) }
                                p { (rule_lets(&self.view.agent, self.covers)) "." }
                                (self.named(*reach))
                            }
                        }
                    } @else {
                        a.choice href=(format!("?reach={}{until}{CHOSEN}", reach.as_str())) {
                            span.radio {}
                            (reach_name(*reach))
                        }
                    }
                    // Where the page opens, so that nothing above it is under the pinned buttons.
                    @if *reach == chosen { span #chosen {} }
                }
            }
        }
    }

    /// What the launcher calls the session or the project that the rule is for.
    fn named(&self, reach: ReachKind) -> Html {
        html! {
            @if let Some((what, name)) = whose(self.access, &self.view.request.goal, reach) {
                p.detail { (what) ": " bdi.said { (name) } " " (FROM_LAUNCHER) }
            }
        }
    }

    /// When the rule ends, and the form for another end. That is a review of its own too.
    fn end(&self) -> Html {
        let reach = self.covers.reach.kind().as_str();
        html! {
            details.duration {
                summary {
                    "Ends "
                    strong {
                        @if let Some(end) = self.rule.expires_at { (super::end_date(end)) }
                        @else { (UNTIL_REMOVED) }
                    }
                }
                form.rule-form action=(CHOSEN) method="get" {
                    input type="hidden" name="reach" value=(reach);
                    (automatic::limits(Some(self.rule), None))
                    button.btn.ghost type="submit" { "Review new end date" }
                }
                @if self.rule.expires_at.is_some() {
                    a.text-link href=(format!("?reach={reach}{CHOSEN}")) { "No end date" }
                }
            }
        }
    }

    /// What nobody has to read to decide: what the rule does not cover, what tells it apart, and the
    /// call that is approved with it.
    fn details(&self) -> Html {
        html! {
            details.disclosure {
                summary { "Details" }
                ul { @for limit in rule_limits(self.covers) { li { (limit) } } }
                (automatic::identity(self.rule))
                @if let Some(replaced) = self.replaced.filter(|replaced| *replaced != self.rule) {
                    (rule_changes::section(replaced, self.rule, None, None))
                }
                h2 { (if self.view.is_left { LEFT_ASKED } else { approves_now(self.access) }) }
                (call::in_review(self.access, self.held, &self.view.request.goal, self.view.is_left))
                (approve::in_details(self.view, self.view.is_left))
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
            RuleNote::Warning(what, more) => p.warning.rule-warning { strong { (what) } " " (more) },
            RuleNote::Danger(what, more) => (danger(what, more)),
        }
    }
}

/// A warning in red: that `what` is so, and what `more` there is to say of it.
pub(super) fn danger(what: &str, more: &str) -> Html {
    html! {
        p.danger-note {
            strong { (icon(14, "2.4", &warning_icon())) span { (what) } }
            " " (more)
        }
    }
}

/// In place of the review, for the call behind `token` of which a part is not shown.
pub(in crate::approval) fn not_possible(token: &str) -> Html {
    let back = format!("/approve/{token}");
    instead("No rule for this call", NO_RULE_UNSHOWN, &back)
}

/// In place of the review of a rule for the call behind `token` that would have ended already. Back
/// leads to the review without an end date, of the same `reach`.
pub(in crate::approval) fn end_is_over(token: &str, reach: Option<ReachKind>) -> Html {
    let call = format!("/approve/{token}");
    let review = |reach: ReachKind| format!("{call}/automatic?reach={}{CHOSEN}", reach.as_str());
    let back = reach.map_or_else(|| call.clone(), review);
    instead(END_IS_OVER, CHOOSE_LATER, &back)
}

/// A page that says why there is no review here, with the way `back`.
fn instead(title: &str, why: &str, back: &str) -> Html {
    let content = html! {
        main.review.of-call {
            h1 { (title) }
            p { (why) }
            div.actions { div.btns { a.btn.ghost href=(back) { "Back" } } }
        }
    };
    layout(TITLE, Some(Nav::Automatic), false, &content)
}
