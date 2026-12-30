//! What a rule for the calls of a launcher lets the launcher do: one sentence for each permission and
//! reach, wherever the rule is shown, and what the owner is asked, warned of and told in the details
//! before it is saved.

use std::cmp::Reverse;

use warden_broker_proto::github_permissions::{Level, Permission, PermissionSet};
use warden_broker_proto::launch::call::{CallAccess, CallAction};
use warden_broker_proto::operation::method_line;
use warden_broker_proto::{AgentName, Goal};

use crate::approver::display::{Line, plain, replaces_yours};
use crate::requests::automatic::{CallPermission, CallReach, CallScope, ReachKind, RuleScope};

/// What the owner is told who would change such a rule, or enable it again, by itself: only a call
/// says where it goes now, and by what its project may ask for it.
pub(crate) const SAVED_WITH_A_CALL: &str = "this rule is for the calls of a launcher, so it is \
                                            saved only when you approve such a call. To change \
                                            it, pause or remove it: the launcher's next such call \
                                            then asks you, unless another rule covers it";

/// Why no rule is saved with the approval of a call of which the launcher gave a part only by its size
/// and its hash.
pub(crate) const NO_RULE_UNSHOWN: &str =
    "Always approve is not possible: part of this is not shown to you.";

/// What is said of a rule whose app is not trusted any more.
pub(crate) const APP_REMOVED: &str = "App removed";
pub(crate) const REMOVED_APP_GETS_NOTHING: &str = "This app is removed, so the rule gives nothing.";
/// And of one whose app has another key than when the owner saved it.
pub(crate) const NEW_KEY_GETS_NOTHING: &str =
    "The app's key changed, so this gives nothing to the new key.";

/// How loud the owner is told what will go on unseen.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RuleNote {
    /// It only reads.
    Calm(&'static str),
    /// It can change something: what is let through, and then the rest.
    Warning(&'static str, &'static str),
    /// Nothing that warden knows bounds it. As for the one above.
    Danger(&'static str, String),
}

/// What follows a name that the launcher gave, where the name is in a line of warden's.
pub(crate) const FROM_LAUNCHER: &str = "(from the launcher)";

/// When a rule without an end date ends.
pub(crate) const UNTIL_REMOVED: &str = "When you remove it";

/// What the launcher calls the session or the project that a rule for a call with this `reach` is
/// for, after what that is. A rule for a repository holds in one project only, and one for all
/// sessions is for no single one.
pub(crate) fn whose<'a>(
    access: &'a CallAccess,
    goal: &'a Goal,
    reach: ReachKind,
) -> Option<(&'static str, &'a str)> {
    match reach {
        ReachKind::Session => Some(("Session", goal.as_str())),
        ReachKind::Repository | ReachKind::Project => {
            Some(("Project", access.project_label.as_str()))
        }
        ReachKind::AllSessions => None,
    }
}

/// `names` as a person lists them, with `last` before the last one.
fn in_a_row(names: &[String], last: &str) -> String {
    match names {
        [] => String::new(),
        [name] => name.clone(),
        [names @ .., name] => format!("{} {last} {name}", names.join(", ")),
    }
}

/// The GitHub permissions of a rule, the strongest first. Every set has `metadata:read`, which says
/// something only where it is alone.
fn telling(rights: &PermissionSet) -> Vec<Permission> {
    let is_alone = rights.is_only_metadata();
    let telling = rights.iter();
    let mut telling: Vec<_> = telling
        .filter(|right| is_alone || right.name() != "metadata")
        .collect();
    telling.sort_by_key(|right| Reverse(right.level()));
    telling
}

/// What a launcher can do by `rights`, such as `change issues and read pull requests`.
fn by_rights(rights: &PermissionSet) -> String {
    let mut done: Vec<(&str, Vec<String>)> = Vec::new();
    for right in telling(rights) {
        let verb = match right.level() {
            Level::Read => "read",
            Level::Write => "change",
            Level::Admin => "administer",
        };
        let name = right.name().replace('_', " ");
        match done.last_mut() {
            Some((last, names)) if *last == verb => names.push(name),
            _ => done.push((verb, vec![name])),
        }
    }
    let done: Vec<_> = done
        .iter()
        .map(|(verb, names)| format!("{verb} {}", in_a_row(names, "and")))
        .collect();
    in_a_row(&done, "and")
}

/// Which repositories of GitHub a rule is for, and in which sessions.
fn on_github(reach: &CallReach) -> String {
    let of_account = |account: &Option<String>| {
        let account = account.as_deref();
        account.map_or_else(String::new, |account| {
            format!(" of the GitHub account {account}")
        })
    };
    match reach {
        CallReach::Session { repository, .. } => format!("{repository} in this session"),
        CallReach::Repository { repository, .. } => {
            format!("{repository} in any session of this project")
        }
        CallReach::Project { account, .. } => format!(
            "any repository{} in this project, also those added later",
            of_account(account)
        ),
        CallReach::AllSessions { account } => format!(
            "any repository{}, in any project where this is allowed, also later ones",
            of_account(account)
        ),
    }
}

/// In which sessions a rule is for something that is in no repository.
fn in_sessions(reach: &CallReach) -> String {
    match reach {
        CallReach::Session { .. } => "in this session".to_owned(),
        CallReach::Repository { repository, .. } => {
            format!("in any session of this project that works on {repository}")
        }
        CallReach::Project { .. } => {
            "in any session of this project, also for repositories added later".to_owned()
        }
        CallReach::AllSessions { .. } => {
            "in any session, in any project where this is allowed, also later ones".to_owned()
        }
    }
}

/// What the rule of `scope` lets the launcher `app` do without asking, and for which launches. "This"
/// session or project is the one of the call that it was saved with.
pub(crate) fn rule_lets(app: &AgentName, scope: &CallScope) -> String {
    let reach = &scope.reach;
    let can = match &scope.permission {
        CallPermission::Github { rights } => {
            format!("{} of {}", by_rights(rights), on_github(reach))
        }
        CallPermission::Fetch {} => format!("fetch {}", on_github(reach)),
        CallPermission::Push { prefixes } => {
            let prefixes = in_a_row(prefixes, "and");
            format!("push to {prefixes} branches of {}", on_github(reach))
        }
        CallPermission::Api {
            service,
            method,
            path,
        } => {
            let sent = plain(&format!("{method} {path}"));
            format!("send {sent} to {service} {}", in_sessions(reach))
        }
        CallPermission::Ssh { target, user } => {
            let sessions = in_sessions(reach);
            format!("run any command on {target} as {user} {sessions}")
        }
        CallPermission::Commit {} => format!("have any commit signed {}", in_sessions(reach)),
    };
    format!("{app} can {can}")
}

/// What the owner chooses how far a rule reaches by.
pub(crate) const fn reach_name(reach: ReachKind) -> &'static str {
    match reach {
        ReachKind::Session => "This session",
        ReachKind::Repository => "This repository",
        ReachKind::Project => "This project",
        ReachKind::AllSessions => "All sessions",
    }
}

/// What the review of a rule says in view of the call that the same passkey approves.
pub(crate) const ALSO_APPROVES: &str = "This also approves the call that is waiting.";

/// What the owner is told once a rule is saved with the approval of a call.
pub(crate) const SAVED_TOO: &str = "Approved, and the rule is saved.";

/// Why the owner is asked for another end date, and what to do.
pub(crate) const END_IS_OVER: &str = "This end date has passed";
pub(crate) const CHOOSE_LATER: &str = "Choose an end date in the future.";

/// What the passkey that saves a rule approves beside it, above all that is shown of that.
pub(crate) const fn approves_now(access: &CallAccess) -> &'static str {
    match access.action {
        CallAction::Github { .. }
        | CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Push { .. }
        | CallAction::Api { .. } => "You also approve this call now",
        CallAction::Ssh { .. } => "You also approve this command now",
        CallAction::Commit {} => "You also approve this signature now",
    }
}

/// What the owner is asked to let the launcher do without asking, in a few words, and the name of
/// the host that it does it on, if there is one. A long path is shortened, and it says so.
pub(crate) fn rule_does(permission: &CallPermission) -> (String, Option<&str>) {
    let does = match permission {
        CallPermission::Github { rights } => by_rights(rights),
        CallPermission::Fetch {} => "fetch with git".to_owned(),
        CallPermission::Push { .. } => "push".to_owned(),
        CallPermission::Api { method, path, .. } => {
            format!("send {}", plain(&method_line(method, path)))
        }
        CallPermission::Ssh { target, .. } => {
            return ("run any command on".to_owned(), Some(target.as_str()));
        }
        CallPermission::Commit {} => "sign commits".to_owned(),
    };
    (does, None)
}

/// What such a rule lets through that the owner will not see.
pub(crate) fn rule_note(permission: &CallPermission) -> RuleNote {
    match permission {
        CallPermission::Github { rights } => {
            if rights.iter().all(|right| right.level() == Level::Read) {
                RuleNote::Calm("You will not see the calls.")
            } else {
                RuleNote::Warning(
                    "Any change that this GitHub permission allows, not only this one.",
                    "You will not see the calls.",
                )
            }
        }
        CallPermission::Fetch {} => RuleNote::Calm(
            "It can read all code and history there. You will not see what it reads.",
        ),
        CallPermission::Push { .. } => RuleNote::Warning(
            "It can also remove commits from these branches.",
            "You will not see what it pushes.",
        ),
        CallPermission::Api { .. } => RuleNote::Warning(
            "Any query, headers and body, not only these.",
            "You will not see them.",
        ),
        CallPermission::Ssh { user, .. } => RuleNote::Danger(
            "Any command, not only this one.",
            format!("It can do all that {user} can do there. You will not see the commands."),
        ),
        CallPermission::Commit {} => RuleNote::Warning(
            "Any commit, whatever it changes.",
            "You will not see them. The signature is valid in any repository.",
        ),
    }
}

/// When a rule without an end date ends, in the line of its card that names the app.
pub(crate) const UNTIL_YOU_REMOVE: &str = "Until you remove it";

/// What a push can do besides what it changes. The review page has this in its details, and an approver
/// device, which has none, in the line of the rule.
const STARTS_WORKFLOWS: &str = "A push can start the workflows of the repository.";

/// The line that an approver device shows for one of the scopes that the owner can choose there: what
/// the rule of `scope` lets the launcher `app` do, when it ends and what it lets through unseen. The
/// words are those of the review page. `replaced` is the rule for the same calls that it takes the
/// place of.
pub(crate) fn rule_on_offer(
    app: &AgentName,
    scope: &CallScope,
    replaced: Option<&RuleScope>,
) -> Line {
    let reach = reach_name(scope.reach.kind()).to_ascii_lowercase();
    let lets = rule_lets(app, scope);
    let note = match rule_note(&scope.permission) {
        RuleNote::Calm(note) => note.to_owned(),
        RuleNote::Warning(first, rest) => format!("{first} {rest}"),
        RuleNote::Danger(first, rest) => format!("{first} {rest}"),
    };
    let more = match scope.permission {
        CallPermission::Push { .. } => format!(" {STARTS_WORKFLOWS}"),
        CallPermission::Github { .. }
        | CallPermission::Fetch {}
        | CallPermission::Api { .. }
        | CallPermission::Ssh { .. }
        | CallPermission::Commit {} => String::new(),
    };
    let ending = replaced.map_or_else(String::new, |rule| {
        format!(" This {}", replaces_yours(rule.expires_at))
    });
    let said = format!("{lets}. {UNTIL_YOU_REMOVE}. {note}{more}{ending}");
    Line::said_as_shown(format!("allow for {reach}"), &said)
}

/// How the owner gets back a rule that is stopped. Only a call saves one, and approving a call of
/// another kind, or with another reach, saves another rule.
pub(crate) const USE_AGAIN: &str = "It is off. To use it again, choose Always approve… on the next \
                                    such call from the same session, project or repository, and \
                                    choose the same reach.";

/// A part of the title of a card.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TitlePart {
    /// Warden's own words.
    Said(String),
    /// What stays whole on its line, such as the name of a host.
    Name(String),
}

/// What a saved rule lets the launcher do, as the title of its card.
pub(crate) fn rule_title(permission: &CallPermission) -> Vec<TitlePart> {
    let said = |words: &str| TitlePart::Said(words.to_owned());
    let name = |name: &str| TitlePart::Name(name.to_owned());
    match permission {
        CallPermission::Github { rights } => {
            let mut does = by_rights(rights);
            if let Some(first) = does.get_mut(..1) {
                first.make_ascii_uppercase();
            }
            vec![TitlePart::Said(does)]
        }
        CallPermission::Fetch {} => vec![said("Fetch with git")],
        CallPermission::Push { prefixes } => {
            let mut parts = vec![said("Push to ")];
            for (i, prefix) in prefixes.iter().enumerate() {
                if i > 0 {
                    let is_last = i + 1 == prefixes.len();
                    parts.push(said(if is_last { " and " } else { ", " }));
                }
                parts.push(name(prefix));
            }
            parts.push(said(" branches"));
            parts
        }
        CallPermission::Api {
            service,
            method,
            path,
        } => vec![
            said("Send "),
            TitlePart::Name(plain(&method_line(method, path))),
            said(" to "),
            name(service.as_str()),
        ],
        CallPermission::Ssh { target, user } => vec![
            said("Run any command on "),
            name(target.as_str()),
            said(" as "),
            name(user.as_str()),
        ],
        CallPermission::Commit {} => vec![said("Sign any commit")],
    }
}

/// Where a saved rule holds that is for one project, with and without the name of that.
const OF_THE_PROJECT: &str = "Any session of the project";
const OF_ONE_PROJECT: &str = "Any session of one project";

/// In which sessions a saved rule holds: warden's words before and after what the launcher calls the
/// session or the project, which is the `label` if a launch of it goes on.
pub(crate) fn rule_where<'a>(
    reach: &CallReach,
    label: Option<&'a str>,
) -> (String, Option<&'a str>, String) {
    let account = |account: &Option<String>| {
        let account = account.as_deref();
        account.map_or_else(String::new, |account| {
            format!(", for the GitHub account {account}")
        })
    };
    let (named, unnamed, after) = match reach {
        CallReach::Session { .. } => ("Only in the session", "Only in one session", String::new()),
        CallReach::Repository { repository, .. } => {
            let on = format!(" on {repository}");
            (OF_THE_PROJECT, OF_ONE_PROJECT, on)
        }
        CallReach::Project { account: of, .. } => (OF_THE_PROJECT, OF_ONE_PROJECT, account(of)),
        CallReach::AllSessions { account: of } => {
            return ("Any session of any project".to_owned(), None, account(of));
        }
    };
    let before = if label.is_some() { named } else { unnamed };
    (before.to_owned(), label, after)
}

/// What the card of a saved rule warns of while the rule is on: what nothing that warden knows
/// bounds.
pub(crate) fn rule_reveals(permission: &CallPermission) -> Option<(String, &'static str)> {
    match permission {
        CallPermission::Ssh { user, .. } => Some((
            format!("Can do all that {user} can do there."),
            "You do not see the commands.",
        )),
        CallPermission::Github { .. }
        | CallPermission::Fetch {}
        | CallPermission::Push { .. }
        | CallPermission::Api { .. }
        | CallPermission::Commit {} => None,
    }
}

/// What the rule of `scope` does not cover, for its details.
pub(crate) fn rule_limits(scope: &CallScope) -> Vec<String> {
    let (limit, is_on_github) = match &scope.permission {
        CallPermission::Github { rights } => {
            let rights: Vec<_> = telling(rights).iter().map(ToString::to_string).collect();
            let limit = format!(
                "It covers only calls that need no other GitHub permission than {}, at exactly \
                 this level.",
                in_a_row(&rights, "and")
            );
            (limit, true)
        }
        CallPermission::Fetch {} => {
            let limit = "It covers only reading with git, and the list of branches that a push \
                         begins with. A push is not covered.";
            (limit.to_owned(), true)
        }
        CallPermission::Push { prefixes } => {
            let limit = format!(
                "It covers branches that start with {}. No other branch is covered, also not one \
                 that is allowed later. {STARTS_WORKFLOWS}",
                in_a_row(prefixes, "or")
            );
            (limit, true)
        }
        CallPermission::Api { method, path, .. } => {
            let limit = format!(
                "It covers only {method} and exactly {}. Another method or path is not covered.",
                plain(path)
            );
            (limit, false)
        }
        CallPermission::Ssh { target, user } => {
            let limit = format!(
                "It covers only the user {user} on {target}. Another user or host is not covered."
            );
            (limit, false)
        }
        CallPermission::Commit {} => {
            let limit = "It covers only signatures on commits. It does not let a push through.";
            (limit.to_owned(), false)
        }
    };
    let mut limits = vec![limit];
    match &scope.reach {
        CallReach::Session { repository, .. } => {
            // The sentence of a rule for GitHub names the repository.
            if !is_on_github {
                limits.push(format!(
                    "It covers this session’s work on {repository} only."
                ));
            }
            limits.push(
                "It goes on when this session is resumed. A fork of the session is not covered."
                    .to_owned(),
            );
        }
        CallReach::Repository { repository, .. } => {
            limits.push(format!("It covers {repository} in this project only."));
        }
        CallReach::Project { .. } | CallReach::AllSessions { .. } => {}
    }
    limits.push(
        "It covers no other app, and nothing that the project is not enrolled for.".to_owned(),
    );
    limits
}
