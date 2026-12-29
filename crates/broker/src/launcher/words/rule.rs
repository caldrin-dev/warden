//! What a rule for the calls of a launcher lets the launcher do.

use warden_broker_proto::AgentName;

use crate::requests::automatic::{CallPermission, CallReach, CallScope};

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

/// In which of the places that a rule can reach it covers a call, if it is for more than one
/// repository.
const ALSO_LATER: &str = "where this is enrolled, also later ones";

/// What the rule of `scope` lets the launcher `app` do without asking, and for which launches.
pub(crate) fn rule_lets(app: &AgentName, scope: &CallScope) -> String {
    let what = match &scope.permission {
        CallPermission::Github { rights } => format!("send calls to GitHub that need {rights}"),
        CallPermission::Fetch {} => "fetch with git".to_owned(),
        CallPermission::Push { prefixes } => {
            format!("push to the branches under {}", prefixes.join(", "))
        }
        CallPermission::Api {
            service,
            method,
            path,
        } => format!("send {method} {path} to {service}"),
        CallPermission::Ssh { target, user } => {
            format!("run any command on {target} as {user}")
        }
        CallPermission::Commit {} => "have commits signed".to_owned(),
    };
    let whence = match &scope.reach {
        CallReach::Session { repository, .. } => format!("in one session, for {repository}"),
        CallReach::Repository { repository, .. } => format!("in one project, for {repository}"),
        CallReach::Project { account, .. } => {
            let places = account.as_deref().map_or_else(
                || "every repository".to_owned(),
                |account| format!("the repositories of {account} on GitHub"),
            );
            format!("in one project, for {places} {ALSO_LATER}")
        }
        CallReach::AllSessions { account } => {
            let places = account.as_deref().map_or_else(
                || "every project".to_owned(),
                |account| format!("the repositories of {account} on GitHub in every project"),
            );
            format!("in all its sessions, for {places} {ALSO_LATER}")
        }
    };
    format!("{app} can {what} {whence}")
}
