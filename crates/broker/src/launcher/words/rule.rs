//! What a rule for the calls of a launcher lets the launcher do.

use warden_broker_proto::AgentName;

use crate::requests::automatic::{CallPermission, CallReach, CallScope};

/// What the owner is told who would change such a rule, or enable it again, by itself: only a call
/// says where it goes now, and by what its project may ask for it.
pub(crate) const SAVED_WITH_A_CALL: &str = "this rule is for the calls of a launcher, so it is \
                                            saved only when you approve such a call. To change \
                                            it, pause or remove it: the launcher's next such call \
                                            then asks you";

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
            format!("in one project{}", in_account(account.as_deref()))
        }
        CallReach::AllSessions { account } => {
            format!("in all its sessions{}", in_account(account.as_deref()))
        }
    };
    format!("{app} can {what} {whence}")
}

/// Whose repositories a rule that reaches several is for, and that it is for no later ones.
fn in_account(account: Option<&str>) -> String {
    let whose = account.map_or_else(String::new, |account| {
        format!(", for the repositories of {account} on GitHub")
    });
    format!("{whose}, as far as it is enrolled when the rule is saved")
}
