//! What a rule for the calls of a launcher lets the launcher do.

use warden_broker_proto::AgentName;

use crate::requests::automatic::{CallPermission, CallReach, CallScope};

/// What the owner is told of a rule in review: only a call says where it goes now.
pub(crate) const ASK_AGAIN: &str = "where these calls go, or by which credential, changed. The \
                                    launcher's next such call asks you, and you can save the rule \
                                    again with it";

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
        CallReach::Project { .. } => "in one project".to_owned(),
        CallReach::AllSessions {} => "in all its sessions".to_owned(),
    };
    format!("{app} can {what} {whence}")
}
