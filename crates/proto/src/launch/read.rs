//! What a trusted app with the role `launcher` reads of its own: the rules that the owner saved for
//! its calls, and its requests. It gives no access. It holds no query, header, body, command or
//! commit: only names, IDs, the launcher's own labels and warden's words.

use serde::{Deserialize, Serialize};

use crate::github_permissions::PermissionSet;
use crate::release::RepoName;
use crate::{Goal, Id, SecretName, SessionLabel, TargetName, UnixUser};

/// The answer to `GET /v1/launch/rules`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LauncherRules {
    /// The rules that are not removed, the last saved first.
    pub rules: Vec<LauncherRule>,
}

/// A rule that lets calls of the app through without asking, while its state is
/// [`RuleState::Enabled`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LauncherRule {
    pub id: Id,
    pub state: RuleState,
    pub scope: RuleReach,
    pub permission: RulePermission,
    /// What it lets the app do, as warden's pages say it.
    pub allows: String,
    /// When its present version was saved, in Unix seconds.
    pub saved_at: i64,
    pub saved_by: SavedBy,
    /// When it ends, in Unix seconds. Left out if it lasts until it is removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ends_at: Option<i64>,
    /// The last day (UTC) on which it approved a call, in days since 1970-01-01. Left out if it
    /// approved none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_day: Option<i64>,
}

/// What warden's pages say of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleState {
    Enabled,
    /// Its end has passed.
    Expired,
    /// The owner or the app paused it.
    Paused,
    /// Warden stopped it, as what the owner reviewed changed.
    NeedsReview,
}

/// For which launches of the app a rule is, and for which repositories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case", deny_unknown_fields)]
pub enum RuleReach {
    Session {
        project: Id,
        repository: RepoName,
        /// GitHub's, for calls of GitHub.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repository_id: Option<u64>,
        session: Id,
    },
    Repository {
        project: Id,
        repository: RepoName,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repository_id: Option<u64>,
    },
    Project {
        project: Id,
        /// The GitHub account whose repositories it is for, for calls of GitHub.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
    },
    AllSessions {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
    },
}

/// Which calls a rule covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RulePermission {
    Github {
        rights: PermissionSet,
    },
    Fetch {},
    Push {
        prefixes: Vec<String>,
    },
    Api {
        service: SecretName,
        method: String,
        path: String,
    },
    Ssh {
        target: TargetName,
        user: UnixUser,
    },
    Commit {},
}

/// Who approved a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SavedBy {
    Passkey,
    /// An approver device.
    Device,
}

/// The answer to `GET /v1/launch/requests`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LauncherRequests {
    /// The newest first, those that wait included.
    pub requests: Vec<LauncherRequest>,
    /// Whether there are older ones: ask with `before` set to the ID of the last one.
    pub more: bool,
}

/// One call that the app asked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LauncherRequest {
    pub id: Id,
    /// When it was asked for, in Unix seconds.
    pub at: i64,
    pub status: AskedStatus,
    /// What decided it, as History says it. Left out while nothing did, and if it ended with no
    /// decision of anybody.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<DecidedBy>,
    /// The rule that approved it, if one did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<Id>,
    /// What the app calls the project.
    pub project: SessionLabel,
    pub repository: RepoName,
    /// What the app calls the session.
    pub session: Goal,
    /// What the call does, without what it sends.
    pub action: String,
    /// How much an approval of it allows.
    pub allows: String,
}

/// Where a request stands, as History has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AskedStatus {
    Pending,
    Approved,
    Denied,
    Cancelled,
    CallerTimeout,
    Expired,
    Revoked,
    /// The owner could not be notified.
    Error,
}

/// What decided a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecidedBy {
    /// A saved rule approved it.
    Rule,
    /// The owner approved it with their passkey.
    Passkey,
    /// The owner approved it with an approver device.
    Device,
    /// The owner's answer to an earlier, same call, whose command had stopped waiting.
    EarlierAnswer,
    /// It was denied on warden's own page.
    Owner,
    /// It was denied in a trusted app.
    App,
}
