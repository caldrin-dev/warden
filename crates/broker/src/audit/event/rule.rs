//! The entries of automatic approval rules.

use serde::{Deserialize, Serialize};
use warden_broker_proto::{AppName, Id};

/// The fields of [`super::AuditEvent::PermissionApproved`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionApproved {
    /// Request id.
    pub id: Id,
    /// Rule id.
    pub rule_id: Id,
    /// Rule version that this saved.
    pub revision: i64,
    /// When the rule ends, unix seconds. Absent for one without an end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<i64>,
    /// Passkey that signed the approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey_id: Option<String>,
    /// Approver device that signed it, in place of a passkey.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_device_id: Option<Id>,
}

/// The fields of [`super::AuditEvent::AutomaticRuleEnabled`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutomaticRuleEnabled {
    /// Rule id.
    pub rule_id: Id,
    /// Immutable version of the reviewed scope.
    pub revision: i64,
    /// Passkey that authorized this scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey_id: Option<String>,
    /// Approver device that signed it, in place of a passkey.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_device_id: Option<Id>,
    /// Reviewed agent key, destination, access scope and time limits.
    pub scope: String,
}

/// The fields of [`super::AuditEvent::GithubRuleReduced`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubRuleReduced {
    /// Affected rule.
    pub rule_id: Id,
    /// Original passkey-approved revision.
    pub revision: i64,
    /// Remaining permission set.
    pub permissions: String,
}

/// The fields of [`super::AuditEvent::AutomaticRuleStopped`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutomaticRuleStopped {
    /// Rule id.
    pub rule_id: Id,
    /// Version that was stopped, or 0 if the database no longer tells.
    pub revision: i64,
    /// Whether the rule was deleted.
    pub deleted: bool,
    /// Whether a verified change made the rule need owner review.
    pub needs_review: bool,
    /// The ID of the app that paused or removed a rule of its own, which no later app with its
    /// name has. Left out for any other stop, as its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<Id>,
    /// Its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<AppName>,
}

/// The fields of [`super::AuditEvent::AutomaticallyApproved`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutomaticallyApproved {
    /// Request id.
    pub id: Id,
    /// New grant or the equivalent grant already live.
    pub grant_id: Id,
    /// Rule id.
    pub rule_id: Id,
    /// Rule version at the decision.
    pub revision: i64,
    /// Window requested in seconds.
    pub requested_secs: u64,
    /// Duration of the grant in seconds.
    pub granted_secs: u64,
    /// Effective GitHub permissions or the verified subject of another access kind.
    pub permissions: String,
    /// Whether this answer reused a live grant.
    pub reused: bool,
}
