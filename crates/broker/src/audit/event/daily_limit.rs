//! The entries of a grant or a rule that reached its limit for the day.

use serde::{Deserialize, Serialize};
use warden_broker_proto::{AgentName, Id};

/// The fields of [`super::AuditEvent::CommitSigningLimitReached`],
/// [`super::AuditEvent::ProxyCallLimitReached`] and
/// [`super::AuditEvent::RelaySessionLimitReached`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantLimitReached {
    /// The grant.
    pub grant_id: Id,
    /// The agent.
    pub agent: AgentName,
    /// The limit.
    pub limit: u32,
}

/// The fields of [`super::AuditEvent::CommitSigningLimitNotified`],
/// [`super::AuditEvent::ProxyCallLimitNotified`] and
/// [`super::AuditEvent::RelaySessionLimitNotified`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantLimitNotified {
    /// The grant.
    pub grant_id: Id,
    /// Name of the channel that delivered the notification.
    pub channel: String,
}

/// The fields of [`super::AuditEvent::LaunchCallLimitReached`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleLimitReached {
    /// The rule.
    pub rule_id: Id,
    /// The agent.
    pub agent: AgentName,
    /// The limit.
    pub limit: u32,
}

/// The fields of [`super::AuditEvent::LaunchCallLimitNotified`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleLimitNotified {
    /// The rule.
    pub rule_id: Id,
    /// Name of the channel that delivered the notification.
    pub channel: String,
}
