//! The entries of GitHub token grants.

use serde::{Deserialize, Serialize};
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{AgentName, Id};

/// The fields of [`super::AuditEvent::GithubTokenMinted`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubTokenMinted {
    /// Grant it was minted under.
    pub grant_id: Id,
    /// The agent.
    pub agent: AgentName,
    /// The installation the token is for.
    pub installation_id: u64,
    /// The permissions the token has, as `name:level`.
    pub permissions: Vec<String>,
    /// When GitHub ends the token, unix seconds.
    pub expires_at: i64,
    /// The repository the token is limited to, as the grant names it. Absent in
    /// the entries 0.12.0 wrote, which a log still holds; every new mint sets it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<RepoName>,
    /// GitHub's id for that repository; absent in the same old entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_id: Option<u64>,
}

/// The fields of [`super::AuditEvent::GithubUnscopedEnded`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubUnscopedEnded {
    /// The request: the grant's, or the pending one.
    pub request_id: Id,
    /// The grant that ended; `None` for a pending request.
    pub grant_id: Option<Id>,
}

/// The fields of [`super::AuditEvent::GithubGrantUnusedEnded`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubGrantUnusedEnded {
    /// The grant that ended.
    pub grant_id: Id,
    /// The agent that held it.
    pub agent: AgentName,
    /// How long it was unused, in seconds that the broker was running.
    pub unused_secs: u64,
    /// How long it could be, in the same seconds.
    pub limit_secs: u64,
}

/// The fields of [`super::AuditEvent::GithubTokenGrantReplaced`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubTokenGrantReplaced {
    /// The grant that ended.
    pub grant_id: Id,
    /// The grant approved in its place.
    pub by_grant: Id,
    /// The ended grant's repositories (by its ids) that the new grant also covers
    /// by id or by name; empty when the ended grant named none.
    pub repository_ids: Vec<u64>,
}

/// The fields of [`super::AuditEvent::GithubRepositoriesResolved`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubRepositoriesResolved {
    /// The request.
    pub request_id: Id,
    /// The ids GitHub gave, in the request's order; empty when it cannot reach
    /// every repository.
    pub repository_ids: Vec<u64>,
    /// Whether the App reaches every repository named.
    pub accessible: bool,
}

/// The fields of [`super::AuditEvent::GithubTokenRefused`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubTokenRefused {
    /// The agent.
    pub agent: AgentName,
    /// The active grant it had, if any.
    pub grant_id: Option<Id>,
    /// The stored request, for refusals before a grant is issued.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<Id>,
    /// Why (a fixed phrase, never secrets).
    pub reason: String,
}

/// The fields of [`super::AuditEvent::GithubTokenRefusalsHeld`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubTokenRefusalsHeld {
    /// The agent.
    pub agent: AgentName,
    /// How many.
    pub count: u64,
}
