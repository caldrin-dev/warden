//! The entries of commit signing.

use serde::{Deserialize, Serialize};
use warden_broker_proto::{AgentName, Id};

/// The fields of [`super::AuditEvent::CommitSigned`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitSigned {
    /// Grant it was signed under.
    pub grant_id: Id,
    /// The agent.
    pub agent: AgentName,
    /// The id git gives the commit with this signature, as git lays it out. The
    /// signature stays valid under another layout, which makes another id: use
    /// `payload_sha256` to tell whether a commit is this one.
    pub commit: String,
    /// Lowercase hex SHA-256 of what was signed: the commit object without its
    /// signature header.
    pub payload_sha256: String,
    /// Parent ids, as the commit says.
    pub parents: Vec<String>,
    /// Tree id, as the commit says.
    pub tree: String,
    /// The author header, as the commit says: the agent's word, not checked.
    pub author: String,
    /// The committer header, likewise. Absent in entries of 0.27.0 and older.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committer: Option<String>,
    /// `SHA256:…` fingerprint of the key that signed.
    pub key_fingerprint: String,
}

/// The fields of [`super::AuditEvent::CommitSigningRefused`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitSigningRefused {
    /// The agent.
    pub agent: AgentName,
    /// The active grant it had, if any.
    pub grant_id: Option<Id>,
    /// Why (a fixed phrase, never secrets).
    pub reason: String,
    /// Lowercase hex SHA-256 of the payload, if it could be read.
    pub payload_sha256: Option<String>,
}

/// The fields of [`super::AuditEvent::CommitSigningRefusalsHeld`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitSigningRefusalsHeld {
    /// The agent.
    pub agent: AgentName,
    /// How many.
    pub count: u64,
}
