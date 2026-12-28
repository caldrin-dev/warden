//! The entries of the SSH relay.

use serde::{Deserialize, Serialize};
use warden_broker_proto::{Id, TargetName, UnixUser};

/// The fields of [`super::AuditEvent::RelaySessionStarted`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelaySessionStarted {
    /// Grant id.
    pub grant_id: Id,
    /// Target name.
    pub target: TargetName,
    /// Login user on the target.
    pub user: UnixUser,
    /// The command of an `exec` session (at most 200 characters, cut
    /// with `…`); `None` for a shell.
    pub command: Option<String>,
}

/// The fields of [`super::AuditEvent::RelaySessionEnded`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelaySessionEnded {
    /// Grant id.
    pub grant_id: Id,
    /// Why it ended (a fixed phrase, never secrets).
    pub reason: String,
    /// Bytes the agent sent on to the target.
    pub bytes_to_target: u64,
    /// Bytes the target sent back (stdout and stderr).
    pub bytes_from_target: u64,
    /// The command's exit status, if the target reported one.
    pub exit_status: Option<u32>,
}

/// The fields of [`super::AuditEvent::RelaySessionRefused`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelaySessionRefused {
    /// Grant id.
    pub grant_id: Id,
    /// Why (a fixed phrase, never secrets).
    pub reason: String,
}

/// The fields of [`super::AuditEvent::RelayLoginRefused`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayLoginRefused {
    /// The user name asked for (the target), or `<invalid>` if it is
    /// not a valid target name.
    pub user: String,
    /// The peer's IP address.
    pub peer: String,
    /// Refused login attempts.
    pub attempts: u32,
}

/// The fields of [`super::AuditEvent::RelayLoginsRefusedHeld`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayLoginsRefusedHeld {
    /// How many distinct addresses were counted (addresses beyond the 1024
    /// held count as one).
    pub peers: u64,
    /// How many connections were refused.
    pub connections: u64,
    /// How many login attempts were refused.
    pub attempts: u64,
}
