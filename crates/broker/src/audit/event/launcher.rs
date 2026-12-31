//! The entries of launchers: trusted apps that say where a call comes from.

use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use warden_broker_proto::launch::ToolName;
use warden_broker_proto::operation::Principal;
use warden_broker_proto::{AppName, Id};

/// The fields of [`super::AuditEvent::LauncherEnrolment`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LauncherEnrolment {
    /// The ID of the app, which no later app with its name has.
    pub app_id: Id,
    /// Its name.
    pub app: AppName,
    /// Lowercase hex SHA-256 of the list, each entry in compact JSON, sorted by that text.
    pub digest: String,
    /// How many permissions the list has, 0 if this ended all of them.
    pub entries: usize,
}

/// The fields of [`super::AuditEvent::LaunchRegistered`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchRegistered {
    /// The ID of the app, which no later app with its name has.
    pub app_id: Id,
    /// Its name.
    pub app: AppName,
    /// The session, as the app names it.
    pub session: Id,
    /// Which launch of the app it is.
    pub generation: Id,
    /// The project, which was enrolled for the app.
    pub project: Id,
    /// The tool that runs the session.
    pub provider: ToolName,
    /// When its lease ends.
    pub end_before: i64,
}

/// The fields of [`super::AuditEvent::CallsRefused`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallsRefused {
    /// The ID of the app, which no later app with its name has.
    pub app_id: Id,
    /// Its name.
    pub app: AppName,
    /// Refused because the project may not ask for them.
    pub not_enrolled: u64,
    /// Refused because too many calls of the launch were waiting.
    pub waiting: u64,
    /// Refused because the broker held as many calls of the app as it can.
    pub room: u64,
    /// Refused because the secret backend was read, or had been, for too many calls, checks and
    /// registrations, or because too many checks were under way.
    pub lookups: u64,
    /// Refused because the app asked for too many in a short time.
    pub rate: u64,
    /// Bytes that the app handed over for an approved call and that do not make it. Left out
    /// when there are none, as in the entries that had no such count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mismatched: Option<NonZeroU64>,
    /// Refused because no rule approves them and the app wants nobody asked. Left out when there
    /// are none, as above.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_rule: Option<NonZeroU64>,
}

/// The fields of [`super::AuditEvent::AskAcknowledged`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskAcknowledged {
    /// The request that waits.
    pub id: Id,
    /// The name of the app whose approval screen has it.
    pub app: AppName,
}

/// The fields of [`super::AuditEvent::LaunchCallLeft`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchCallLeft {
    /// The ID of the app, which no later app with its name has.
    pub app_id: Id,
    /// The request that waits on.
    pub request_id: Id,
}

/// What became of a pass. One that ends by itself has no entry for that.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PassOutcome {
    /// An approval became one.
    Given,
    /// A later call used it.
    Used,
    /// It was ended before a call used it.
    Revoked,
}

/// The fields of [`super::AuditEvent::LaunchPass`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchPass {
    /// The ID of the app, which no later app with its name has.
    pub app_id: Id,
    /// The request that the owner approved for one time, and whose command left before the call was
    /// sent.
    pub request_id: Id,
    pub outcome: PassOutcome,
    /// When it ends by itself, Unix seconds.
    pub ends_at: i64,
    /// The request of the call that used it. Left out otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_by: Option<Id>,
    /// Who or what ended it, for `revoked`. Left out otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
}

/// The fields of [`super::AuditEvent::LaunchCommitSigned`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchCommitSigned {
    /// The ID of the app, which no later app with its name has.
    pub app_id: Id,
    /// The approved operation.
    pub operation: Id,
    /// Lowercase hex SHA-256 of the commit object that was signed.
    pub payload_sha256: String,
    /// The public fingerprint of the key.
    pub key_fingerprint: String,
}

/// The fields of [`super::AuditEvent::LaunchRenewed`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchRenewed {
    /// Whose launch it is.
    pub principal: Principal,
    /// Which launch.
    pub generation: Id,
    /// When its lease ends now.
    pub end_before: i64,
}
