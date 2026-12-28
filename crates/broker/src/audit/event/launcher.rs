//! The entries of launchers: trusted apps that say where a call comes from.

use serde::{Deserialize, Serialize};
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
