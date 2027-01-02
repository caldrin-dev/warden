//! The entries of trusted apps and approver devices.

use serde::{Deserialize, Serialize};
use warden_broker_proto::{AppName, AppRole, Id};

/// The fields of [`super::AuditEvent::TrustedAppEnabled`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedAppEnabled {
    /// Request id.
    pub id: Id,
    /// App id, the same for every role of the app.
    pub app_id: Id,
    /// App name.
    pub app: AppName,
    /// The role that it got.
    pub role: AppRole,
    /// The `SHA256:…` fingerprint of its key.
    pub key_fingerprint: String,
    /// When the role ends, unix seconds.
    pub ends_at: i64,
    /// Passkey that signed the approval.
    pub passkey_id: String,
}

/// The fields of [`super::AuditEvent::TrustedAppRemoved`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedAppRemoved {
    /// App id.
    pub app_id: Id,
    /// App name.
    pub app: AppName,
    /// The role that it lost, or null for the app with all of them.
    pub role: Option<AppRole>,
}

/// The fields of [`super::AuditEvent::ApproverDeviceEnrolled`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproverDeviceEnrolled {
    /// Approver device id.
    pub device_id: Id,
    /// What the app calls it.
    pub label: String,
    /// Lowercase hex SHA-256 of its public key.
    pub key_sha256: String,
    /// The app that carried the enrolment.
    pub app: AppName,
    /// Passkey that signed the confirmation.
    pub passkey_id: String,
}

/// The fields of [`super::AuditEvent::ApproverDeviceRemoved`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproverDeviceRemoved {
    /// Approver device id.
    pub device_id: Id,
    /// The app that removed it. Absent for the owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<AppName>,
}
