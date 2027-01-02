//! The entries of the standalone mode.

use serde::{Deserialize, Serialize};
use warden_broker_proto::Id;

use crate::store::standalone::start_over::Forgotten;

/// The fields of [`super::AuditEvent::StartedOver`]: the first entry of a deployment after those
/// that it took over.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartedOver {
    /// The deployment that is gone.
    pub deployment: Id,
    /// What it held.
    pub forgotten: Forgotten,
    /// The root helper signed for it. Otherwise the database was prepared without one, and
    /// whoever could become the owner of the database started over.
    pub by_helper: bool,
    /// A deployment that the database did not know, whose secrets go at the next start as well.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub also_forgotten: Option<Id>,
}

/// The fields of [`super::AuditEvent::ServiceKeysMade`]. Both are fingerprints, as in
/// `warden_standalone.service_keys`, which got its row with this entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceKeysMade {
    /// Of the key that signs what warden tells a phone.
    pub receipt_key: String,
    /// Of the key of the TLS listener.
    pub listener_key: String,
}

/// The fields of [`super::AuditEvent::StartRefused`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartRefused {
    /// The code that the control socket reports.
    pub reason: String,
}

/// The fields of [`super::AuditEvent::FormerSecretsRemoving`]. A deletion that was cut short is
/// done again, with another entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormerSecretsRemoving {
    /// The deployment that was started over.
    pub deployment: Id,
}
