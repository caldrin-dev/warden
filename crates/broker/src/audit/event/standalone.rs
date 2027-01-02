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
}
