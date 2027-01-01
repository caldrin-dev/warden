//! Sources of identity that no release has.

use axum::http::HeaderMap;
use warden_broker_proto::AgentName;

use super::TEST_OWNER;
use crate::identity::IdentitySource;

/// A network that names the test owner as every caller, and no request as a device's.
#[derive(Debug, Clone, Copy)]
pub struct OwnerWithoutDevices;

impl IdentitySource for OwnerWithoutDevices {
    fn caller(&self, _: &HeaderMap) -> Option<String> {
        Some(TEST_OWNER.to_owned())
    }

    fn device(&self, _: &HeaderMap) -> Option<AgentName> {
        None
    }
}
