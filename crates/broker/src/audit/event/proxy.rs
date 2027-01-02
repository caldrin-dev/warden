//! The entries of proxied HTTP calls.

use serde::{Deserialize, Serialize};
use warden_broker_proto::Id;

use crate::proxy::CallEnd;

/// The fields of [`super::AuditEvent::ProxyCallStarted`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyCallStarted {
    /// Grant id.
    pub grant_id: Id,
    /// Request method.
    pub method: String,
    /// Origin and path of the URL (no query).
    pub url: String,
}

/// The fields of [`super::AuditEvent::ProxyCall`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyCall {
    /// Grant id.
    pub grant_id: Id,
    /// Request method, or `invalid`.
    pub method: String,
    /// Origin and path of the URL (no query), or `invalid`.
    pub url: String,
    /// Upstream status, if a response arrived.
    pub status: Option<u16>,
    /// Upstream body length, before redaction.
    pub response_bytes: u64,
    /// Secret occurrences removed from the response.
    pub redactions: u32,
    /// `ok`, or the message the agent was given.
    pub outcome: String,
    /// Why the broker stopped the upstream call before it finished, if it
    /// did. Absent for a call that ran to its end, including one whose
    /// response was then withheld. `status` and `response_bytes` then say
    /// how far the answer had come. If `outcome` ends in `during the call`,
    /// the upstream may have acted on the call all the same; otherwise it
    /// was stopped before it was sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aborted: Option<CallEnd>,
}
