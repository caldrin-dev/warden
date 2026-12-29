//! The entries of operations: calls through `warden launch`, and those of a controller.

use serde::{Deserialize, Serialize};
use warden_broker_proto::{DelegateName, Id};

/// The fields of [`super::AuditEvent::ProxyOperation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyOperation {
    /// Who asked for it.
    pub principal: warden_broker_proto::operation::Principal,
    /// Its launch.
    pub generation: Id,
    /// Its id.
    pub operation: Id,
    /// Digest of all its bytes.
    pub digest: warden_broker_proto::operation::Digest,
    /// Its new state.
    pub outcome: String,
    /// Passkey that signed the approval, for one that the owner approved. Written as null without
    /// one, as in every earlier entry: leaving it out would change the bytes that their hashes
    /// cover.
    pub passkey_id: Option<String>,
    /// Approver device that signed it, in place of a passkey.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_device_id: Option<Id>,
    /// The request that asked for it, for the owner's approval. Left out otherwise, and
    /// by brokers from before operations were requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<Id>,
    /// Who or what ended it, for the outcomes `revoked`, `stopped` and `never-sent`. Left out
    /// otherwise, and by brokers from before operations were requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    /// The automatic approval rule that approved it, or the deployment that it is a step
    /// of, and the version of that, for such an approval. It has no `passkey_id`: the entry
    /// for saving the rule has one. The outcome `consumed` of the call of a trusted app has the
    /// rule too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<Id>,
    /// See `rule_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    /// The HTTP status that the provider answered, for the outcome `completed`: from 400
    /// on the provider refused the call or failed. For `never-sent`, that of the refused login,
    /// if it gave one. Left out otherwise, also for a command over SSH and a signature on a commit,
    /// and by brokers from before operations were requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    /// The exit status of a command that a trusted app had run over SSH, in place of `http_status`
    /// for the outcome `completed`. Left out otherwise, and by brokers from before such commands.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_status: Option<u32>,
}

/// The fields of [`super::AuditEvent::NativeOperation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeOperation {
    /// Authenticated controller.
    pub delegate: DelegateName,
    /// Trusted logical session.
    pub session: String,
    /// Controller's launch generation.
    pub generation: String,
    /// Unique operation identifier.
    pub nonce: String,
    /// Repository at the time the operation was requested.
    pub repository: String,
    /// Target and right without free text.
    pub resource: String,
    /// State change or outcome code.
    pub outcome: String,
}

/// The fields of [`super::AuditEvent::NativeCommitSigned`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeCommitSigned {
    /// Authenticated controller.
    pub delegate: DelegateName,
    /// Operation nonce.
    pub nonce: String,
    /// Lowercase SHA-256 of the Git payload.
    pub payload_sha256: String,
    /// Signing key's public fingerprint.
    pub key_fingerprint: String,
}

/// The fields of [`super::AuditEvent::NativeRefusalsHeld`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeRefusalsHeld {
    /// Authenticated controller.
    pub delegate: DelegateName,
    /// Number of additional refused operations.
    pub count: u64,
}

/// The fields of [`super::AuditEvent::NativeClosed`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeClosed {
    /// Controller identifier.
    pub delegate: DelegateName,
    /// Closed launch generation.
    pub generation: String,
}
