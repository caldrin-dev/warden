//! Wire types for authenticated launch requests. None conveys an approval.
//! Base64 fields use the standard alphabet and padding. The first item of a
//! header pair is a lower-case name, the second its base64-encoded bytes.

use crate::{Goal, Id, TargetName, release::RepoName};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Register {
    pub session: Id,
    pub generation: Id,
    pub project: Id,
    pub repository: RepoName,
    pub target: TargetName,
    pub goal: Goal,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registered {
    pub origin: String,
    pub end_before: i64,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Http,
    WebSocket,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub transport: Transport,
    pub method: String,
    pub path_and_query: String,
    pub headers: Vec<(String, String)>,
    pub body_b64: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Create {
    pub generation: Id,
    pub request: Request,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pending,
    Approved,
    Expired,
    Denied,
    Cancelled,
    Revoked,
    Uncertain,
    Completed,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub operation_b64: String,
    pub status: Status,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reference {
    pub operation_b64: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Close {
    pub generation: Id,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Execute {
    pub operation_b64: String,
    pub request: Request,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body_b64: String,
}

/// Broker-to-launcher text frames. The signed digest of the opening
/// request binds the exact first text frame, a serialized [`Execute`].
/// Between Head and End, binary messages carry projected log bytes or
/// one complete exec message. Disconnect without End is inconclusive.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Control {
    Head {
        status: u16,
        headers: Vec<(String, String)>,
    },
    End,
}
