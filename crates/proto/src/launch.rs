//! Wire types for authenticated launch requests. None conveys an approval.
//! Base64 fields use the standard alphabet and padding. The first item of a
//! header pair is a lower-case name, the second its base64-encoded bytes.

use crate::{
    Ended, Goal, Id, ParseError, SecretName, SessionLabel, TargetName, UnixUser,
    names::is_principal_name, operation::Provider, release::RepoName, tailscale,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

pub mod call;
pub mod read;
#[cfg(test)]
mod tests;

/// The newest launch protocol of an agent that the broker accepts. In protocol 1, which names itself
/// by leaving the field out, an operation ends with the lease that its launch had when it was made.
/// From 2 on, the launcher renews its lease, and an operation lives as long as the current one.
///
/// In both, the agent authenticates every call and renews by registering again. In 3 it does so once,
/// to register. Every other call shows [`Registered::credential`], as those of an app do, and
/// `/v1/launch/renew` renews. Only `/v1/launch/close` takes both, for a launcher that never got the
/// credential.
pub const LAUNCH_PROTOCOL: u8 = 3;

/// The protocol of the launches of trusted apps, [`RegisterLaunch::protocol`]. An app has no
/// launch of an earlier one.
pub const APP_LAUNCH_PROTOCOL: u8 = 3;

/// How long an approved call may be sent and answered, in seconds from its approval. For a
/// deployment, all of its steps.
pub const LIVE_SECS: i64 = 300;

/// Code of a 502 from `use` after Nomad answered a job read with 200.
pub const JOB_WITHHELD: &str = "nomad_job_withheld";

/// No configuration or other part of the job is included in this answer.
pub const JOB_WITHHELD_REASON: &str = "Nomad answered the read, but Warden withheld the job because \
    hiding its periodic, parameterized or multiregion configuration would misrepresent it. \
    The job list can show its status.";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Register {
    /// Absent from launchers of protocol 1. An earlier broker refuses a body that has it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<u8>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloudflare_account: Option<String>,
    pub origin: String,
    pub end_before: i64,
    /// The tailnet that the calls go to, if the target is one. It is left out otherwise, and by
    /// an earlier broker. An earlier launcher refuses an answer that has it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailnet: Option<String>,
    /// From protocol 3 on: what the calls of the launch show, as `Authorization: WardenLaunch
    /// <credential>`. Warden gives it only here. It is left out for the earlier protocols, whose
    /// launchers refuse an answer that has it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
}

/// The tool that runs a session of a trusted launcher, such as `claude`:
/// `^[a-z0-9][a-z0-9-]{0,31}$`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ToolName(String);

impl TryFrom<String> for ToolName {
    type Error = ParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if is_principal_name(&value) {
            Ok(Self(value))
        } else {
            Err(ParseError::new(
                "tool name",
                "must match ^[a-z0-9][a-z0-9-]{0,31}$",
            ))
        }
    }
}
string_newtype!(ToolName);

/// What a trusted launcher calls the project and the session. Only words to show: nothing is
/// allowed by them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Labels {
    pub project: SessionLabel,
    pub session: SessionLabel,
}

/// How a trusted app with the role `launcher` registers a launch.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterLaunch {
    /// [`APP_LAUNCH_PROTOCOL`].
    pub protocol: u8,
    pub session: Id,
    pub generation: Id,
    pub project: Id,
    pub provider: ToolName,
    pub labels: Labels,
}

impl RegisterLaunch {
    /// Checks what the types leave open: the protocol, that the three IDs differ, and the labels
    /// by the rules for a label stated now.
    ///
    /// # Errors
    /// The first of them that does not hold.
    pub fn check_new(&self) -> Result<(), ParseError> {
        if self.protocol != APP_LAUNCH_PROTOCOL {
            return Err(ParseError::new("protocol", "must be 3"));
        }
        if self.session == self.generation
            || self.session == self.project
            || self.project == self.generation
        {
            let why = "session, generation and project must differ";
            return Err(ParseError::new("launch", why));
        }
        self.labels.project.check_new()?;
        self.labels.session.check_new()
    }
}

/// The answer to [`RegisterLaunch`].
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchRegistered {
    /// What the calls of the launch show, as `Authorization: WardenLaunch <credential>`. Warden
    /// gives it only here.
    pub credential: String,
    /// When the lease ends, in unix seconds. From then on the launch is over.
    pub end_before: i64,
    /// How often to renew the lease, in seconds.
    pub renew_after_secs: u32,
    /// Where the services are that the project is enrolled for. One that warden does not know is
    /// left out, and so is the field without any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<ServiceLookup>,
    /// Where the SSH targets are that the project is enrolled for, once for each user. Left out as
    /// the services are.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh: Vec<SshLookup>,
    /// Who signs commits, if the project is enrolled for that. Left out if warden has no such key,
    /// or does not know whose it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<CommitLookup>,
}

/// Where a service is that a project may ask to call. It gives no access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceLookup {
    pub service: SecretName,
    /// Such as `https://api.example.com`, with the port if it is not 443.
    pub origin: String,
}

/// Where an SSH target is that a project may ask to run commands on as `user`. It gives no access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshLookup {
    pub target: TargetName,
    pub user: UnixUser,
    /// A host name or an IP address, without brackets.
    pub host: String,
    pub port: u16,
}

/// Whose commits warden signs, for git's configuration: `user.name`, `user.email` and
/// `user.signingkey`. It gives no access.
///
/// Give the name and the address to git as values, with `git config` or `GIT_CONFIG_KEY_<n>` and
/// `GIT_CONFIG_VALUE_<n>`. Never put them into the text of a configuration file: they can hold `"`,
/// `\`, `#` and `;`, which mean something there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitLookup {
    pub name: String,
    pub email: String,
    /// An OpenSSH public key on one line, without a comment.
    pub public_key: String,
}

/// The answer to the renewal of a lease.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Renewed {
    /// When the lease ends now, in unix seconds.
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
    /// The host the tool called, lower-case and without a port. Every call of a launch to
    /// [`aws::ORIGIN`](crate::aws::ORIGIN) has it, and no other call: an earlier broker refuses a
    /// body that has it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub path_and_query: String,
    #[serde(deserialize_with = "request_headers")]
    pub headers: Vec<(String, String)>,
    pub body_b64: String,
}

// Bound the allocation while reading even a large signed upload envelope.
fn request_headers<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Vec<(String, String)>, D::Error> {
    struct Headers;
    impl<'de> serde::de::Visitor<'de> for Headers {
        type Value = Vec<(String, String)>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("at most 100 header pairs")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut headers = Vec::new();
            while let Some(pair) = seq.next_element()? {
                if headers.len() == 100 {
                    return Err(serde::de::Error::invalid_length(101, &self));
                }
                headers.push(pair);
            }
            Ok(headers)
        }
    }
    d.deserialize_seq(Headers)
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Create {
    pub generation: Id,
    pub request: Request,
}

impl Create {
    /// The body that is posted. Its request can have megabytes, and here this is built once, with
    /// what this crate is optimized for.
    ///
    /// # Errors
    /// Refuse an unencodable request.
    pub fn to_json(&self) -> serde_json::Result<Vec<u8>> {
        serde_json::to_vec(self)
    }
}

/// Exact preflight and registration bytes captured by one supervisor.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Deploy {
    pub generation: Id,
    pub plan: Request,
    pub run: Request,
    pub logs: Option<Log>,
    pub cleanup: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Log {
    pub task: String,
    pub stream: String,
}

impl Deploy {
    /// Commit to both captured requests, the launch, logs and cleanup lookups.
    ///
    /// # Errors
    /// Refuse an unencodable descriptor.
    pub fn digest(&self) -> Result<crate::operation::Digest, ParseError> {
        use sha2::{Digest as _, Sha256};
        let mut hash = Sha256::new();
        hash.update(b"warden-nomad-deploy-v1\0");
        hash.update(
            serde_json::to_vec(self)
                .map_err(|_| ParseError::new("deployment", "invalid descriptor"))?,
        );
        hex::encode(hash.finalize()).parse()
    }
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
    /// The approval was used, and the call was never sent: warden's own login or setup failed.
    /// The HTTP status is that of the provider's refusal, if it gave one.
    NeverSent {
        status: Option<u16>,
    },
}

/// What History, the agent and the launcher say of a call that was never sent.
#[must_use]
pub fn not_sent(provider: &str, status: Option<u16>) -> String {
    let why = no_login(provider, status);
    format!("Not sent: {why}. Nothing was changed, and you can ask again.")
}

/// Why warden has no login of its own at `provider`.
#[must_use]
pub fn no_login(provider: &str, status: Option<u16>) -> String {
    // Without a status nothing says that the provider refused: it may not have been reached,
    // or warden could not read what it logs in with.
    status.map_or_else(
        || format!("warden could not log in to {provider}"),
        |status| format!("{provider} refused warden's own login ({status})"),
    )
}

/// How the broker's reason starts for a call that was sent and has no answer for the session, and for
/// one that may have been sent.
pub const WAS_SENT: &str = "The call was sent";
pub const MAY_BE_SENT: &str = "The call may have been sent";

/// Whether `reason`, of the broker, says by itself how far a call got.
#[must_use]
pub fn says_how_far(reason: &str) -> bool {
    reason.starts_with(WAS_SENT) || reason.starts_with(MAY_BE_SENT)
}

/// As [`not_sent`], of the call to `target`, a path with or without its query. Warden logs in
/// for none where the tool logs in to Tailscale itself, so only setting the call up can have
/// failed there.
#[must_use]
pub fn not_sent_call(provider: &Provider, target: &str, status: Option<u16>) -> String {
    let path = target.split_once('?').map_or(target, |(path, _)| path);
    let own_login = matches!(provider, Provider::Tailscale { .. }) && tailscale::is_login(path);
    if own_login && status.is_none() {
        return "Not sent: warden could not set the call up. Nothing was changed, and you can \
                ask again."
            .to_owned();
    }
    let said = not_sent(provider.name(), status);
    if matches!(provider, Provider::Aws { .. }) && status.is_some() {
        // Most often the role does not trust warden, which no other try changes.
        return format!("{said} If AWS refuses it again, tell the owner.");
    }
    said
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub operation_b64: String,
    pub status: Status,
    /// What ended the operation before it was sent, or before the last step of a deployment,
    /// whose plan may then have been sent. Left out otherwise, and for launchers of protocol 1,
    /// which refuse a body that has it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<Ended>,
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

impl Execute {
    /// The body that is posted, as [`Create::to_json`] has it.
    ///
    /// # Errors
    /// Refuse an unencodable request.
    pub fn to_json(&self) -> serde_json::Result<Vec<u8>> {
        serde_json::to_vec(self)
    }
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
