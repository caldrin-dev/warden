//! Shared wire types for the warden approval broker.
//!
//! Validated newtypes reject invalid input both through `TryFrom<String>` and
//! on deserialization.

#![deny(clippy::indexing_slicing, clippy::string_slice)]

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A value failed validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid {what}: {reason}")]
pub struct ParseError {
    what: &'static str,
    reason: Cow<'static, str>,
}

impl ParseError {
    const fn new(what: &'static str, reason: &'static str) -> Self {
        Self {
            what,
            reason: Cow::Borrowed(reason),
        }
    }

    /// Text refused for its character `c`, the `position`th counted from 1. Names
    /// the code point, so that it can be found, and never the text around it.
    fn at(what: &'static str, reason: &'static str, c: char, position: usize) -> Self {
        let code_point = u32::from(c);
        Self {
            what,
            reason: Cow::Owned(format!(
                "{reason}: U+{code_point:04X} at character {position}"
            )),
        }
    }
}

/// Implements the shared boilerplate of a validated string newtype.
macro_rules! string_newtype {
    ($name:ident) => {
        impl $name {
            /// The validated value.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl FromStr for $name {
            type Err = ParseError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::try_from(s.to_owned())
            }
        }
    };
}

pub mod approver;
pub mod aws;
pub mod aws_policy;
pub mod cloudflare;
pub mod commit_signing;
pub mod doctor;
mod free_text;
pub mod github_permissions;
pub mod github_token;
mod grant;
pub mod json;
pub mod launch;
mod names;
pub mod offers;
pub mod operation;
pub mod output;
pub mod permissions;
pub mod release;
pub mod request_set;
mod session;
pub mod signing;
pub mod tailscale;
mod trusted_app;
mod window;
mod withheld;
mod wordlist;
mod words;

pub use self::free_text::{is_hidden_char, is_presentation_selector, plain_line};
pub use self::grant::{
    ApiGrant, GrantAccess, GrantView, ListedGrant, ProxyRequest, ProxyResponse, RelayGrant,
    SshGrant,
};
pub use self::names::{AgentName, DelegateName, Goal, SecretName, TargetName, UnixUser};
pub use self::session::{SessionLabel, SessionLink};
pub use self::trusted_app::{
    AppName, AppRole, ENROLMENT_NAMESPACE, TrustedAppAccess, enrolment_message,
};
pub use self::window::Window;
pub use self::withheld::Withheld;
pub use commit_signing::CommitSigningGrant;
pub use github_token::{GithubTokenAccess, GithubTokenGrant};

/// 16 bytes of OS randomness as 32 lowercase hex characters.
///
/// # Panics
///
/// Panics if the operating system cannot provide randomness, which leaves no
/// safe way to continue.
fn random_hex16() -> String {
    let mut bytes = [0_u8; 16];
    #[expect(
        clippy::expect_used,
        reason = "without OS randomness there is no safe identifier to give, so stop"
    )]
    getrandom::fill(&mut bytes).expect("OS random number generator unavailable");
    hex::encode(bytes)
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// What access is being requested.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Access {
    /// SSH certificate for a user on a target.
    Ssh {
        /// Target host to access.
        target: TargetName,
        /// Unix account to log in as.
        user: UnixUser,
        /// OpenSSH `ssh-ed25519` public key to certify. Not validated here to
        /// keep this crate dependency-light; the server must parse it as an
        /// OpenSSH `ssh-ed25519` public key before use.
        public_key: String,
    },
    /// Brokered HTTPS calls that use a stored API secret.
    Api {
        /// Name of the secret the broker injects on the agent's behalf.
        secret: SecretName,
        /// Methods the grant should allow: uppercase tokens, a subset of the
        /// item's. Absent means the read-only methods the item allows.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        methods: Option<Vec<String>>,
        /// Path prefix the grant should be limited to, under the item's.
        /// Absent means the item's prefix.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path_prefix: Option<String>,
    },
    /// Commit signing by the broker's key, in the agent's name.
    #[serde(rename = "commit_signing")]
    CommitSigning {},
    /// A short-lived GitHub App installation token, minted by the broker.
    #[serde(rename = "github_token")]
    GithubToken(GithubTokenAccess),
    /// A release made by the broker: the tag, a signed manifest and the
    /// publication.
    Release {
        /// The repository the release is made in.
        repository: release::RepoName,
        /// The tag the release is made at.
        tag: release::ReleaseTag,
        /// The commit the tag points at.
        commit: release::CommitId,
    },
    /// The next releases of a repository, asked for before there is a tag or a commit. Approving
    /// it saves a rule and gives no grant.
    #[serde(rename = "release_permission")]
    ReleasePermission {
        /// The repository that the releases are made in.
        repository: release::RepoName,
        /// How many of them.
        count: release::ReleaseCount,
    },
    /// One call through `warden launch`. Only the broker's launch routes make such a
    /// request.
    Operation(Box<operation::OperationAccess>),
    /// A type of permission for calls through `warden launch`, named before there is a call.
    Permission(Box<permissions::OperationPermission>),
    /// To trust an app, by its key, for one role. Only the owner's passkey can approve it.
    #[serde(rename = "trusted_app")]
    TrustedApp(Box<TrustedAppAccess>),
    /// One call that a trusted app asks the broker to make for a launch. Only the broker makes
    /// such a request, for an app: no agent can ask for one.
    Call(Box<launch::call::CallAccess>),
}

impl Access {
    /// Checks what [`CreateRequest::check_new`] checks of the access alone.
    ///
    /// # Errors
    ///
    /// The first field that fails, without quoting it.
    pub fn check_new(&self) -> Result<(), ParseError> {
        match self {
            Self::GithubToken(access) => access.check_new(),
            Self::Release { tag, .. } => tag.check_new(),
            Self::Permission(permission) => permission.check_new(),
            Self::Call(call) => call.project_label.check_new(),
            Self::Ssh { .. }
            | Self::Api { .. }
            | Self::CommitSigning {}
            | Self::ReleasePermission { .. }
            | Self::Operation(_)
            | Self::TrustedApp(_) => Ok(()),
        }
    }

    /// Whether approving this saves a rule for later and gives nothing now.
    #[must_use]
    pub const fn asks_ahead(&self) -> bool {
        match self {
            Self::Permission(_) | Self::ReleasePermission { .. } => true,
            Self::Ssh { .. }
            | Self::Api { .. }
            | Self::CommitSigning {}
            | Self::GithubToken(_)
            | Self::Release { .. }
            | Self::Operation(_)
            | Self::TrustedApp(_)
            | Self::Call(_) => false,
        }
    }
}

/// In an offered secret's methods: any method except `CONNECT` and `TRACE` can be asked
/// for. A CLI that does not know it prints it as it is.
pub const ANY_METHOD: &str = "*";

/// The methods that cannot modify anything on the server.
pub const READ_ONLY_METHODS: [&str; 2] = ["GET", "HEAD"];

/// Whether `methods` is non-empty and every method in it is one of
/// [`READ_ONLY_METHODS`]. An empty list is not read-only: fail closed.
#[must_use]
pub fn is_read_only(methods: &[String]) -> bool {
    !methods.is_empty()
        && methods
            .iter()
            .all(|m| READ_ONLY_METHODS.contains(&m.as_str()))
}

/// What a grant of `methods` is warned to be able to do: the methods other
/// than `GET` and `HEAD`, in order, or `unverified scope` for an empty list.
/// Empty exactly when `methods` is [`is_read_only`].
#[must_use]
pub fn modifying_methods(methods: &[String]) -> Vec<&str> {
    if methods.is_empty() {
        vec!["unverified scope"]
    } else {
        methods
            .iter()
            .map(String::as_str)
            .filter(|m| !READ_ONLY_METHODS.contains(m))
            .collect()
    }
}

/// `path` is `prefix` or below it, on a segment boundary: `/api` covers
/// `/api` and `/api/x` but not `/apiary`; `/api/` covers `/api/` and
/// `/api/x` but not `/api`.
#[must_use]
pub fn under_prefix(path: &str, prefix: &str) -> bool {
    match path.strip_prefix(prefix) {
        Some(rest) => prefix.ends_with('/') || rest.is_empty() || rest.starts_with('/'),
        None => false,
    }
}

/// Body of `POST` to create a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateRequest {
    /// Why access is needed.
    pub goal: Goal,
    /// What is being requested.
    pub access: Access,
    /// How long the access should last.
    pub window: Window,
    /// The name the session making the request states for itself: the agent's
    /// claim, not an identity. Part of the fingerprint when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionLabel>,
    /// A link to where the request came from, as the agent states it. Part of the
    /// fingerprint when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<SessionLink>,
}

impl CreateRequest {
    /// Checks a request an agent sends now with the rules for new requests: its
    /// free text (the goal, the session label and the directory of an automatic
    /// GitHub request) and the name of a release tag. Deserializing applies only
    /// the more lenient rules stored requests are read with, so whatever takes a
    /// request from an agent calls this.
    ///
    /// # Errors
    ///
    /// The first field that fails, without quoting it.
    pub fn check_new(&self) -> Result<(), ParseError> {
        self.goal.check_new()?;
        if let Some(session) = &self.session {
            session.check_new()?;
        }
        self.access.check_new()
    }
}

/// Request or grant identifier: 32 lowercase hex characters.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Id(String);

impl Id {
    /// A fresh identifier from 16 bytes of OS randomness.
    ///
    /// # Panics
    ///
    /// Panics if the operating system cannot provide randomness, which leaves
    /// no safe way to continue.
    #[must_use]
    pub fn random() -> Self {
        Self(random_hex16())
    }
}

impl TryFrom<String> for Id {
    type Error = ParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if is_lower_hex(&value, 32) {
            Ok(Self(value))
        } else {
            Err(ParseError::new("id", "must be 32 lowercase hex characters"))
        }
    }
}
string_newtype!(Id);

/// Short request digest, `xxxx-xxxx-xxxx`: the form on the wire, in the
/// database and in the audit log. People read it as [`Fingerprint::words`],
/// which is the same 48 bits.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Fingerprint(String);

impl TryFrom<String> for Fingerprint {
    type Error = ParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let ok = value.len() == 14
            && value.split('-').count() == 3
            && value.split('-').all(|group| is_lower_hex(group, 4));
        if ok {
            Ok(Self(value))
        } else {
            Err(ParseError::new(
                "fingerprint",
                "must look like xxxx-xxxx-xxxx",
            ))
        }
    }
}
string_newtype!(Fingerprint);

/// Fingerprint of a request as made by an agent: the first 6 bytes of the
/// SHA-256 of the JSON encoding of `(agent, req)`, hex, in groups of four.
///
/// # Panics
///
/// Never in practice: serializing these plain types to JSON cannot fail.
#[must_use]
pub fn fingerprint(agent: &AgentName, req: &CreateRequest) -> Fingerprint {
    #[expect(
        clippy::expect_used,
        reason = "these are plain types with string keys, which serde_json cannot refuse"
    )]
    let bytes = serde_json::to_vec(&(agent, req)).expect("wire types always serialize");
    let [b0, b1, b2, b3, b4, b5, ..]: [u8; 32] = Sha256::digest(bytes).into();
    Fingerprint(format!(
        "{b0:02x}{b1:02x}-{b2:02x}{b3:02x}-{b4:02x}{b5:02x}"
    ))
}

/// Response to creating a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedResponse {
    /// Request identifier.
    pub id: Id,
    /// Fingerprint the approver sees.
    pub fingerprint: Fingerprint,
    /// Whether this call made the request: `false` when the broker answered with
    /// one already pending in its place, which another process may have made.
    /// `None` from brokers older than the field, which do not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<bool>,
    /// The rule answered immediately, when present. Status returns the grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub automatic: Option<AutomaticApproval>,
    /// When the request expires if the owner does not answer, Unix seconds. `None` when a
    /// rule answered it, and from brokers older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    /// Why the owner's rule for releases of this repository did not approve the request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_note: Option<String>,
}

/// How a matching automatic approval rule answered a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomaticApproval {
    /// A fresh grant was recorded.
    Granted,
    /// Equivalent access was already live.
    Reused,
}

/// One of the agent's own requests still waiting for the owner, as listed by
/// `GET /v1/requests`. It has no approval link: that goes to the owner, and the
/// broker keeps only its hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRequest {
    /// Request identifier.
    pub id: Id,
    /// Fingerprint the approver sees.
    pub fingerprint: Fingerprint,
    /// The goal, as sent.
    pub goal: Goal,
    /// The access, as sent.
    pub access: Access,
    /// The window, as sent.
    pub window: Window,
    /// The session label, as sent. Part of the fingerprint when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionLabel>,
    /// The link about the work, as sent. Part of the fingerprint when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<SessionLink>,
    /// When the request was made, Unix seconds.
    pub created_at: i64,
    /// When it expires unless decided first, Unix seconds.
    pub expires_at: i64,
}

/// Lifecycle state of a request as seen by the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum RequestStatus {
    /// Waiting for the owner.
    Pending,
    /// Approved; the grant is attached.
    Approved(GrantView),
    /// Approved without a grant. A permission for calls through `warden launch`: such calls go
    /// through without asking, by a rule of the owner. Or a trusted app: it has its role.
    Allowed {
        /// When that ends, Unix seconds. `None` if it has no end.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until: Option<i64>,
    },
    /// Denied by the owner.
    Denied,
    /// Expired without a decision.
    Expired,
    /// Ended before any decision: withdrawn by the agent that made it, or by the broker.
    Cancelled,
    /// Revoked after approval.
    Revoked,
    /// Failed, for example no notifier could deliver.
    Error {
        /// What went wrong.
        message: String,
    },
}

/// Answer to `GET /v1/requests/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusAnswer {
    /// The state of the request.
    #[serde(flatten)]
    pub status: RequestStatus,
    /// What ended the request, or the approval of its call before it was sent, or before the
    /// last step of a deployment, whose plan may then have been sent. Absent while neither has
    /// ended, for a grant that ended later, and from brokers of 0.36.0 and earlier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<Ended>,
}

/// What ended a request, or the approval of a call of `warden launch` before it was sent, or
/// before the last step of a deployment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ended {
    /// The cause, such as `caller timeout`. A newer broker can know others.
    pub by: String,
    /// The same as a clause for people: `the owner did not answer within 30 minutes`.
    pub reason: String,
}

/// Body of `GET /v1/info`: the signing protocols the broker accepts and
/// the audience a signed request must name. Clients pin the audience when
/// they log in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InfoResponse {
    /// Accepted protocol identifiers, for example
    /// [`signing::PROTOCOL`].
    pub protocols: Vec<String>,
    /// The broker's audience.
    pub audience: signing::Audience,
    /// Legacy hint for the duration of an automatic GitHub grant request.
    /// Absent from brokers older than GitHub tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_token_max_window: Option<Window>,
    /// Whether GitHub token grants name their repositories. `false` from brokers
    /// older than that, which a newer CLI must not send repositories to.
    #[serde(default)]
    pub scoped_github_tokens: bool,
    /// Whether GitHub token requests may name extra permissions and a mint may
    /// narrow them. `false` from brokers older than that, which refuse a body that
    /// names either.
    #[serde(default)]
    pub github_token_permissions: bool,
    /// The newest [`launch::LAUNCH_PROTOCOL`] the broker accepts. 0 from brokers older than
    /// protocol 2, which refuse a registration that names one.
    #[serde(default)]
    pub launch_protocol: u8,
    /// Whether an agent can ask the owner to trust an app. `false` from brokers older than
    /// that, which refuse such a request.
    #[serde(default)]
    pub trusted_apps: bool,
    /// The domains under which a call of a launch can name its host, such as [`aws::DOMAIN`].
    /// Absent from brokers older than that, which refuse a call that names one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub launch_hosts: Vec<String>,
}

/// Error body returned by the API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    /// Human-readable message.
    pub error: String,
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "a test that reads past the end must fail"
)]
mod free_text_tests;
#[cfg(test)]
mod tests;
