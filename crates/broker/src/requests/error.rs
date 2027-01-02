//! Why an operation on a request failed.

use warden_broker_proto::AgentName;

use super::{CallLimit, GITHUB_UNAVAILABLE, LimitRefusal, automatic, release};
use crate::agents::AgentError;
use crate::audit::AuditError;
use crate::json_fault::JsonFault;
use crate::policy::PolicyError;

/// Why a request operation failed. Messages never carry secrets, but
/// [`RequestError::Unavailable`] may describe backend internals (addresses,
/// item names) and is shown to callers only as [`BACKEND_UNAVAILABLE`].
///
/// [`BACKEND_UNAVAILABLE`]: super::BACKEND_UNAVAILABLE
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RequestError {
    /// The request breaks policy or is malformed.
    #[error("{0}")]
    Rejected(String),
    /// The agent named calls to AWS that it cannot ask for ahead in these words.
    #[error("{0}")]
    Misnamed(String),
    /// No target has this name.
    #[error("unknown target {0}")]
    UnknownTarget(String),
    /// No API secret has this name.
    #[error("unknown API secret {0}")]
    UnknownSecret(String),
    /// The target's policy item is malformed.
    #[error("target {target}: field {field} invalid: {reason}")]
    TargetInvalid {
        /// Target (item) name.
        target: String,
        /// Offending field.
        field: String,
        /// What is wrong with it.
        reason: String,
    },
    /// The API secret's policy item is malformed.
    #[error("secret {secret}: field {field} invalid: {reason}")]
    SecretInvalid {
        /// Secret (item) name.
        secret: String,
        /// Offending field.
        field: String,
        /// What is wrong with it.
        reason: String,
    },
    /// The secret backend could not answer.
    #[error("secret backend unavailable: {0}")]
    Unavailable(String),
    /// GitHub could not say what the repositories of a GitHub token request are:
    /// unreachable, refusing or answering something unusable. Nothing is stored, so a
    /// later try asks again.
    #[error("{}", GITHUB_UNAVAILABLE)]
    GithubUnavailable,
    /// The same for what a release request names.
    #[error("{}", release::GITHUB_UNAVAILABLE)]
    ReleaseUnavailable,
    /// No such request or grant (or it belongs to another agent).
    #[error("not found")]
    NotFound,
    /// The request is no longer pending.
    #[error("request already decided")]
    AlreadyDecided,
    /// The passkey that authorised the change was removed before it was recorded.
    #[error(
        "this passkey was removed before what it approved was recorded, so nothing was \
         changed; use a passkey that is still enrolled"
    )]
    PasskeyRemoved,
    /// The same for the approver device that authorised it.
    #[error(
        "this approver device was removed before what it approved was recorded, so nothing \
         was changed"
    )]
    ApproverDeviceRemoved,
    /// The app of that approver device lost its role, or was removed.
    #[error(
        "the app of this approver device is no approval screen any more, so nothing was changed"
    )]
    NoApprovalScreen,
    /// A rule was asked for what only the passkey gives, each time.
    #[error("{}", automatic::PASSKEY_ONLY)]
    PasskeyEachTime,
    /// An approver device decided about what only the passkey approves.
    #[error("this request can be approved only with your passkey, on its approval page")]
    PasskeyOnly,
    /// An app would remove a rule of its own that is stopped. Only the owner does.
    #[error("this rule is stopped, and only the owner removes it, on the Access page")]
    OwnerRemoves,
    /// The requesting agent is revoked (or does not exist).
    #[error("agent revoked")]
    AgentRevoked,
    /// No agent has this name.
    #[error("unknown agent {0}")]
    UnknownAgent(AgentName),
    /// The SSH public key is bound to another live request or grant: one of
    /// another agent, or of this agent for another target.
    #[error("this public key is already bound to another request or grant")]
    KeyInUse,
    /// The agent is over one of its [`RequestLimits`]; nothing was stored and
    /// the owner was not asked about this request.
    ///
    /// [`RequestLimits`]: super::RequestLimits
    #[error(transparent)]
    Limited(LimitRefusal),
    /// The same for a call that a trusted app asks for.
    #[error(transparent)]
    CallLimited(CallLimit),
    /// Too many concurrent creates for the same slot; retry.
    #[error("request slot contended; retry")]
    Contended,
    /// An agent operation failed.
    #[error(transparent)]
    Agent(AgentError),
    /// The database failed.
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    /// The audit log could not record the transition, so it did not happen.
    #[error(transparent)]
    Audit(#[from] AuditError),
    /// Stored data could not be encoded or decoded.
    #[error("stored data unreadable: {0}")]
    Encoding(JsonFault),
    /// Stored data failed validation.
    #[error("stored data invalid: {0}")]
    Corrupt(String),
    /// A live grant of the agent cannot be read. The text is for the owner: it names the
    /// grant and the way out, and quotes nothing that is stored.
    #[error("{0}")]
    UnreadableGrant(String),
    /// The GitHub token grants an approval would end are no longer those the owner's
    /// page showed; nothing changed and the owner must review the page again.
    #[error("the GitHub grants to replace changed")]
    ReplacedChanged,
    /// A local resource (randomness, configuration) is unusable.
    #[error("internal error: {0}")]
    Internal(&'static str),
}

impl RequestError {
    /// The error for a failed API secret lookup: like the `From` conversion,
    /// but a malformed item is named as a secret, not a target.
    pub(super) fn from_secret_lookup(e: PolicyError) -> Self {
        match e {
            PolicyError::Invalid {
                item,
                field,
                reason,
            } => Self::SecretInvalid {
                secret: item,
                field,
                reason,
            },
            other => other.into(),
        }
    }
}

impl From<serde_json::Error> for RequestError {
    fn from(e: serde_json::Error) -> Self {
        Self::Encoding(JsonFault::from(&e))
    }
}

impl From<PolicyError> for RequestError {
    fn from(e: PolicyError) -> Self {
        match e {
            PolicyError::NotFound(name) => Self::UnknownTarget(name),
            PolicyError::UnknownSecret(name) => Self::UnknownSecret(name),
            PolicyError::Invalid {
                item,
                field,
                reason,
            } => Self::TargetInvalid {
                target: item,
                field,
                reason,
            },
            PolicyError::Unavailable(m) => Self::Unavailable(m),
            PolicyError::Ca(m) => Self::Unavailable(format!("SSH CA: {m}")),
            PolicyError::NoCommitSigningKey => {
                Self::Rejected(warden_broker_proto::commit_signing::NOT_CONFIGURED.to_owned())
            }
            PolicyError::CommitSigningKey(m) => {
                Self::Unavailable(format!("commit signing key: {m}"))
            }
            PolicyError::NoGithubApp => {
                Self::Rejected(warden_broker_proto::github_token::NOT_CONFIGURED.to_owned())
            }
            PolicyError::GithubApp(m) => Self::Unavailable(format!("GitHub App: {m}")),
            PolicyError::NoReleaseKey => Self::Rejected(
                "no release signing key is configured for this repository".to_owned(),
            ),
            PolicyError::ReleaseKey(m) => Self::Unavailable(format!("release signing key: {m}")),
            PolicyError::NoReleaseApp => {
                Self::Rejected("no release GitHub App is configured".to_owned())
            }
            PolicyError::ReleaseApp(m) => Self::Unavailable(format!("release GitHub App: {m}")),
        }
    }
}
