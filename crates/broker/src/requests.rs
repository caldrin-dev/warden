//! Request lifecycle: creation with policy checks, owner notification,
//! long-poll status, decisions, expiry and revocation.
//!
//! Every state change runs to completion on its own task (dropping the caller
//! cannot interrupt it) in one `BEGIN IMMEDIATE` transaction. The log is never
//! written inside that transaction. A change that gives access has its entry
//! written first, so the audit trail never misses it (a change that then fails
//! leaves an entry and a note that it did not happen); one that ends access does
//! not wait for the log, see [`revocation`]. After the commit the affected request ids are published
//! on the [`StatusBus`] so long-polls wake up, and relay sessions of revoked
//! grants are ended.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest as _, Sha256};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row as _};
use url::Url;
use warden_broker_proto::github_permissions::PermissionSet;
use warden_broker_proto::{
    AgentName, CreateRequest, DelegateName, Fingerprint, GithubTokenGrant, GrantAccess, GrantView,
    Id, TargetName, UnixUser,
};

use crate::agents::AgentError;
use crate::audit::{AuditError, AuditEvent, AuditLog};
use crate::audit_throttle::{Allowance, AuditThrottles, Summary, Throttle};
use crate::background::Background;
use crate::github_app::GithubApi;
use crate::json_fault::JsonFault;
use crate::notify::Notifier;
use crate::per_agent::AgentPeriods;
use crate::policy::{
    ApiSecretPolicy, CommitSigningPolicy, GithubTokenPolicy, PolicyError, SecretBackend, SshTarget,
};
use crate::proxy::{CallSlots, ProxyLimits};
use crate::relay::{LiveSessions, RelayEndpoint};

pub mod revocation;
mod transition;

pub(crate) use self::renewal::renewable;
#[cfg(feature = "testkit")]
pub use self::revocation::write_entries_within;
pub use self::revocation::{
    AuditOutcome, EntriesWritten, StoredEntries, unwritten_entries, write_entries,
};
pub(crate) use self::transition::{
    CommitError, HOLD_WAIT, LOCK_WAIT, WriteTx, begin, begin_recorded, commit_recorded, detached,
};
#[cfg(feature = "testkit")]
pub(crate) use self::transition::{LOCK_TIMEOUT_MS, lock_writes};

pub(crate) mod active_operations;
mod ahead;
mod approver_device;
mod audit_notices;
pub(crate) mod automatic;
mod bus;
pub(crate) mod call_outcome;
mod choice;
mod clock;
mod commit_signing;
mod daily_use;
mod device_read;
pub(crate) mod device_tokens;
mod ended;
mod github_overlap;
mod github_permissions;
mod github_pick;
mod github_scope;
mod github_token;
pub(crate) mod launches;
mod limits;
mod link_hash;
mod link_hosts;
mod linked_rule;
mod listening;
mod methods;
pub(crate) mod operation;
mod pending;
mod pending_view;
mod read_once;
mod release;
mod release_approval;
mod release_outcome;
mod release_steps;
mod release_version;
mod renewal;
mod trimmed;
mod trusted_app;
mod unused;
mod watchdog;

use self::watchdog::{WatchedLock, Work};

pub use self::active_operations::{
    ActiveOperation, ActiveOperations, OperationState, UnreadableOperation,
};
pub use self::approver_device::remove_approver_device;
pub(crate) use self::approver_device::{NO_ROLE, OVER, RemovingApp};
pub use self::audit_notices::Teller;
pub(crate) use self::audit_notices::{Trouble, trouble_read_only};
pub use self::automatic::PermissionTerms;
pub use self::bus::StatusBus;
pub use self::choice::{ALL_REPOSITORIES, Choice, LEAVE_ONE, LeftOut, NOT_ASKED};
pub(crate) use self::choice::{LEAVE_A_METHOD, NOT_IN_PART, NOT_RESOLVED};
pub(crate) use self::clock::{CLOCK_WRONG, LISTED_BY_WRONG_CLOCK, is_unusable, over_by};
pub use self::clock::{Clock, FAR_FUTURE, SystemClock};
pub use self::commit_signing::{ActiveCommitSigning, SIGNATURES_PER_DAY};
pub(crate) use self::daily_use::DailyUse;
pub use self::daily_use::{CALLS_PER_DAY, LAUNCH_CALLS_PER_DAY, SESSIONS_PER_DAY};
pub(crate) use self::ended::{Ended, NotPending};
pub use self::github_permissions::{InstallationCheck, StoredPermissions};
pub use self::github_scope::{GithubPending, ReplacedGrant, Resolution, ScopedRepository};
pub use self::github_token::{ActiveGithubToken, GithubLookup, MINTS_PER_HOUR};
pub(crate) use self::limits::Place;
use self::limits::Refusals;
pub use self::limits::{LimitRefusal, RequestLimits};
pub use self::link_hash::LinkHash;
pub use self::link_hosts::LinkHosts;
pub(crate) use self::linked_rule::LinkedRule;
pub use self::listening::{DEFAULT_PENDING_SECS, ListenGuard, MAX_PENDING_SECS, UNHEARD_AFTER};
pub use self::methods::ApiPart;
pub(crate) use self::operation::Admission;
pub use self::pending::{
    KnownKinds, PendingEntry, PendingExpiry, PendingList, PendingSet, UnreadableRequest,
};
pub use self::pending_view::PendingView;
pub(crate) use self::release::TAG_CLASHES;
pub use self::release::{ReleaseFacts, ReleasePolicy, ReleaseSettings};
pub use self::release_approval::ReleaseProgress;
pub(crate) use self::release_outcome::PublishChange;
pub use self::release_steps::{ActiveRelease, RecordedManifest, ReleaseStep, RunningRelease};
pub(crate) use self::trimmed::Extent;
pub(crate) use self::trusted_app::given_roles;
pub use self::trusted_app::{TrustedAppTerms, remove_app};
pub(crate) use self::unused::UNUSED;
pub use self::unused::{UNUSED_DAYS, Unused};

mod approve;
mod create;
mod decide;
mod expiry;
mod grants;
pub(crate) mod history;
mod insert;
mod set_decision;

pub use self::expiry::sweep_loop;
#[cfg(feature = "testkit")]
pub use self::expiry::sweep_with_step;
pub use self::grants::{ActiveGrants, AgentRevoked, UnreadableGrant, revoke_agent};
pub(crate) use self::set_decision::{Chosen, Gives, SetEntry, SetReview};

/// Why a relay target cannot be requested or approved on a broker without
/// `WARDEN_RELAY_PUBLIC_ADDR`.
pub const RELAY_NOT_CONFIGURED: &str = "relay is not configured";

/// What callers are told when the secret backend (targets or the SSH CA)
/// cannot answer; the detail goes to the server log only.
pub const BACKEND_UNAVAILABLE: &str = "secret backend unavailable";

/// What callers and the owner are told when GitHub could not say what a GitHub token
/// request's repositories are. Nothing GitHub said is in it.
pub const GITHUB_UNAVAILABLE: &str =
    "GitHub could not be asked about the repositories; try again shortly";

/// Why a request operation failed. Messages never carry secrets, but
/// [`RequestError::Unavailable`] may describe backend internals (addresses,
/// item names) and is shown to callers only as [`BACKEND_UNAVAILABLE`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RequestError {
    /// The request breaks policy or is malformed.
    #[error("{0}")]
    Rejected(String),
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
    /// A rule was asked for what only the passkey gives, each time.
    #[error("{}", automatic::PASSKEY_ONLY)]
    PasskeyOnly,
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
    #[error(transparent)]
    Limited(LimitRefusal),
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
    fn from_secret_lookup(e: PolicyError) -> Self {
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

/// The current policy of what a request asks for: where approving it lets
/// the agent go.
#[derive(Debug, Clone)]
pub enum Destination {
    /// An SSH target.
    Ssh(SshTarget),
    /// An API secret.
    Api(ApiSecretPolicy),
    /// Commit signing by the broker's key.
    CommitSigning(CommitSigningPolicy),
    /// GitHub App installation tokens.
    GithubToken(GithubTokenPolicy),
    /// A release of one repository by its key.
    Release(ReleasePolicy),
    /// One call through `warden launch`, by the digest of all its bytes and of its launch,
    /// the destination included.
    Operation(warden_broker_proto::operation::Digest),
    /// Calls through `warden launch` asked for ahead: the rule that approving saves.
    Permission(Box<PermissionTerms>),
    /// Trusting an app for a role: what approving stores.
    TrustedApp(Box<TrustedAppTerms>),
}

impl Destination {
    /// Lowercase hex SHA-256 over where the destination sends the agent's
    /// access (see [`SshTarget::destination_digest`] and
    /// [`ApiSecretPolicy::destination_digest`]). The approval page embeds it
    /// and the approval is refused if it changed meanwhile.
    #[must_use]
    pub fn digest(&self) -> String {
        match self {
            Self::Ssh(target) => target.destination_digest(),
            Self::Api(policy) => policy.destination_digest(),
            Self::CommitSigning(policy) => policy.destination_digest(),
            Self::GithubToken(policy) => policy.destination_digest(),
            Self::Release(policy) => policy.digest(),
            Self::Operation(digest) => digest.as_str().to_owned(),
            Self::Permission(terms) => terms.digest().to_owned(),
            Self::TrustedApp(terms) => terms.digest(),
        }
    }
}

/// One row of the owner's request history.
#[derive(Debug, Clone)]
pub struct HistoryEntry {
    /// Request id.
    pub id: Id,
    /// Requesting agent.
    pub agent: AgentName,
    /// Request fingerprint.
    pub fingerprint: Fingerprint,
    /// The request as made.
    pub request: CreateRequest,
    /// Stored status (`pending`, `approved`, `denied`, `expired`, `revoked`, `error`, `cancelled`).
    pub status: String,
    /// When the request was made, Unix seconds.
    pub created_at: i64,
    /// Granted window in seconds, if the request was approved.
    pub granted_secs: Option<i64>,
    pub(crate) details: history::Details,
}

/// A grant that is still usable.
#[derive(Debug, Clone)]
pub struct ActiveGrant {
    /// Grant id.
    pub grant_id: Id,
    /// Agent holding the grant.
    pub agent: AgentName,
    /// Fingerprint of the approved request.
    pub fingerprint: Fingerprint,
    /// The approved request.
    pub request: CreateRequest,
    /// What the grant gives access to.
    pub access: GrantAccess,
    /// Start of validity, Unix seconds. A certificate grant's only
    /// certificate is issued at this time.
    pub not_before: i64,
    /// End of validity, Unix seconds; also when a certificate grant's
    /// certificate expires.
    pub not_after: i64,
    /// Which steps have been claimed, for a release grant; `None` for other kinds.
    pub release: Option<ReleaseProgress>,
    /// What the owner left out of the request when approving it, if anything.
    pub withheld: Option<warden_broker_proto::Withheld>,
    /// For how long nobody used it, if that is a day or more. Filled in for the Access
    /// page only.
    pub unused: Option<Unused>,
    pub(crate) auto_approved: bool,
    pub(crate) automatic_rule: Option<LinkedRule>,
}

/// An active relay grant, as the relay needs it to admit an agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayGrantRecord {
    /// Grant id.
    pub grant_id: Id,
    /// Agent holding the grant.
    pub agent: AgentName,
    /// Target the relay opens the session to.
    pub target: TargetName,
    /// Unix account the relay logs in to the target as.
    pub user: UnixUser,
    /// Digest of the destination the owner approved (see
    /// [`SshTarget::destination_digest`]): a session starts only while the
    /// target still matches it.
    pub destination_digest: String,
    /// End of validity, Unix seconds.
    pub not_after: i64,
}

/// How a grant stopped being usable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GrantEnd {
    /// It, or its agent, was revoked.
    Revoked,
    /// Its window is over.
    Expired,
}

/// The request lifecycle service.
#[derive(Clone)]
pub struct Requests {
    github_rules: Arc<std::sync::OnceLock<std::path::PathBuf>>,
    pool: PgPool,
    audit: Arc<AuditLog>,
    backend: Arc<dyn SecretBackend>,
    /// The policies read so far, if each is to be read once: [`Requests::reading_once`].
    seen: Option<Arc<read_once::Seen>>,
    notifier: Arc<dyn Notifier>,
    /// What is under way without a caller to wait for it, finished before the broker
    /// exits.
    background: Background,
    bus: StatusBus,
    public_url: Url,
    clock: Arc<dyn Clock>,
    relay: Option<Arc<RelayEndpoint>>,
    /// Live relay sessions, ended when their grant is revoked.
    sessions: Arc<LiveSessions>,
    /// Proxied calls in flight, stopped when their grant is revoked.
    proxy_calls: Arc<CallSlots>,
    relay_slots: Arc<std::sync::OnceLock<Arc<crate::relay::SessionSlots>>>,
    native_refusals: Arc<Throttle<DelegateName, u64>>,
    /// Held while writing the waiting audit entries to the log.
    entry_writer: WatchedLock,
    /// The periodic sweep, while one is under way.
    sweeping: Arc<Work>,
    /// What is wrong with the audit log, and when the owner was told. Held while
    /// checking the log and telling them.
    log_watch: Arc<tokio::sync::Mutex<audit_notices::LogWatch>>,
    /// Longest a change waits for its entries to be written: [`revocation::WRITE_WAIT`],
    /// which only a test can change.
    write_wait: Arc<tokio::sync::RwLock<std::time::Duration>>,
    /// Held from checking a change that gives access until it has committed. The change
    /// checks again in its transaction, and without this the loser of two racing ones
    /// would be told that it was contended instead of why it is refused.
    recorded_change: WatchedLock,
    /// Held while the rules are cut to what the GitHub permission file allows, so that
    /// each pass sees what the one before it did. Never held while the log is written.
    file_pass: Arc<tokio::sync::Mutex<()>>,
    /// How long a new request waits for the owner, in seconds.
    pending_secs: u32,
    /// Who waits on which request.
    listening: listening::Listening,
    /// How many requests each agent may make.
    limits: RequestLimits,
    /// What has been recorded and told about refusals under `limits`.
    refusals: Arc<Refusals>,
    /// Signatures per commit signing grant per UTC day.
    commit_signing_per_day: u32,
    /// The public half of the commit signing key, as last read for an agent.
    signing_key: Arc<commit_signing::KnownKey>,
    /// Proxied calls per API grant per UTC day.
    proxy_calls_per_day: u32,
    /// Relay sessions per relay grant per UTC day.
    relay_sessions_per_day: u32,
    /// Calls of `warden launch` that one rule approves per UTC day.
    launch_calls_per_day: u32,
    /// GitHub tokens per agent per hour.
    github_token_per_hour: u32,
    /// Days a GitHub token grant may stay unused before it ends; 0 for any number.
    github_unused_days: u32,
    /// Token calls per agent that the device cache may answer.
    token_calls: Arc<AgentPeriods>,
    pub(crate) device_tokens: Arc<device_tokens::Cache>,
    /// The calls through `warden launch`, by the request for each.
    pub(crate) reviews: Arc<crate::api::launch::Reviews>,
    /// What warden can give a call to each tailnet, which the sweep reads.
    ceilings: Arc<crate::tailscale::Ceilings>,
    /// Failed rule checks for permissions without a GitHub refusal record.
    automatic_refusals: Arc<Throttle<AgentName, u64>>,
    /// What has been recorded of refusals to sign.
    signing_refusals: Arc<Throttle<AgentName, u64>>,
    /// What has been recorded of refusals to mint GitHub tokens.
    github_refusals: Arc<Throttle<AgentName, u64>>,
    /// What has been recorded of refusals of release steps.
    release_refusals: Arc<Throttle<AgentName, u64>>,
    /// The release grants with a step running.
    running_steps: release_steps::RunningSteps,
    /// The release grants whose notice is being sent.
    notices_under_way: release_outcome::NoticesUnderWay,
    /// What has been recorded of proxied calls refused before they started.
    proxy_refusals: Arc<Throttle<AgentName, u64>>,
    /// Every limiter of audited entries, flushed together.
    throttles: Arc<AuditThrottles>,
    /// Hosts a request may link to.
    link_hosts: LinkHosts,
    /// Where release requests are checked against GitHub.
    github: GithubApi,
}

/// Refusals one agent may have written one by one per minute; the rest are counted.
const REFUSALS_PER_MINUTE: u32 = 30;

/// A limiter for the refusals of one kind, registered with `throttles`, whose held
/// count is written as the entry `held` makes.
fn refusal_throttle(
    throttles: &AuditThrottles,
    what: &'static str,
    held: fn(AgentName, u64) -> AuditEvent,
) -> Arc<Throttle<AgentName, u64>> {
    throttles.throttle(
        what,
        Allowance {
            per_key: REFUSALS_PER_MINUTE,
            overall: None,
        },
        Summary::PerKey(held),
    )
}

/// Which pending requests an expiry pass looks at.
enum Scope {
    All,
    Dedupe(String),
    Request(Id),
}

impl Requests {
    /// Native requests share the broker's configured use limits. Count
    /// across a controller rather than resetting on each one-shot grant.
    pub(crate) const fn controller_limits(&self) -> (u32, u32, u32, u32) {
        (
            self.commit_signing_per_day,
            self.github_token_per_hour,
            self.proxy_calls_per_day,
            self.relay_sessions_per_day,
        )
    }

    pub(crate) fn relay_slots(
        &self,
        total: usize,
        per_grant: usize,
    ) -> Arc<crate::relay::SessionSlots> {
        self.relay_slots
            .get_or_init(|| crate::relay::SessionSlots::new(total, per_grant))
            .clone()
    }

    pub(crate) async fn native_refusal(&self, name: &DelegateName, event: AuditEvent) {
        self.native_refusals
            .record(&self.audit, name, self.clock.now(), 1, event)
            .await;
    }

    /// Build the service. Approval links are `<public_url>/approve/<token>`.
    /// Relay targets can be requested only when `relay` (where agents reach
    /// the relay) is given. Agents are held to the default [`RequestLimits`];
    /// see [`Requests::with_limits`]. Proxied calls are held to the default
    /// [`ProxyLimits`]; see [`Requests::with_call_limits`].
    #[must_use]
    pub fn new(
        pool: PgPool,
        audit: Arc<AuditLog>,
        backend: Arc<dyn SecretBackend>,
        notifier: Arc<dyn Notifier>,
        public_url: Url,
        clock: Arc<dyn Clock>,
        relay: Option<RelayEndpoint>,
    ) -> Self {
        let calls = ProxyLimits::default();
        let throttles = Arc::new(AuditThrottles::default());
        let automatic_refusals =
            refusal_throttle(&throttles, "a failed rule check", |agent, count| {
                AuditEvent::Error {
                    context: "automatic approval".to_owned(),
                    message: format!("{count} further failed rule checks for {agent}"),
                }
            });
        let signing_refusals = refusal_throttle(&throttles, "a refusal to sign", |agent, count| {
            AuditEvent::CommitSigningRefusalsHeld { agent, count }
        });
        let github_refusals = refusal_throttle(&throttles, "a refusal to mint", |agent, count| {
            AuditEvent::GithubTokenRefusalsHeld { agent, count }
        });
        let release_refusals =
            refusal_throttle(&throttles, "a refusal of a release step", |agent, count| {
                AuditEvent::ReleaseRefusalsHeld { agent, count }
            });
        let proxy_refusals =
            refusal_throttle(&throttles, "a refused proxied call", |agent, count| {
                AuditEvent::ProxyCallsRefusedHeld { agent, count }
            });
        Self {
            github_rules: Arc::default(),
            pool,
            audit,
            backend,
            seen: None,
            notifier,
            background: Background::default(),
            bus: StatusBus::new(),
            public_url,
            clock,
            relay: relay.map(Arc::new),
            sessions: LiveSessions::new(),
            relay_slots: Arc::default(),
            native_refusals: throttles.throttle(
                "a refused controller request",
                Allowance {
                    per_key: REFUSALS_PER_MINUTE,
                    overall: None,
                },
                Summary::PerKey(|delegate, count| AuditEvent::NativeRefusalsHeld {
                    delegate,
                    count,
                }),
            ),
            proxy_calls: CallSlots::new(calls.max_calls_per_agent, calls.max_calls),
            entry_writer: revocation::entry_writer(),
            sweeping: Arc::new(Work::new("the periodic sweep")),
            log_watch: Arc::default(),
            write_wait: Arc::new(tokio::sync::RwLock::new(revocation::WRITE_WAIT)),
            recorded_change: WatchedLock::new("a change that gives access"),
            file_pass: Arc::default(),
            pending_secs: DEFAULT_PENDING_SECS,
            listening: listening::Listening::default(),
            limits: RequestLimits::default(),
            refusals: Arc::default(),
            commit_signing_per_day: SIGNATURES_PER_DAY,
            signing_key: Arc::default(),
            proxy_calls_per_day: CALLS_PER_DAY,
            relay_sessions_per_day: SESSIONS_PER_DAY,
            launch_calls_per_day: LAUNCH_CALLS_PER_DAY,
            github_token_per_hour: MINTS_PER_HOUR,
            github_unused_days: UNUSED_DAYS,
            token_calls: Arc::new(github_token::token_calls()),
            device_tokens: Arc::default(),
            reviews: Arc::default(),
            ceilings: Arc::default(),
            automatic_refusals,
            signing_refusals,
            github_refusals,
            release_refusals,
            running_steps: release_steps::RunningSteps::default(),
            notices_under_way: release_outcome::NoticesUnderWay::default(),
            proxy_refusals,
            throttles,
            link_hosts: LinkHosts::default(),
            github: GithubApi::public(),
        }
    }

    /// The limiters of audited entries. Register one here to have its held counts
    /// written with the others, and at shutdown.
    #[must_use]
    pub fn audit_throttles(&self) -> &Arc<AuditThrottles> {
        &self.throttles
    }

    /// Check release requests against GitHub at `github`, instead of the public API.
    #[must_use]
    pub fn with_github_api(mut self, github: GithubApi) -> Self {
        self.github = github;
        self
    }

    /// Accept links to `hosts` in requests, instead of no links at all.
    #[must_use]
    pub fn with_link_hosts(mut self, hosts: LinkHosts) -> Self {
        self.link_hosts = hosts;
        self
    }

    /// The hosts requests may link to.
    #[must_use]
    pub const fn link_hosts(&self) -> &LinkHosts {
        &self.link_hosts
    }

    /// The clock this service reads.
    pub(crate) const fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// The live relay sessions.
    pub(crate) const fn live_sessions(&self) -> &Arc<LiveSessions> {
        &self.sessions
    }

    /// Now, by this service's clock (Unix seconds).
    pub(crate) fn now(&self) -> i64 {
        self.clock.now()
    }

    /// Tell whoever waits on request `id` that it ended with nothing approved, and forget the
    /// bytes of the call it was for, if it was for one.
    fn publish_ended(&self, id: &Id) {
        self.reviews.end(id);
        self.bus.publish(id);
    }

    /// Where agents reach the relay, if it is configured.
    #[must_use]
    pub fn relay(&self) -> Option<&RelayEndpoint> {
        self.relay.as_deref()
    }

    /// The bus on which changed request ids are published.
    #[must_use]
    pub const fn bus(&self) -> &StatusBus {
        &self.bus
    }
}

/// Read a validated string column.
fn parse<T>(row: &PgRow, column: &str) -> Result<T, RequestError>
where
    T: TryFrom<String, Error = warden_broker_proto::ParseError>,
{
    let raw: String = row.try_get(column)?;
    T::try_from(raw).map_err(|e| RequestError::Corrupt(format!("column {column}: {e}")))
}

/// A grant view as stored, read strictly: the permissions of a GitHub token grant
/// must be a set this version can act on. The proto type keeps a name it does not
/// know as text, for older CLIs; the broker refuses it instead.
fn stored_view(text: &str) -> Result<GrantView, RequestError> {
    let view: GrantView = serde_json::from_str(text)?;
    if let GrantAccess::GithubToken(grant) = &view.access {
        github_permissions_of(grant)?;
    }
    Ok(view)
}

/// The permissions of a stored GitHub token grant, read strictly: every name known,
/// and its extras among them. Whether they are the ones approved is for
/// [`github_permissions::validate_snapshot`], which has the record of the approval.
///
/// # Errors
///
/// [`RequestError::Corrupt`] when this version cannot act on the set.
pub(crate) fn github_permissions_of(
    grant: &GithubTokenGrant,
) -> Result<PermissionSet, RequestError> {
    let full = grant
        .permissions
        .known()
        .map_err(|e| RequestError::Corrupt(format!("GitHub token grant permissions: {e}")))?;
    if github_extras_of(grant)?.is_some_and(|extras| !full.covers_all(&extras)) {
        return Err(RequestError::Corrupt(
            "a GitHub token grant lacks one of its extras".into(),
        ));
    }
    Ok(full)
}

/// The extra permissions a stored GitHub token grant was approved with, read
/// strictly: `None` when it had none.
///
/// # Errors
///
/// [`RequestError::Corrupt`] when this version cannot act on the set.
pub(crate) fn github_extras_of(
    grant: &GithubTokenGrant,
) -> Result<Option<PermissionSet>, RequestError> {
    grant
        .extra_permissions
        .as_ref()
        .map(warden_broker_proto::github_permissions::GrantedPermissions::known)
        .transpose()
        .map_err(|_| RequestError::Corrupt("a grant's extra permissions".to_owned()))
}

fn check_ed25519(public_key: &str) -> Result<(), RequestError> {
    let key = ssh_key::PublicKey::from_openssh(public_key).map_err(|_| {
        RequestError::Rejected("public_key must be an OpenSSH ssh-ed25519 public key".to_owned())
    })?;
    // A certificate reports its key's algorithm, and parses under that name too.
    if key.key_data().certificate().is_some() {
        return Err(RequestError::Rejected(
            "public_key must be a plain ssh-ed25519 public key, not a certificate".to_owned(),
        ));
    }
    if key.algorithm() == ssh_key::Algorithm::Ed25519 {
        Ok(())
    } else {
        Err(RequestError::Rejected(format!(
            "public_key must be ssh-ed25519, not {}",
            key.algorithm()
        )))
    }
}

/// A fresh approval token: 32 random bytes, base64url without padding.
fn approval_token() -> Result<String, RequestError> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|_| RequestError::Internal("OS random number generator unavailable"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Lowercase hex SHA-256 of `token`, as approval tokens are stored.
#[must_use]
pub fn sha256_hex(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

#[cfg(test)]
mod refusal_tests;
#[cfg(test)]
mod tests;
