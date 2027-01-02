use serde::{Deserialize, Serialize};
use warden_broker_proto::release::{CommitId, ReleaseTag, RepoName};
use warden_broker_proto::{AgentName, AppName, AppRole, DelegateName, Fingerprint, Id, TargetName};

use crate::proxy::CallEnd;

mod commit_signing;
mod daily_limit;
mod github_token;
mod launcher;
mod operation;
mod relay;
mod standalone;

pub use self::commit_signing::{CommitSigned, CommitSigningRefusalsHeld, CommitSigningRefused};
pub use self::daily_limit::{
    GrantLimitNotified, GrantLimitReached, RuleLimitNotified, RuleLimitReached,
};
pub use self::github_token::{
    GithubGrantUnusedEnded, GithubRepositoriesResolved, GithubTokenGrantReplaced,
    GithubTokenMinted, GithubTokenRefusalsHeld, GithubTokenRefused, GithubUnscopedEnded,
};
pub use self::launcher::{
    AskAcknowledged, CallsRefused, LaunchCallLeft, LaunchCommitSigned, LaunchPass,
    LaunchRegistered, LaunchRenewed, LauncherEnrolment, PassOutcome,
};
pub use self::operation::{
    NativeClosed, NativeCommitSigned, NativeOperation, NativeRefusalsHeld, ProxyOperation,
};
pub use self::relay::{
    RelayLoginRefused, RelayLoginsRefusedHeld, RelaySessionEnded, RelaySessionRefused,
    RelaySessionStarted,
};
pub use self::standalone::{FormerSecretsRemoving, ServiceKeysMade, StartRefused, StartedOver};

/// Something worth recording in the audit trail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuditEvent {
    /// An agent asked for access, or a trusted app for one call.
    RequestCreated {
        /// Request id.
        id: Id,
        /// Requesting agent, or the trusted app by its name, which no agent can have.
        agent: AgentName,
        /// The ID of the trusted app, which no later app with its name has. Absent when an agent
        /// asked, and so in every entry of 0.38.0 and older.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        app_id: Option<Id>,
        /// Request fingerprint.
        fingerprint: Fingerprint,
        /// Free-text summary (never secrets).
        summary: String,
        /// The session label the agent stated, if any: its claim, not an
        /// identity. A string, not the validated type, so that a log stays
        /// readable whatever later releases accept.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session: Option<String>,
        /// `owner` when the owner made it for the agent, by renewing a grant.
        /// Absent when the agent asked, and in entries of 0.27.0 and older.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        by: Option<String>,
    },
    /// The owner was notified.
    Notified {
        /// Request id.
        id: Id,
        /// Name of the channel that delivered the notification.
        channel: String,
    },
    /// A notification channel failed.
    NotifyFailed {
        /// Request id.
        id: Id,
        /// Channel name.
        channel: String,
        /// Failure reason.
        reason: String,
    },
    /// The owner approved a request.
    Approved {
        /// Request id.
        id: Id,
        /// Grant id.
        grant_id: Id,
        /// Approved window in seconds.
        window_secs: u32,
        /// Passkey that signed the approval.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        passkey_id: Option<String>,
        /// Approver device that signed it, in place of a passkey.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approver_device_id: Option<Id>,
        /// The permissions a GitHub token grant holds, in their written form; absent
        /// for every other grant.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        permissions: Option<String>,
        /// The ids of the repositories a GitHub token grant holds. This and the next two
        /// are written for every GitHub approval, so that equal lists show that nothing
        /// was left out; absent for every other grant and from older entries.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repository_ids: Option<Vec<u64>>,
        /// The permissions the request asked for, in their written form.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        asked_permissions: Option<String>,
        /// The ids of the repositories the request asked for.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        asked_repository_ids: Option<Vec<u64>>,
        /// The methods an API grant holds, sorted; absent for every other grant.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        methods: Option<Vec<String>>,
        /// The methods the API request asked for, sorted: more than `methods` when the
        /// owner left some out.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        asked_methods: Option<Vec<String>>,
    },
    /// The owner approved a request for a permission that an agent asked for before any call
    /// needed it. That gives no grant: it saves the version of a rule that the next
    /// `automatic_rule_enabled` describes.
    PermissionApproved {
        /// Request id.
        id: Id,
        /// Rule id.
        rule_id: Id,
        /// Rule version that this saved.
        revision: i64,
        /// When the rule ends, unix seconds. Absent for one without an end.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until: Option<i64>,
        /// Passkey that signed the approval.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        passkey_id: Option<String>,
        /// Approver device that signed it, in place of a passkey.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approver_device_id: Option<Id>,
    },
    /// The owner approved a request to trust an app for a role. That gives no grant.
    TrustedAppEnabled {
        /// Request id.
        id: Id,
        /// App id, the same for every role of the app.
        app_id: Id,
        /// App name.
        app: AppName,
        /// The role that it got.
        role: AppRole,
        /// The `SHA256:…` fingerprint of its key.
        key_fingerprint: String,
        /// When the role ends, unix seconds.
        ends_at: i64,
        /// Passkey that signed the approval.
        passkey_id: String,
    },
    /// The owner removed a trusted app, or one of its roles.
    TrustedAppRemoved {
        /// App id.
        app_id: Id,
        /// App name.
        app: AppName,
        /// The role that it lost, or null for the app with all of them.
        role: Option<AppRole>,
    },
    /// The owner confirmed the key of an approver device.
    ApproverDeviceEnrolled {
        /// Approver device id.
        device_id: Id,
        /// What the app calls it.
        label: String,
        /// Lowercase hex SHA-256 of its public key.
        key_sha256: String,
        /// The app that carried the enrolment.
        app: AppName,
        /// Passkey that signed the confirmation.
        passkey_id: String,
    },
    /// An approver device was removed.
    ApproverDeviceRemoved {
        /// Approver device id.
        device_id: Id,
        /// The app that removed it. Absent for the owner.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        app: Option<AppName>,
    },
    /// The owner authorized a version of an automatic approval rule.
    AutomaticRuleEnabled {
        /// Rule id.
        rule_id: Id,
        /// Immutable version of the reviewed scope.
        revision: i64,
        /// Passkey that authorized this scope.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        passkey_id: Option<String>,
        /// Approver device that signed it, in place of a passkey.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approver_device_id: Option<Id>,
        /// Reviewed agent key, destination, access scope and time limits.
        scope: String,
    },
    /// A broker file narrowed an existing approval without a new signature.
    GithubRuleReduced {
        /// Affected rule.
        rule_id: Id,
        /// Original passkey-approved revision.
        revision: i64,
        /// Remaining permission set.
        permissions: String,
    },
    /// A rule was paused or deleted, or needs review, and what it gave ended.
    AutomaticRuleStopped {
        /// Rule id.
        rule_id: Id,
        /// Version that was stopped, or 0 if the database no longer tells.
        revision: i64,
        /// Whether the rule was deleted.
        deleted: bool,
        /// Whether a verified change made the rule need owner review.
        needs_review: bool,
        /// The ID of the app that paused or removed a rule of its own, which no later app with its
        /// name has. Left out for any other stop, as its name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        app_id: Option<Id>,
        /// Its name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        app: Option<AppName>,
    },
    /// An eligible request was answered by an owner's automatic approval rule.
    AutomaticallyApproved {
        /// Request id.
        id: Id,
        /// New grant or the equivalent grant already live.
        grant_id: Id,
        /// Rule id.
        rule_id: Id,
        /// Rule version at the decision.
        revision: i64,
        /// Window requested in seconds.
        requested_secs: u64,
        /// Duration of the grant in seconds.
        granted_secs: u64,
        /// Effective GitHub permissions or the verified subject of another access kind.
        permissions: String,
        /// Whether this answer reused a live grant.
        reused: bool,
    },
    /// The owner denied a request.
    Denied {
        /// Request id.
        id: Id,
        /// The app that carried the denial. Absent for the pages of the owner.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        app: Option<AppName>,
    },
    /// An approver device signed that the owner approves a request. It comes right before the
    /// entries of what that approved, in the same commit.
    DeviceDecision {
        /// Request id.
        id: Id,
        /// Approver device id.
        device_id: Id,
        /// The app that carried the decision.
        app: AppName,
        /// The text that was signed.
        message: String,
        /// Its P-256 signature with SHA-256: r and s, 64 bytes in base64.
        signature: String,
    },
    /// Requests of an agent were refused for being over its limits, since the
    /// previous such entry for it. Written for the first refusal, then at most
    /// once a minute, so that refused requests cannot fill the log.
    RequestLimited {
        /// The agent.
        agent: AgentName,
        /// Refused because too many of its requests were pending.
        pending: u64,
        /// Refused because it made too many new requests.
        rate: u64,
    },
    /// The owner was told that an agent is over its request limits.
    LimitNotified {
        /// The agent.
        agent: AgentName,
        /// Name of the channel that delivered the notification.
        channel: String,
    },
    /// An agent or a trusted app withdrew its own pending request.
    RequestCancelled {
        /// Request id.
        id: Id,
        /// The agent that made and cancelled it, or the trusted app by its name.
        agent: AgentName,
        /// The ID of the trusted app, as in `request_created`. Absent when it was an agent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        app_id: Option<Id>,
    },
    /// The broker cancelled a pending request.
    RequestEnded {
        /// Request id.
        id: Id,
        /// What ended it, in the words of `requests.ended_by`: `caller timeout` if no client
        /// waited for it any more, `launch closed`, `launch not renewed`, `broker restarted`
        /// or `nonce used`.
        by: String,
    },
    /// The owner opened a pending request from the pending screen: it has a new
    /// approval link, and the one before it stopped working. The token itself is
    /// never recorded.
    ApprovalLinkReplaced {
        /// Request id.
        id: Id,
    },
    /// A request timed out.
    Expired {
        /// Request id.
        id: Id,
    },
    /// A certificate was issued. Written with the approval, before anything
    /// is committed: the certificate is not given out if this entry cannot
    /// be written.
    CertIssued {
        /// Grant id.
        grant_id: Id,
        /// Certificate key id.
        key_id: String,
        /// Expiry, unix seconds.
        not_after: i64,
    },
    /// A grant was revoked.
    GrantRevoked {
        /// Grant id.
        grant_id: Id,
        /// Who revoked it.
        by: String,
    },
    /// A proxied HTTP call is about to be sent with an API secret. Written
    /// before anything leaves the broker; the call is not made if this
    /// entry cannot be written.
    ProxyCallStarted {
        /// Grant id.
        grant_id: Id,
        /// Request method.
        method: String,
        /// Origin and path of the URL (no query).
        url: String,
    },
    /// An agent asked the broker to make an HTTP call with an API secret.
    /// Recorded for every call on a usable grant, whether it was refused,
    /// failed or answered. Never holds the secret or the query string.
    ProxyCall {
        /// Grant id.
        grant_id: Id,
        /// Request method, or `invalid`.
        method: String,
        /// Origin and path of the URL (no query), or `invalid`.
        url: String,
        /// Upstream status, if a response arrived.
        status: Option<u16>,
        /// Upstream body length, before redaction.
        response_bytes: u64,
        /// Secret occurrences removed from the response.
        redactions: u32,
        /// `ok`, or the message the agent was given.
        outcome: String,
        /// Why the broker stopped the upstream call before it finished, if it
        /// did. Absent for a call that ran to its end, including one whose
        /// response was then withheld. `status` and `response_bytes` then say
        /// how far the answer had come. If `outcome` ends in `during the call`,
        /// the upstream may have acted on the call all the same; otherwise it
        /// was stopped before it was sent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        aborted: Option<CallEnd>,
    },
    /// A relayed SSH session is about to reach its target. Written before
    /// the relay opens any connection to the target; the session does not
    /// start if this entry cannot be written.
    RelaySessionStarted(RelaySessionStarted),
    /// A relayed SSH session ended. Follows its `relay_session_started`.
    RelaySessionEnded(RelaySessionEnded),
    /// The relay refused to start a session on an authenticated
    /// connection: the grant or the target's policy changed since login.
    RelaySessionRefused(RelaySessionRefused),
    /// A connection to the relay ended without logging in after trying to.
    /// Holds no key material.
    RelayLoginRefused(RelayLoginRefused),
    /// Refused relay logins, from every address, were counted over one minute
    /// instead of recorded one by one.
    RelayLoginsRefusedHeld(RelayLoginsRefusedHeld),
    /// The broker signed a commit for an agent. Written before the signature
    /// leaves the broker; it is not given out if this entry cannot be written. It
    /// means warden signed it for that agent, not that anyone reviewed the change.
    CommitSigned(CommitSigned),
    /// The broker refused to sign something for an agent. Holds no payload, only
    /// its digest, since the agent chose those bytes.
    CommitSigningRefused(CommitSigningRefused),
    /// Refusals to sign for an agent beyond those recorded one by one in a minute,
    /// counted so that refused calls, which an agent can make as fast as it likes,
    /// cannot fill the log.
    CommitSigningRefusalsHeld(CommitSigningRefusalsHeld),
    /// The broker minted a GitHub installation token for an agent. Written before
    /// the token leaves the broker; it is not given out if this entry cannot be
    /// written. The token itself is never recorded.
    GithubTokenMinted(GithubTokenMinted),
    /// A GitHub token grant or pending request that named no repository was ended
    /// at upgrade, because GitHub grants are now scoped to repositories.
    GithubUnscopedEnded(GithubUnscopedEnded),
    /// A GitHub token grant ended because its agent asked for no token under it.
    GithubGrantUnusedEnded(GithubGrantUnusedEnded),
    /// Approving a GitHub token grant ended another of the agent's, because the two
    /// cover a repository in common.
    GithubTokenGrantReplaced(GithubTokenGrantReplaced),
    /// The broker asked GitHub which repositories a GitHub token request names,
    /// when the owner opened its approval page, with a token that reads metadata
    /// and is dropped unused.
    GithubRepositoriesResolved(GithubRepositoriesResolved),
    /// The broker refused to mint a GitHub token for an agent, or minted one it
    /// then did not give out because the grant had ended; or it refused a request for
    /// GitHub token permissions the owner does not offer (an extra outside the
    /// allowlist or other extras than the ones
    /// already waiting), with no grant.
    GithubTokenRefused(GithubTokenRefused),
    /// Refusals to mint for an agent beyond those recorded one by one in a minute,
    /// counted so that refused calls cannot fill the log.
    GithubTokenRefusalsHeld(GithubTokenRefusalsHeld),
    /// The broker is about to act on GitHub for a step of a release, under a
    /// release grant whose step it has claimed. Written after the release key
    /// signed, if the step signs, and before anything signed leaves the broker or
    /// GitHub is changed: the step goes no further, and stays used, if this entry
    /// cannot be written.
    ReleaseStepStarted {
        /// The grant it is done under.
        grant_id: Id,
        /// The agent.
        agent: AgentName,
        /// The repository.
        repository: RepoName,
        /// The tag.
        tag: ReleaseTag,
        /// The step: `tag`, `manifest` or `publish`.
        step: String,
        /// What the release key signed for the step: the id of the tag object for
        /// `tag`, the lowercase hex SHA-256 of the manifest for `manifest`. Absent
        /// for `publish`, which signs nothing.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signed: Option<String>,
    },
    /// The broker created and pushed the signed tag of a release under a release
    /// grant. Written once the tag exists; the claim of the step and its
    /// `release_step_started` entry were made before.
    ReleaseTagCreated {
        /// The grant it was done under.
        grant_id: Id,
        /// The agent.
        agent: AgentName,
        /// The repository.
        repository: RepoName,
        /// The tag.
        tag: ReleaseTag,
        /// The commit the tag points at.
        commit: CommitId,
        /// The id of the tag object, which the broker computed before GitHub
        /// created it.
        object: String,
    },
    /// The broker signed the manifest of a release under a release grant and
    /// attached it, with its signature, to the draft release. Written once both
    /// files are uploaded; the claim of the step and its `release_step_started`
    /// entry were made before.
    ReleaseManifestSigned {
        /// The grant it was done under.
        grant_id: Id,
        /// The agent.
        agent: AgentName,
        /// The repository.
        repository: RepoName,
        /// The tag.
        tag: ReleaseTag,
        /// The manifest's file name.
        name: String,
        /// Lowercase hex SHA-256 of the manifest signed.
        sha256: String,
    },
    /// The broker published the draft release under a release grant. Written
    /// after GitHub confirmed the release is no longer a draft; the claim of the
    /// step and its `release_step_started` entry were made before.
    ReleasePublished {
        /// The grant it was done under.
        grant_id: Id,
        /// The agent.
        agent: AgentName,
        /// The repository.
        repository: RepoName,
        /// The tag of the release.
        tag: ReleaseTag,
    },
    /// The broker published a release, then found it is not what it checked just
    /// before, or could not compare the two: GitHub has no conditional publish, so a
    /// write can land in between.
    /// The owner is told.
    ReleasePublishedChanged {
        /// The grant it was done under.
        grant_id: Id,
        /// The agent.
        agent: AgentName,
        /// The repository.
        repository: RepoName,
        /// The tag of the release.
        tag: ReleaseTag,
        /// What differs (a fixed phrase, never anything GitHub said).
        reason: String,
    },
    /// The owner was told that a release was published unlike it was checked.
    ReleasePublishedChangedNotified {
        /// The grant.
        grant_id: Id,
        /// Name of the channel that delivered the notification.
        channel: String,
    },
    /// The broker started to publish a draft release, and could find out neither from
    /// GitHub's answer nor by reading the release whether GitHub did, or failed itself
    /// before it knew. The owner is told.
    ReleasePublishUnconfirmed {
        /// The grant it was done under.
        grant_id: Id,
        /// The agent.
        agent: AgentName,
        /// The repository.
        repository: RepoName,
        /// The tag of the release.
        tag: ReleaseTag,
    },
    /// The owner was told that a release may have been published.
    ReleasePublishUnconfirmedNotified {
        /// The grant.
        grant_id: Id,
        /// Name of the channel that delivered the notification.
        channel: String,
    },
    /// A step of a release that the broker had claimed ended without its usual entry:
    /// it was not done, was done in part, or its result could not be recorded. The step
    /// stays used. Never throttled, as each step is claimed once.
    ReleaseStepFailed {
        /// The grant it was claimed under.
        grant_id: Id,
        /// The agent.
        agent: AgentName,
        /// The repository.
        repository: RepoName,
        /// The tag.
        tag: ReleaseTag,
        /// The step: `tag`, `manifest` or `publish`.
        step: String,
        /// What the agent was told (a fixed phrase, never anything GitHub said).
        reason: String,
    },
    /// The broker refused a call for a step of a release and did not claim the step
    /// for it. Not the outcome of a step: an earlier call may have used that step. Up
    /// to 0.27.0 it was also written for a claimed step that failed.
    ReleaseRefused {
        /// The agent.
        agent: AgentName,
        /// The active grant it had, if any.
        grant_id: Option<Id>,
        /// The step: `tag`, `manifest` or `publish`.
        step: String,
        /// Why (a fixed phrase, never secrets or anything GitHub said).
        reason: String,
    },
    /// Refusals of release steps for an agent beyond those recorded one by one in
    /// a minute, counted so that refused calls cannot fill the log.
    ReleaseRefusalsHeld {
        /// The agent.
        agent: AgentName,
        /// How many.
        count: u64,
    },
    /// The owner was told that a commit signing grant is about to end.
    CommitSigningRenewalNotified {
        /// The grant.
        grant_id: Id,
        /// Name of the channel that delivered the notification.
        channel: String,
    },
    /// The owner was told that a GitHub token grant is about to end.
    GithubTokenRenewalNotified {
        /// The grant.
        grant_id: Id,
        /// Name of the channel that delivered the notification.
        channel: String,
    },
    /// A commit signing grant reached its limit of signatures for the day. Written
    /// once a day per grant; the refusals themselves are recorded as usual.
    CommitSigningLimitReached(GrantLimitReached),
    /// The owner was told that a commit signing grant reached its daily limit.
    CommitSigningLimitNotified(GrantLimitNotified),
    /// An API grant reached its limit of proxied calls for the day. Written once a
    /// day per grant; the refusals themselves are recorded as usual.
    ProxyCallLimitReached(GrantLimitReached),
    /// The owner was told that an API grant reached its daily limit of calls.
    ProxyCallLimitNotified(GrantLimitNotified),
    /// Calls refused before they started (by policy, a changed secret, the
    /// calls in flight or the grant's daily limit, or a backend outage), counted
    /// for one agent over one minute instead of recorded one by one.
    ProxyCallsRefusedHeld {
        /// The agent.
        agent: AgentName,
        /// How many calls were refused.
        count: u64,
    },
    /// A relay grant reached its limit of sessions for the day. Written once a day
    /// per grant; the refusals themselves are recorded as usual.
    RelaySessionLimitReached(GrantLimitReached),
    /// The owner was told that a relay grant reached its daily limit of sessions.
    RelaySessionLimitNotified(GrantLimitNotified),
    /// A rule was used for all the calls of `warden launch` that it can be in one day. Written
    /// once a day per rule. The refusals until the next day are not recorded.
    LaunchCallLimitReached(RuleLimitReached),
    /// The owner was told that a rule reached its daily limit of calls.
    LaunchCallLimitNotified(RuleLimitNotified),
    /// Sessions refused for one grant were counted over one minute instead of
    /// recorded one by one.
    RelaySessionsRefusedHeld {
        /// The grant.
        grant_id: Id,
        /// How many sessions were refused.
        count: u64,
    },
    /// A Serve capability was enrolled as an agent.
    DeviceAdded {
        /// Agent name assigned by tailnet policy.
        agent: AgentName,
        /// Exact GET permissions given at enrolment.
        reads: Vec<String>,
    },
    /// A new short GET grant matched an operator-enrolled device read.
    DeviceReadApproved {
        /// Request id.
        id: Id,
        /// Granted id.
        grant_id: Id,
        /// Enrolled device.
        agent: AgentName,
        /// Exact GET URL.
        url: String,
        /// Actual duration.
        granted_secs: u64,
    },
    /// An agent was added.
    AgentAdded {
        /// Agent name.
        agent: AgentName,
    },
    /// An agent was switched to (or created with) request signing by this
    /// public key. The key itself is not recorded, only its fingerprint.
    AgentKeySet {
        /// Agent name.
        agent: AgentName,
        /// The key's `SHA256:…` fingerprint.
        fingerprint: String,
    },
    /// An agent was revoked.
    AgentRevoked {
        /// Agent name.
        agent: AgentName,
    },
    /// A delegate approver was added. Its token is not recorded.
    DelegateAdded {
        /// Delegate name.
        delegate: DelegateName,
    },
    /// A delegate approver was revoked: its token no longer works.
    DelegateRevoked {
        /// Delegate name.
        delegate: DelegateName,
    },
    /// The operator replaced a controller's explicit ceiling.
    DelegatePolicy {
        /// Controller identifier.
        delegate: DelegateName,
        /// Digest of the new policy document.
        digest: String,
        /// Number of permitted scopes.
        scopes: usize,
    },
    /// The operator replaced all that a launcher may ask for.
    LauncherEnrolment(LauncherEnrolment),
    /// A trusted app registered a launch. Neither its credential nor its labels are here.
    LaunchRegistered(LaunchRegistered),
    /// The lease of such a launch was renewed.
    LaunchRenewed(LaunchRenewed),
    /// The approval screen of a trusted app has a call that waits, so the owner is not notified of it.
    AskAcknowledged(AskAcknowledged),
    /// The command behind a call of a trusted app stopped waiting for the owner, who can still answer.
    LaunchCallLeft(LaunchCallLeft),
    /// The owner's approval of such a call became good for the next same one, was used by it, or ended.
    LaunchPass(LaunchPass),
    /// Warden signed a commit for a trusted app. Written before the app gets the signature.
    LaunchCommitSigned(LaunchCommitSigned),
    /// Calls that a trusted app asked for were refused, and the owner was not asked. Written for the
    /// first refusal, then at most once a minute.
    CallsRefused(CallsRefused),
    /// A proxy operation changed state. The request bytes stay out of the log.
    ProxyOperation(ProxyOperation),
    /// The Tailscale identity that warden makes for one approved call. Its token is never here.
    TailscaleChild {
        /// `created`, `deleted` once its call is over, or `swept` if it was left. One that
        /// Tailscale made without telling warden has no `created`.
        outcome: String,
        /// The request of the call.
        request_id: Id,
        /// Its ID at Tailscale.
        child: String,
    },
    /// Owner removed a saved proxy decision. No longer written: kept to read the logs of
    /// earlier brokers.
    ProxyRuleStopped { rule: Id },
    /// Signed launcher registration. Excludes the declared goal and checkout path.
    ProxyLaunchRegistered {
        agent: AgentName,
        generation: Id,
        project: Id,
        target: TargetName,
        revision: i64,
        end_before: i64,
    },
    /// A launch ended, including any operations still in flight: its launcher closed it, or
    /// its lease was over.
    ProxyLaunchClosed {
        principal: warden_broker_proto::operation::Principal,
        generation: Id,
    },
    /// A one-shot native operation. No credentials, queries, commands or bodies.
    NativeOperation(NativeOperation),
    /// Evidence for the exact commit bytes signed, independent of the
    /// short-lived operation record. No author or commit message.
    NativeCommitSigned(NativeCommitSigned),
    /// Controller refusals held by the per-principal audit limiter.
    NativeRefusalsHeld(NativeRefusalsHeld),
    /// A controller fenced a terminated launch.
    NativeClosed(NativeClosed),
    /// A one-time passkey enrollment code was made on the host. Neither the
    /// code nor its hash is recorded.
    EnrollmentCodeCreated {
        /// When the code stops working, unix seconds.
        expires_at: i64,
    },
    /// A passkey was enrolled.
    PasskeyEnrolled {
        /// Passkey id.
        passkey_id: String,
    },
    /// An approval was refused because the passkey's signature counter did
    /// not increase: a possible cloned authenticator.
    PasskeyCounterRegressed {
        /// Passkey id.
        passkey_id: String,
    },
    /// A passkey was removed.
    PasskeyRemoved {
        /// Passkey id.
        passkey_id: String,
    },
    /// Errors of the local secret backend beyond those recorded one by one in a
    /// minute, counted so that unusable files cannot fill the log.
    LocalBackendErrorsHeld {
        /// How many.
        count: u64,
    },
    /// The owner accepted a log that did not hold the last entry the database knew:
    /// a new one after the old was archived, or what was left after a loss.
    AuditLogAccepted {
        /// Number of the last entry the database knew, missing from this log.
        missing_seq: u64,
        /// Its hash.
        missing_hash: String,
        /// Number of the last entry this log held when it was accepted, 0 for none.
        after_seq: u64,
        /// Its hash, 64 zeros for none.
        after_hash: String,
    },
    /// A standalone deployment was deleted, and this one took over its log.
    StartedOver(StartedOver),
    /// The standalone service made its keys, at its first start.
    ServiceKeysMade(ServiceKeysMade),
    /// A start of the standalone service was refused, until it is started again.
    StartRefused(StartRefused),
    /// The standalone service is about to delete the secrets of a deployment that is gone.
    FormerSecretsRemoving(FormerSecretsRemoving),
    /// An internal error worth recording.
    Error {
        /// Where it happened.
        context: String,
        /// What happened (never secrets).
        message: String,
    },
}

#[cfg(test)]
mod tests;
