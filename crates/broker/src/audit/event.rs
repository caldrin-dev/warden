use serde::{Deserialize, Serialize};
use warden_broker_proto::release::{CommitId, ReleaseTag, RepoName};
use warden_broker_proto::{
    AgentName, AppName, AppRole, DelegateName, Fingerprint, Id, TargetName, UnixUser,
};

use crate::proxy::CallEnd;

/// Something worth recording in the audit trail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuditEvent {
    /// An agent asked for access.
    RequestCreated {
        /// Request id.
        id: Id,
        /// Requesting agent.
        agent: AgentName,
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
        passkey_id: String,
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
        passkey_id: String,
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
        passkey_id: String,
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
    /// The owner paused or deleted a rule and ended its grants.
    AutomaticRuleStopped {
        /// Rule id.
        rule_id: Id,
        /// Version that was stopped, or 0 if the database no longer tells.
        revision: i64,
        /// Whether the rule was deleted.
        deleted: bool,
        /// Whether a verified change made the rule need owner review.
        needs_review: bool,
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
    /// An agent withdrew its own pending request.
    RequestCancelled {
        /// Request id.
        id: Id,
        /// The agent that made and cancelled it.
        agent: AgentName,
    },
    /// The broker cancelled a pending request.
    RequestEnded {
        /// Request id.
        id: Id,
        /// What ended it, in the words of `requests.ended_by`: `caller timeout` if no client
        /// waited for it any more, `launch closed`, `launch not renewed` or `broker restarted`.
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
    RelaySessionStarted {
        /// Grant id.
        grant_id: Id,
        /// Target name.
        target: TargetName,
        /// Login user on the target.
        user: UnixUser,
        /// The command of an `exec` session (at most 200 characters, cut
        /// with `…`); `None` for a shell.
        command: Option<String>,
    },
    /// A relayed SSH session ended. Follows its `relay_session_started`.
    RelaySessionEnded {
        /// Grant id.
        grant_id: Id,
        /// Why it ended (a fixed phrase, never secrets).
        reason: String,
        /// Bytes the agent sent on to the target.
        bytes_to_target: u64,
        /// Bytes the target sent back (stdout and stderr).
        bytes_from_target: u64,
        /// The command's exit status, if the target reported one.
        exit_status: Option<u32>,
    },
    /// The relay refused to start a session on an authenticated
    /// connection: the grant or the target's policy changed since login.
    RelaySessionRefused {
        /// Grant id.
        grant_id: Id,
        /// Why (a fixed phrase, never secrets).
        reason: String,
    },
    /// A connection to the relay ended without logging in after trying to.
    /// Holds no key material.
    RelayLoginRefused {
        /// The user name asked for (the target), or `<invalid>` if it is
        /// not a valid target name.
        user: String,
        /// The peer's IP address.
        peer: String,
        /// Refused login attempts.
        attempts: u32,
    },
    /// Refused relay logins, from every address, were counted over one minute
    /// instead of recorded one by one.
    RelayLoginsRefusedHeld {
        /// How many distinct addresses were counted (addresses beyond the 1024
        /// held count as one).
        peers: u64,
        /// How many connections were refused.
        connections: u64,
        /// How many login attempts were refused.
        attempts: u64,
    },
    /// The broker signed a commit for an agent. Written before the signature
    /// leaves the broker; it is not given out if this entry cannot be written. It
    /// means warden signed it for that agent, not that anyone reviewed the change.
    CommitSigned {
        /// Grant it was signed under.
        grant_id: Id,
        /// The agent.
        agent: AgentName,
        /// The id git gives the commit with this signature, as git lays it out. The
        /// signature stays valid under another layout, which makes another id: use
        /// `payload_sha256` to tell whether a commit is this one.
        commit: String,
        /// Lowercase hex SHA-256 of what was signed: the commit object without its
        /// signature header.
        payload_sha256: String,
        /// Parent ids, as the commit says.
        parents: Vec<String>,
        /// Tree id, as the commit says.
        tree: String,
        /// The author header, as the commit says: the agent's word, not checked.
        author: String,
        /// The committer header, likewise. Absent in entries of 0.27.0 and older.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        committer: Option<String>,
        /// `SHA256:…` fingerprint of the key that signed.
        key_fingerprint: String,
    },
    /// The broker refused to sign something for an agent. Holds no payload, only
    /// its digest, since the agent chose those bytes.
    CommitSigningRefused {
        /// The agent.
        agent: AgentName,
        /// The active grant it had, if any.
        grant_id: Option<Id>,
        /// Why (a fixed phrase, never secrets).
        reason: String,
        /// Lowercase hex SHA-256 of the payload, if it could be read.
        payload_sha256: Option<String>,
    },
    /// Refusals to sign for an agent beyond those recorded one by one in a minute,
    /// counted so that refused calls, which an agent can make as fast as it likes,
    /// cannot fill the log.
    CommitSigningRefusalsHeld {
        /// The agent.
        agent: AgentName,
        /// How many.
        count: u64,
    },
    /// The broker minted a GitHub installation token for an agent. Written before
    /// the token leaves the broker; it is not given out if this entry cannot be
    /// written. The token itself is never recorded.
    GithubTokenMinted {
        /// Grant it was minted under.
        grant_id: Id,
        /// The agent.
        agent: AgentName,
        /// The installation the token is for.
        installation_id: u64,
        /// The permissions the token has, as `name:level`.
        permissions: Vec<String>,
        /// When GitHub ends the token, unix seconds.
        expires_at: i64,
        /// The repository the token is limited to, as the grant names it. Absent in
        /// the entries 0.12.0 wrote, which a log still holds; every new mint sets it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repository: Option<RepoName>,
        /// GitHub's id for that repository; absent in the same old entries.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repository_id: Option<u64>,
    },
    /// A GitHub token grant or pending request that named no repository was ended
    /// at upgrade, because GitHub grants are now scoped to repositories.
    GithubUnscopedEnded {
        /// The request: the grant's, or the pending one.
        request_id: Id,
        /// The grant that ended; `None` for a pending request.
        grant_id: Option<Id>,
    },
    /// A GitHub token grant ended because its agent asked for no token under it.
    GithubGrantUnusedEnded {
        /// The grant that ended.
        grant_id: Id,
        /// The agent that held it.
        agent: AgentName,
        /// How long it was unused, in seconds that the broker was running.
        unused_secs: u64,
        /// How long it could be, in the same seconds.
        limit_secs: u64,
    },
    /// Approving a GitHub token grant ended another of the agent's, because the two
    /// cover a repository in common.
    GithubTokenGrantReplaced {
        /// The grant that ended.
        grant_id: Id,
        /// The grant approved in its place.
        by_grant: Id,
        /// The ended grant's repositories (by its ids) that the new grant also covers
        /// by id or by name; empty when the ended grant named none.
        repository_ids: Vec<u64>,
    },
    /// The broker asked GitHub which repositories a GitHub token request names,
    /// when the owner opened its approval page, with a token that reads metadata
    /// and is dropped unused.
    GithubRepositoriesResolved {
        /// The request.
        request_id: Id,
        /// The ids GitHub gave, in the request's order; empty when it cannot reach
        /// every repository.
        repository_ids: Vec<u64>,
        /// Whether the App reaches every repository named.
        accessible: bool,
    },
    /// The broker refused to mint a GitHub token for an agent, or minted one it
    /// then did not give out because the grant had ended; or it refused a request for
    /// GitHub token permissions the owner does not offer (an extra outside the
    /// allowlist or other extras than the ones
    /// already waiting), with no grant.
    GithubTokenRefused {
        /// The agent.
        agent: AgentName,
        /// The active grant it had, if any.
        grant_id: Option<Id>,
        /// The stored request, for refusals before a grant is issued.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_id: Option<Id>,
        /// Why (a fixed phrase, never secrets).
        reason: String,
    },
    /// Refusals to mint for an agent beyond those recorded one by one in a minute,
    /// counted so that refused calls cannot fill the log.
    GithubTokenRefusalsHeld {
        /// The agent.
        agent: AgentName,
        /// How many.
        count: u64,
    },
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
    CommitSigningLimitReached {
        /// The grant.
        grant_id: Id,
        /// The agent.
        agent: AgentName,
        /// The limit.
        limit: u32,
    },
    /// The owner was told that a commit signing grant reached its daily limit.
    CommitSigningLimitNotified {
        /// The grant.
        grant_id: Id,
        /// Name of the channel that delivered the notification.
        channel: String,
    },
    /// An API grant reached its limit of proxied calls for the day. Written once a
    /// day per grant; the refusals themselves are recorded as usual.
    ProxyCallLimitReached {
        /// The grant.
        grant_id: Id,
        /// The agent.
        agent: AgentName,
        /// The limit.
        limit: u32,
    },
    /// The owner was told that an API grant reached its daily limit of calls.
    ProxyCallLimitNotified {
        /// The grant.
        grant_id: Id,
        /// Name of the channel that delivered the notification.
        channel: String,
    },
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
    RelaySessionLimitReached {
        /// The grant.
        grant_id: Id,
        /// The agent.
        agent: AgentName,
        /// The limit.
        limit: u32,
    },
    /// The owner was told that a relay grant reached its daily limit of sessions.
    RelaySessionLimitNotified {
        /// The grant.
        grant_id: Id,
        /// Name of the channel that delivered the notification.
        channel: String,
    },
    /// A rule was used for all the calls of `warden launch` that it can be in one day. Written
    /// once a day per rule. The refusals until the next day are not recorded.
    LaunchCallLimitReached {
        /// The rule.
        rule_id: Id,
        /// The agent.
        agent: AgentName,
        /// The limit.
        limit: u32,
    },
    /// The owner was told that a rule reached its daily limit of calls.
    LaunchCallLimitNotified {
        /// The rule.
        rule_id: Id,
        /// Name of the channel that delivered the notification.
        channel: String,
    },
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
    /// A proxy operation changed state. The request bytes stay out of the log.
    ProxyOperation {
        principal: warden_broker_proto::operation::Principal,
        generation: Id,
        operation: Id,
        digest: warden_broker_proto::operation::Digest,
        outcome: String,
        passkey_id: Option<String>,
        /// The request that asked for it, for the owner's approval. Left out otherwise, and
        /// by brokers from before operations were requests.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_id: Option<Id>,
        /// Who or what ended it, for the outcomes `revoked`, `stopped` and `never-sent`. Left out
        /// otherwise, and by brokers from before operations were requests.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        by: Option<String>,
        /// The automatic approval rule that approved it, or the deployment that it is a step
        /// of, and the version of that, for such an approval. It has no `passkey_id`: the entry
        /// for saving the rule has one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule_id: Option<Id>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revision: Option<i64>,
        /// The HTTP status that the provider answered, for the outcome `completed`: from 400
        /// on the provider refused the call or failed. For `never-sent`, that of the refused login, if it gave one. Left out otherwise, and by brokers from
        /// before operations were requests.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        http_status: Option<u16>,
    },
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
    NativeOperation {
        /// Authenticated controller.
        delegate: DelegateName,
        /// Trusted logical session.
        session: String,
        /// Controller's launch generation.
        generation: String,
        /// Unique operation identifier.
        nonce: String,
        /// Repository at the time the operation was requested.
        repository: String,
        /// Target and right without free text.
        resource: String,
        /// State change or outcome code.
        outcome: String,
    },
    /// Evidence for the exact commit bytes signed, independent of the
    /// short-lived operation record. No author or commit message.
    NativeCommitSigned {
        /// Authenticated controller.
        delegate: DelegateName,
        /// Operation nonce.
        nonce: String,
        /// Lowercase SHA-256 of the Git payload.
        payload_sha256: String,
        /// Signing key's public fingerprint.
        key_fingerprint: String,
    },
    /// Controller refusals held by the per-principal audit limiter.
    NativeRefusalsHeld {
        /// Authenticated controller.
        delegate: DelegateName,
        /// Number of additional refused operations.
        count: u64,
    },
    /// A controller fenced a terminated launch.
    NativeClosed {
        /// Controller identifier.
        delegate: DelegateName,
        /// Closed launch generation.
        generation: String,
    },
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
