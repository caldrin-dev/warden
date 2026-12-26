//! A request's status and its decisions: the long-poll, denial, cancellation
//! and approval into a grant.

use std::time::Duration;

use sqlx::Row as _;
use sqlx::postgres::PgRow;
use warden_broker_proto::{
    Access, AgentName, CreateRequest, GrantAccess, GrantView, Id, RequestStatus, Window,
};

use super::automatic::PreparedRules;
use super::bus::next_change;
use super::choice::{Choice, NOT_IN_PART};
use super::revocation::{commit_ending, end_access};
use super::transition::detached;
use super::trimmed::{self, Checked, Extent};
use super::{
    AuditOutcome, PendingView, RequestError, Requests, Scope, begin, commit_recorded,
    github_extras_of, github_overlap, over_by, parse, release_approval, renewal, sha256_hex,
};
use crate::approval::passkeys::Assertion;
use crate::audit::AuditEvent;
use crate::audit::Log;
use crate::ssh_ca;

/// Longest a status long-poll may wait.
const MAX_WAIT: Duration = Duration::from_secs(30);

impl Requests {
    /// The state of `agent`'s request `id`. While it is pending and `wait`
    /// is non-zero, wait (at most 30 s) for it to change. Such a wait counts as somebody
    /// listening, until this future is dropped: see [`Self::listen`].
    ///
    /// # Errors
    /// [`RequestError::NotFound`] if no such request belongs to `agent`;
    /// storage failures.
    pub async fn status(
        &self,
        agent: &AgentName,
        id: &Id,
        wait: Duration,
    ) -> Result<RequestStatus, RequestError> {
        // Subscribe before the first read so no change can slip between them.
        let mut rx = self.bus.subscribe();
        let deadline = tokio::time::Instant::now() + wait.min(MAX_WAIT);
        let mut listening = None;
        loop {
            let status = self.read_status(agent, id).await?;
            if status != RequestStatus::Pending || wait.is_zero() {
                return Ok(status);
            }
            // Only now is it known to be the agent's own request.
            if listening.is_none() {
                listening = Some(self.listen(id).await);
            }
            match tokio::time::timeout_at(deadline, next_change(&mut rx, id)).await {
                Ok(true) => {}
                Ok(false) | Err(_) => return self.read_status(agent, id).await,
            }
        }
    }

    async fn read_status(&self, agent: &AgentName, id: &Id) -> Result<RequestStatus, RequestError> {
        let mut row = self.status_row(agent, id).await?;
        let status: String = row.try_get("status")?;
        let expires_at: i64 = row.try_get("expires_at")?;
        if status == "pending" && expires_at <= self.clock.now() {
            self.expire_due(Scope::Request(id.clone())).await?;
            row = self.status_row(agent, id).await?;
        }
        if is_approved_call(&row)? {
            return self.approved_call(id).await;
        }
        to_status(&row)
    }

    async fn status_row(&self, agent: &AgentName, id: &Id) -> Result<PgRow, RequestError> {
        sqlx::query(
            "SELECT CASE WHEN d.reused = 1 AND g.revoked_at IS NOT NULL THEN 'revoked' \
                                      WHEN d.reused = 1 AND g.not_after <= $1 THEN 'expired' \
                                      ELSE r.status END AS status, r.error, r.expires_at, r.body, g.view, \
                                t.withheld \
                         FROM requests r LEFT JOIN automatic_decisions d ON d.request_id = r.id \
                         LEFT JOIN grants g ON g.agent = r.agent AND \
                             (g.id = d.grant_id OR (d.grant_id IS NULL AND g.request_id = r.id)) \
                         LEFT JOIN trimmed_approvals t ON t.request_id = r.id AND g.request_id = r.id \
                         WHERE r.id = $2 AND r.agent = $3",
        )
        .bind(self.clock.now())
        .bind(id.as_str())
        .bind(agent.as_str())
        .fetch_optional(&self.pool)
        .await?
        .ok_or(RequestError::NotFound)
    }

    /// The pending request behind an approval token, with the current
    /// policy of its target or secret.
    ///
    /// # Errors
    /// [`RequestError::NotFound`] if the token is unknown or its request is
    /// no longer pending; backend and storage failures.
    pub async fn pending_for_token(&self, token: &str) -> Result<PendingView, RequestError> {
        self.pending_with_choice(token, None).await
    }

    /// As [`Self::pending_for_token`], for what `choice` keeps of the request: the grants
    /// approving would end, what cannot be granted now and the digest are those of the
    /// access that is left.
    ///
    /// # Errors
    /// Those of [`Self::pending_for_token`]; [`RequestError::Rejected`], with a fixed
    /// text, for a choice that is not made of what was asked or keeps too little.
    pub async fn pending_with_choice(
        &self,
        token: &str,
        choice: Option<&Choice>,
    ) -> Result<PendingView, RequestError> {
        let row = sqlx::query(
            "SELECT id, agent, fingerprint, body, expires_at, accepts_partial = 1 AS partial \
                         FROM requests \
                         WHERE approval_token_hash = $1 AND status = 'pending' AND expires_at > $2",
        )
        .bind(sha256_hex(token))
        .bind(self.clock.now())
        .fetch_optional(&self.pool)
        .await?
        .ok_or(RequestError::NotFound)?;
        let body: String = row.try_get("body")?;
        let request: CreateRequest = serde_json::from_str(&body)?;

        let id: Id = parse(&row, "id")?;
        let release = match request.access {
            Access::Release { .. } => Some(self.release_facts(&id).await?),
            _ => None,
        };
        let agent: AgentName = parse(&row, "agent")?;
        let (destination, github) = match &request.access {
            Access::GithubToken(access) => {
                // A pre-scoping request can only display its refusal on a legacy broker.
                let owner = if access.is_legacy() {
                    ""
                } else {
                    super::github_scope::owner(&access.repositories)?
                };
                let app = self.backend.github_app(owner).await?;
                let partial = row.try_get("partial")?;
                let pending = self
                    .github_pending(&id, &agent, access, &app, choice, partial)
                    .await?;
                (super::Destination::GithubToken(app.policy()), Some(pending))
            }
            Access::Ssh { .. }
            | Access::CommitSigning {}
            | Access::Release { .. }
            | Access::Operation(_)
                if choice.is_some() =>
            {
                return Err(RequestError::Rejected(NOT_IN_PART.to_owned()));
            }
            _ => (self.destination(&request.access).await?, None),
        };
        let api = match (&destination, choice) {
            (super::Destination::Api(_), Some(choice)) => {
                super::methods::keep(&request.access, &destination, choice)?
            }
            _ => None,
        };
        let operation = match &request.access {
            Access::Operation(call) => Some(self.call_of(&id, call)?),
            _ => None,
        };
        Ok(PendingView {
            id,
            operation,
            api,
            agent,
            fingerprint: parse(&row, "fingerprint")?,
            destination,
            expires_at: row.try_get("expires_at")?,
            request,
            release,
            github,
        })
    }

    /// Deny the pending request behind `token`, whatever state the audit log is
    /// in; [`AuditOutcome::Missing`] says it is not on record yet.
    ///
    /// # Errors
    /// [`RequestError::NotFound`] for an unknown token,
    /// [`RequestError::AlreadyDecided`] if it is no longer pending.
    pub async fn deny(&self, token: &str) -> Result<AuditOutcome, RequestError> {
        let this = self.clone();
        let token = token.to_owned();
        detached(&self.background, async move { this.deny_now(&token).await }).await
    }

    async fn deny_now(&self, token: &str) -> Result<AuditOutcome, RequestError> {
        end_access(&self.audit, |log| self.deny_once(log, token)).await
    }

    async fn deny_once(&self, log: Log, token: &str) -> Result<AuditOutcome, RequestError> {
        let hash = sha256_hex(token);
        let now = self.clock.now();
        let mut tx = begin(&self.pool).await?;
        let Some(row) = sqlx::query(
                "UPDATE requests SET status = 'denied', decided_at = $1 \
                             WHERE approval_token_hash = $2 AND status = 'pending' AND expires_at > $3 \
                             RETURNING id",
            )
            .bind(now)
            .bind(&hash)
            .bind(over_by(now))
            .fetch_optional(&mut *tx)
            .await?
            else {
                drop(tx);
                return Err(self.not_pending(&hash).await);
            };
        let id: Id = parse(&row, "id")?;
        self.finish_denial(&log, tx, &id, now).await
    }

    /// Commit the denial of `id` made in `tx`, with its audit entry, and tell
    /// whoever waits on the request.
    pub(super) async fn finish_denial(
        &self,
        log: &Log,
        tx: crate::requests::WriteTx,
        id: &Id,
        now: i64,
    ) -> Result<AuditOutcome, RequestError> {
        let denied = AuditEvent::Denied { id: id.clone() };
        let entries = commit_ending(log, tx, vec![denied], now).await?;
        let outcome = self.settle_entries(&entries).await;
        self.publish_ended(id);
        Ok(outcome)
    }

    /// Withdraw `agent`'s own pending request `id`. The request becomes
    /// `cancelled` and its approval link stops working; nothing else about
    /// it changes.
    ///
    /// # Errors
    /// [`RequestError::NotFound`] if no such request belongs to `agent`;
    /// [`RequestError::AlreadyDecided`] if it is no longer pending (decided,
    /// cancelled or past its expiry).
    pub async fn cancel(&self, agent: &AgentName, id: &Id) -> Result<(), RequestError> {
        let this = self.clone();
        let (agent, id) = (agent.clone(), id.clone());
        detached(&self.background, async move {
            this.cancel_now(&agent, &id).await
        })
        .await
    }

    async fn cancel_now(&self, agent: &AgentName, id: &Id) -> Result<(), RequestError> {
        end_access(&self.audit, |log| self.cancel_once(log, agent, id)).await
    }

    async fn cancel_once(&self, log: Log, agent: &AgentName, id: &Id) -> Result<(), RequestError> {
        let now = self.clock.now();
        let mut tx = begin(&self.pool).await?;
        let cancelled = sqlx::query(
                "UPDATE requests SET status = 'cancelled', decided_at = $1 \
                             WHERE id = $2 AND agent = $3 AND status = 'pending' AND expires_at > $4",
            )
            .bind(now)
            .bind(id.as_str())
            .bind(agent.as_str())
            .bind(over_by(now))
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if cancelled == 0 {
            drop(tx);
            // Existence is only revealed for the agent's own requests.
            return Err(match self.status_row(agent, id).await {
                Ok(_) => RequestError::AlreadyDecided,
                Err(e) => e,
            });
        }
        let event = AuditEvent::RequestCancelled {
            id: id.clone(),
            agent: agent.clone(),
        };
        let entries = commit_ending(&log, tx, vec![event], now).await?;
        self.settle_entries(&entries).await;
        self.publish_ended(id);
        Ok(())
    }

    /// How the request behind the approval link `token` was cancelled, if it was.
    ///
    /// # Errors
    /// Storage failures.
    pub(crate) async fn cancellation(
        &self,
        token: &str,
    ) -> Result<Option<Cancellation>, RequestError> {
        let row = sqlx::query(
            "SELECT error FROM requests WHERE approval_token_hash = $1 AND status = 'cancelled'",
        )
        .bind(sha256_hex(token))
        .fetch_optional(&self.pool)
        .await?;
        row.map(|row| Ok(Cancellation(row.try_get("error")?)))
            .transpose()
    }

    /// Approve the pending request behind `token` with `grant`, atomically:
    /// either the request flips to approved, the grant is stored and both
    /// are audited (with `cert_issued` for a grant holding a certificate), or
    /// nothing changes and the request stays pending. A grant's certificate
    /// reaches the agent only through the stored grant, so a certificate that
    /// could not be audited never leaves the broker.
    ///
    /// # Errors
    /// [`RequestError::NotFound`] for an unknown token;
    /// [`RequestError::AlreadyDecided`] if the request is no longer pending,
    /// has expired or its agent was revoked; [`RequestError::PasskeyRemoved`] if the
    /// passkey of `assertion` is not enrolled any more; [`RequestError::Audit`] if an
    /// entry could not be written; [`RequestError::ReplacedChanged`] if the GitHub
    /// token grants this approval ends are not exactly `replaces`, the ones the
    /// owner's page showed and the passkey was bound to, or [`RequestError::Rejected`]
    /// if the grants of another kind it ends are not the ones recorded (nothing changes
    /// then).
    pub async fn mark_approved(
        &self,
        token: &str,
        window: Window,
        grant: GrantView,
        assertion: Assertion,
        replaces: &[Id],
    ) -> Result<(), RequestError> {
        self.mark_approved_to(token, window, grant, assertion, replaces, Extent::Whole)
            .await
    }

    /// As [`Self::mark_approved`], for the `extent` the owner approved. A GitHub token
    /// `grant` that is not exactly that much of its request is refused before anything
    /// is written.
    pub(crate) async fn mark_approved_to(
        &self,
        token: &str,
        window: Window,
        grant: GrantView,
        assertion: Assertion,
        replaces: &[Id],
        extent: Extent,
    ) -> Result<(), RequestError> {
        let this = self.clone();
        let token = token.to_owned();
        let replaces = replaces.to_vec();
        detached(&self.background, async move {
            this.mark_approved_now(&token, window, grant, assertion, &replaces, &extent)
                .await
        })
        .await
    }

    async fn mark_approved_now(
        &self,
        token: &str,
        window: Window,
        grant: GrantView,
        assertion: Assertion,
        replaces: &[Id],
        extent: &Extent,
    ) -> Result<(), RequestError> {
        let hash = sha256_hex(token);
        let window_secs = u32::try_from(window.secs())
            .map_err(|_| RequestError::Internal("window length out of range"))?;
        // The grant must span exactly the approved window.
        if grant.not_after.checked_sub(grant.not_before) != Some(i64::from(window_secs)) {
            return Err(RequestError::Internal(
                "grant validity does not match the window",
            ));
        }
        let _change = self.recorded_change.lock().await;
        // Read only now: another change may have held the lock for long.
        let now = self.clock.now();
        // Checked here so an approval that cannot apply writes nothing; the
        // update below checks again.
        let (id, agent) = self.approvable(&hash, now).await?;
        let view = serde_json::to_string(&grant)?;
        let checked = self.check_extent(&id, &grant, extent).await?;
        let renews = renewal::replaced_kind(&grant.access);
        let effects = self.approval_effects(&agent, &grant, renews).await?;
        let ending = ended_by(&effects);
        // What the owner saw must be what ends: the digest bound `replaces`, and a
        // grant approved since then changes the answer. Only the page of a GitHub
        // token request lists them.
        if matches!(grant.access, GrantAccess::GithubToken(_)) && !same_ids(&ending, replaces) {
            return Err(RequestError::ReplacedChanged);
        }
        let prepared = extent.rules().map(PreparedRules::new).transpose()?;
        let entries = |passkey_id: &str| {
            let approved = approved_event(&id, &grant, passkey_id, window_secs, checked.as_ref());
            let rules = prepared.iter().flat_map(|rules| rules.events(passkey_id));
            std::iter::once(approved)
                .chain(effects)
                .chain(rules)
                .collect()
        };

        let (mut tx, passkey, events) = assertion
            .begin_recorded(&self.audit, &self.pool, entries)
            .await?;
        approve_row(&mut tx, &id, &hash, self.clock.now()).await?;
        sqlx::query(
            "INSERT INTO grants \
                             (id, request_id, agent, window_secs, not_before, not_after, view) \
                             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(grant.grant_id.as_str())
        .bind(id.as_str())
        .bind(agent.as_str())
        .bind(i64::from(window_secs))
        .bind(grant.not_before)
        .bind(grant.not_after)
        .bind(&view)
        .execute(&mut *tx)
        .await?;
        trimmed::store(&mut tx, &id, checked.as_ref()).await?;
        let ended = self
            .end_replaced(&mut tx, &agent, &grant, renews, &ending)
            .await?;
        if let Some(prepared) = &prepared {
            prepared.store(&mut tx, &passkey, self.clock.now()).await?;
            // Removing this rule should also end the grant the owner
            // approved alongside it. The original approval token hash
            // distinguishes this passkey decision from later matches.
            prepared.link_grant(&mut tx, &id, &grant.grant_id).await?;
        }
        commit_recorded(&self.audit, tx, events).await?;

        for request in ended {
            self.bus.publish(&request);
        }
        self.bus.publish(&id);
        Ok(())
    }

    /// The request whose token is hashed as `hash`, and its agent, if it can be approved at
    /// `now`. The transaction that approves it checks again, in [`approve_row`].
    pub(super) async fn approvable(
        &self,
        hash: &str,
        now: i64,
    ) -> Result<(Id, AgentName), RequestError> {
        let Some(row) = sqlx::query(
            "SELECT id, agent FROM requests \
                         WHERE approval_token_hash = $1 AND status = 'pending' AND expires_at > $2 \
                         AND EXISTS (SELECT 1 FROM agents \
                                     WHERE agents.name = requests.agent AND agents.revoked_at IS NULL)",
        )
        .bind(hash)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?
        else {
            return Err(self.not_pending(hash).await);
        };
        Ok((parse(&row, "id")?, parse(&row, "agent")?))
    }

    /// End, in `tx`, the grants the stored `grant` of `agent` replaces: those of its
    /// release, of its kind when only one is held at a time (`renews`), or sharing a
    /// repository with it. They must be exactly `recorded`, the ones the approval wrote
    /// entries for. Returns their requests.
    async fn end_replaced(
        &self,
        tx: &mut crate::requests::WriteTx,
        agent: &AgentName,
        grant: &GrantView,
        renews: Option<&'static str>,
        recorded: &[Id],
    ) -> Result<Vec<Id>, RequestError> {
        let now = self.clock.now();
        if let Some(kind) = renews {
            return renewal::end_renewed(tx, agent, &grant.grant_id, kind, recorded, now).await;
        }
        match &grant.access {
            GrantAccess::Release(new) => {
                release_approval::insert_steps(tx, &grant.grant_id).await?;
                release_approval::end_replaced(tx, agent, &grant.grant_id, new, recorded, now).await
            }
            GrantAccess::GithubToken(new) => {
                github_overlap::end_overlapping(
                    tx,
                    agent,
                    &grant.grant_id,
                    &new.repositories,
                    github_extras_of(new)?.as_ref(),
                    recorded,
                    now,
                )
                .await
            }
            _ => Ok(Vec::new()),
        }
    }

    /// The entries written after the `approved` one of an approval, one `grant_revoked` for
    /// each grant it ends among them.
    async fn approval_effects(
        &self,
        agent: &AgentName,
        grant: &GrantView,
        renews: Option<&'static str>,
    ) -> Result<Vec<AuditEvent>, RequestError> {
        let mut events = Vec::new();
        if matches!(grant.access, GrantAccess::Ssh(_)) {
            events.push(AuditEvent::CertIssued {
                key_id: ssh_ca::key_id(agent, &grant.grant_id),
                grant_id: grant.grant_id.clone(),
                not_after: grant.not_after,
            });
        }
        if let Some(kind) = renews {
            events.extend(self.renewal_events(agent, kind).await?);
        }
        // A rerun's grant replaces the earlier one for the same release.
        events.extend(self.release_replaced_events(agent, &grant.access).await?);
        // A GitHub grant replaces only the agent's grants that share a repository and hold the same extras.
        events.extend(
            self.github_replaced_events(agent, &grant.grant_id, &grant.access)
                .await?,
        );
        Ok(events)
    }

    /// The error for a token, hashed as `hash`, that matched no pending request.
    async fn not_pending(&self, hash: &str) -> RequestError {
        match self.not_pending_reason(hash).await {
            Ok(NotPending::Unknown) => RequestError::NotFound,
            Ok(
                NotPending::Expired
                | NotPending::AgentRevoked
                | NotPending::Ended(_)
                | NotPending::Decided,
            ) => RequestError::AlreadyDecided,
            Err(e) => e,
        }
    }

    /// Why the token hashed as `hash` matched no pending request.
    pub(super) async fn not_pending_reason(&self, hash: &str) -> Result<NotPending, RequestError> {
        // Revoking an agent ends its pending requests, which never had a grant; a
        // revoked request that had one was approved first.
        let Some(row) = sqlx::query(
            "SELECT status, error, \
                        (EXISTS (SELECT 1 FROM grants WHERE request_id = requests.id) \
                                 OR EXISTS (SELECT 1 FROM automatic_decisions \
                                            WHERE request_id = requests.id)) AS granted, \
                                EXISTS (SELECT 1 FROM agents WHERE name = requests.agent \
                                        AND revoked_at IS NULL) AS agent_active \
                         FROM requests WHERE approval_token_hash = $1",
        )
        .bind(hash)
        .fetch_optional(&self.pool)
        .await?
        else {
            return Ok(NotPending::Unknown);
        };
        let status: String = row.try_get("status")?;
        let granted: bool = row.try_get("granted")?;
        let agent_active: bool = row.try_get("agent_active")?;
        Ok(match status.as_str() {
            "revoked" if !granted => NotPending::AgentRevoked,
            "pending" if !agent_active => NotPending::AgentRevoked,
            // Still stored as pending and yet not found as such: past its expiry, and
            // not swept yet.
            "pending" | "expired" => NotPending::Expired,
            "cancelled" => row
                .try_get::<Option<String>, _>("error")?
                .map_or(NotPending::Decided, NotPending::Ended),
            _ => NotPending::Decided,
        })
    }
}

/// Mark request `id` approved in `tx` at `now`, which is read after waiting for the write
/// lock. The token, hashed as `hash`, is checked again too: a link that was replaced
/// approves nothing.
///
/// # Errors
/// [`RequestError::AlreadyDecided`] if it is no longer pending.
pub(super) async fn approve_row(
    tx: &mut crate::requests::WriteTx,
    id: &Id,
    hash: &str,
    now: i64,
) -> Result<(), RequestError> {
    let approved = sqlx::query(
        "UPDATE requests SET status = 'approved', decided_at = $1 \
                         WHERE id = $2 AND approval_token_hash = $3 \
                         AND status = 'pending' AND expires_at > $1 \
                         AND EXISTS (SELECT 1 FROM agents \
                                     WHERE agents.name = requests.agent AND agents.revoked_at IS NULL)",
    )
    .bind(now)
    .bind(id.as_str())
    .bind(hash)
    .execute(&mut **tx)
    .await?;
    if approved.rows_affected() == 0 {
        return Err(RequestError::AlreadyDecided);
    }
    Ok(())
}

/// How a request was cancelled: by the broker, for the reason in this, or by its agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Cancellation(pub(crate) Option<String>);

/// Why an approval link leads to no pending request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NotPending {
    /// No request holds the link's token: it never existed or was replaced.
    Unknown,
    /// The request expired before anyone decided it.
    Expired,
    /// The agent that made the request was revoked before anyone decided it.
    AgentRevoked,
    /// The broker cancelled the request, for this reason.
    Ended(String),
    /// The request was decided, cancelled by its agent, or could not be sent to the owner.
    Decided,
}

/// The `approved` entry for giving `grant` to request `id`. For a GitHub token and an API
/// grant it holds what was asked too, whether or not all of it is granted.
fn approved_event(
    id: &Id,
    grant: &GrantView,
    passkey_id: &str,
    window_secs: u32,
    checked: Option<&Checked>,
) -> AuditEvent {
    let (github, api) = match checked {
        Some(Checked::Github(github)) => (Some(github), None),
        Some(Checked::Api(api)) => (None, Some(api)),
        None => (None, None),
    };
    AuditEvent::Approved {
        methods: api.map(|checked| checked.granted.clone()),
        asked_methods: api.map(|checked| checked.asked.clone()),
        id: id.clone(),
        grant_id: grant.grant_id.clone(),
        window_secs,
        passkey_id: passkey_id.to_owned(),
        permissions: match &grant.access {
            GrantAccess::GithubToken(token) => Some(token.permissions.to_string()),
            _ => None,
        },
        repository_ids: github.map(|checked| checked.granted_ids.clone()),
        asked_permissions: github.map(|checked| checked.asked_permissions.clone()),
        asked_repository_ids: github.map(|checked| checked.asked_ids.clone()),
    }
}

/// The grants `events` say are ended.
fn ended_by(events: &[AuditEvent]) -> Vec<Id> {
    events
        .iter()
        .filter_map(|event| match event {
            AuditEvent::GrantRevoked { grant_id, .. } => Some(grant_id.clone()),
            _ => None,
        })
        .collect()
}

/// What the owner is told when the grants an approval ends are not the recorded ones.
const ENDING_CHANGED: &str = "the grants this approval ends changed while it was being recorded, \
                              so nothing was approved; try again";

/// A stored grant and the request it came from.
pub(super) struct Ending {
    grant: Id,
    request: Id,
}

impl Ending {
    /// Read from a row of a grant's `id` and `request_id`.
    pub(super) fn of(row: &PgRow) -> Result<Self, RequestError> {
        Ok(Self {
            grant: parse(row, "id")?,
            request: parse(row, "request_id")?,
        })
    }
}

/// Refuse unless `found`, selected in the transaction that ends them, are exactly
/// `recorded`, the grants the approval wrote entries for: anything else would end a
/// grant unrecorded, or leave an entry for one that ended another way.
///
/// # Errors
/// [`RequestError::Rejected`] when they differ.
pub(super) fn check_recorded(found: &[Ending], recorded: &[Id]) -> Result<(), RequestError> {
    if is_exactly(found, recorded) {
        Ok(())
    } else {
        Err(RequestError::Rejected(ENDING_CHANGED.to_owned()))
    }
}

/// Whether `found` are the grants `expected`, in any order.
pub(super) fn is_exactly(found: &[Ending], expected: &[Id]) -> bool {
    let found: Vec<Id> = found.iter().map(|ending| ending.grant.clone()).collect();
    same_ids(&found, expected)
}

/// End `grants` at `now` in `tx`, stored as ended by `by`, and mark their requests
/// revoked, as revoking one on the owner's screen does. Returns those requests.
pub(super) async fn end_grants(
    tx: &mut crate::requests::WriteTx,
    grants: Vec<Ending>,
    by: &'static str,
    now: i64,
) -> Result<Vec<Id>, RequestError> {
    let mut requests = Vec::new();
    for Ending { grant, request } in grants {
        sqlx::query(
            "UPDATE grants SET revoked_at = $1, revoked_by = $2 \
                         WHERE id = $3 AND revoked_at IS NULL",
        )
        .bind(now)
        .bind(by)
        .bind(grant.as_str())
        .execute(&mut **tx)
        .await?;
        sqlx::query("UPDATE requests SET status = 'revoked' WHERE id = $1 AND status = 'approved'")
            .bind(request.as_str())
            .execute(&mut **tx)
            .await?;
        requests.push(request);
    }
    Ok(requests)
}

/// Whether the request in `row` is for a call through `warden launch` that the owner approved.
/// It has no grant: the ledger of the calls says what became of it.
fn is_approved_call(row: &PgRow) -> Result<bool, RequestError> {
    if row.try_get::<&str, _>("status")? != "approved"
        || row.try_get::<Option<&str>, _>("view")?.is_some()
    {
        return Ok(false);
    }
    let request: CreateRequest = serde_json::from_str(row.try_get("body")?)?;
    Ok(matches!(request.access, Access::Operation(_)))
}

fn to_status(row: &PgRow) -> Result<RequestStatus, RequestError> {
    let status: String = row.try_get("status")?;
    Ok(match status.as_str() {
        "pending" => RequestStatus::Pending,
        "approved" => {
            let Some(view) = row.try_get::<Option<String>, _>("view")? else {
                return Err(RequestError::Corrupt(
                    "approved request has no grant".to_owned(),
                ));
            };
            RequestStatus::Approved(trimmed::grant_told(row, &view)?)
        }
        "denied" => RequestStatus::Denied,
        "expired" => RequestStatus::Expired,
        "cancelled" => RequestStatus::Cancelled,
        "revoked" => RequestStatus::Revoked,
        "error" => RequestStatus::Error {
            message: row
                .try_get::<Option<String>, _>("error")?
                .unwrap_or_else(|| "request failed".to_owned()),
        },
        _ => return Err(RequestError::Corrupt("unknown request status".to_owned())),
    })
}

/// Whether `a` and `b` hold the same ids, in any order.
fn same_ids(a: &[Id], b: &[Id]) -> bool {
    let sorted = |ids: &[Id]| {
        let mut ids: Vec<String> = ids.iter().map(|id| id.as_str().to_owned()).collect();
        ids.sort_unstable();
        ids
    };
    sorted(a) == sorted(b)
}

#[cfg(all(test, feature = "testkit"))]
mod tests {
    use std::pin::pin;
    use std::task::Poll;

    use warden_broker_proto::{GrantAccess, GrantView, Id, SshGrant, Window};

    use crate::approval::passkeys::Assertion;
    use crate::requests::{Clock as _, Extent, RequestError};
    use crate::testkit::TestBroker;

    /// An approval can wait for another change. A request that expires meanwhile is
    /// refused before anything is recorded.
    #[tokio::test]
    async fn a_request_expiring_while_its_approval_waits_records_nothing() {
        let broker = TestBroker::new().await;
        broker.add_agent("bot").await;
        let (_, token) = broker
            .create_request("bot", TestBroker::pi_request("goal", Window::M15))
            .await;
        let now = broker.clock.now();
        let grant = GrantView {
            grant_id: Id::random(),
            not_before: now,
            not_after: now + 900,
            withheld: None,
            access: GrantAccess::Ssh(SshGrant {
                certificate: "ssh-ed25519-cert-v01@openssh.com AAAA".to_owned(),
                host: "192.0.2.10".to_owned(),
                port: 22,
                user: "alice".to_owned().try_into().unwrap(),
                host_keys: vec![],
            }),
        };
        let requests = &broker.state().requests;
        let other = requests.recorded_change.lock().await;
        let mut approving = pin!(requests.mark_approved_now(
            &token,
            Window::M15,
            grant,
            Assertion::by_test_passkey(&broker.state().pool, "passkey").await,
            &[],
            &Extent::Whole
        ));
        // The lock is the first thing an approval waits for, so one poll reaches it.
        std::future::poll_fn(|cx| {
            assert!(approving.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        broker.clock.advance(1800);
        drop(other);

        let refused = approving.await;
        assert!(
            matches!(refused, Err(RequestError::AlreadyDecided)),
            "{refused:?}"
        );
        assert!(!broker.audit_types().await.contains(&"approved".to_owned()));
    }
}
