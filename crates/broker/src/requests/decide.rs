//! A request's status and its decisions: the long-poll, denial, cancellation
//! and approval into a grant.

use std::time::Duration;

use sqlx::sqlite::SqliteRow;
use sqlx::{Row as _, Sqlite, Transaction};
use warden_broker_proto::{
    Access, AgentName, CreateRequest, GrantAccess, GrantView, Id, RequestStatus, Window,
};

use super::automatic::{PreparedRules, RulePlan};
use super::bus::next_change;
use super::revocation::commit_with_entries;
use super::transition::detached;
use super::{
    AuditOutcome, PendingView, RequestError, Requests, Scope, begin, github_extras_of,
    github_overlap, note_if_not_applied, over_by, parse, record, release_approval, renewal,
    sha256_hex,
};
use crate::audit::AuditEvent;
use crate::ssh_ca;

/// Longest a status long-poll may wait.
const MAX_WAIT: Duration = Duration::from_secs(30);

impl Requests {
    /// The state of `agent`'s request `id`. While it is pending and `wait`
    /// is non-zero, wait (at most 30 s) for it to change.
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
        loop {
            let status = self.read_status(agent, id).await?;
            if status != RequestStatus::Pending || wait.is_zero() {
                return Ok(status);
            }
            match tokio::time::timeout_at(deadline, next_change(&mut rx, id)).await {
                Ok(true) => {}
                Ok(false) | Err(_) => return self.read_status(agent, id).await,
            }
        }
    }

    async fn read_status(&self, agent: &AgentName, id: &Id) -> Result<RequestStatus, RequestError> {
        let row = self.status_row(agent, id).await?;
        let status: String = row.try_get("status")?;
        let expires_at: i64 = row.try_get("expires_at")?;
        if status == "pending" && expires_at <= self.clock.now() {
            self.expire_due(Scope::Request(id.clone())).await?;
            return to_status(&self.status_row(agent, id).await?);
        }
        to_status(&row)
    }

    async fn status_row(&self, agent: &AgentName, id: &Id) -> Result<SqliteRow, RequestError> {
        sqlx::query(
            "SELECT CASE WHEN d.reused AND g.revoked_at IS NOT NULL THEN 'revoked' \
                          WHEN d.reused AND g.not_after <= ?1 THEN 'expired' \
                          ELSE r.status END AS status, r.error, r.expires_at, g.view \
             FROM requests r LEFT JOIN automatic_decisions d ON d.request_id = r.id \
             LEFT JOIN grants g ON g.agent = r.agent AND \
                 (g.id = d.grant_id OR (d.grant_id IS NULL AND g.request_id = r.id)) \
             WHERE r.id = ?2 AND r.agent = ?3",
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
        let row = sqlx::query(
            "SELECT id, agent, fingerprint, body, expires_at FROM requests \
             WHERE approval_token_hash = ? AND status = 'pending' AND expires_at > ?",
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
                let pending = self.github_pending(&id, &agent, access, &app).await?;
                (super::Destination::GithubToken(app.policy()), Some(pending))
            }
            _ => (self.destination(&request).await?, None),
        };
        Ok(PendingView {
            id,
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
        detached(async move { this.deny_now(&token).await }).await
    }

    async fn deny_now(&self, token: &str) -> Result<AuditOutcome, RequestError> {
        let hash = sha256_hex(token);
        let now = self.clock.now();
        let mut tx = begin(&self.pool).await?;
        let Some(row) = sqlx::query(
            "UPDATE requests SET status = 'denied', decided_at = ?1 \
             WHERE approval_token_hash = ?2 AND status = 'pending' AND expires_at > ?3 \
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
        self.finish_denial(tx, &id, now).await
    }

    /// Commit the denial of `id` made in `tx`, with its audit entry, and tell
    /// whoever waits on the request.
    pub(super) async fn finish_denial(
        &self,
        tx: Transaction<'static, Sqlite>,
        id: &Id,
        now: i64,
    ) -> Result<AuditOutcome, RequestError> {
        let denied = AuditEvent::Denied { id: id.clone() };
        let entries = commit_with_entries(tx, vec![denied], now).await?;
        let outcome = self.settle_entries(&entries).await;
        self.bus.publish(id);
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
        detached(async move { this.cancel_now(&agent, &id).await }).await
    }

    async fn cancel_now(&self, agent: &AgentName, id: &Id) -> Result<(), RequestError> {
        let now = self.clock.now();
        let mut tx = begin(&self.pool).await?;
        let cancelled = sqlx::query(
            "UPDATE requests SET status = 'cancelled', decided_at = ?1 \
             WHERE id = ?2 AND agent = ?3 AND status = 'pending' AND expires_at > ?4",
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
        let entries = commit_with_entries(tx, vec![event], now).await?;
        self.settle_entries(&entries).await;
        self.bus.publish(id);
        Ok(())
    }

    /// Whether the approval link `token` belongs to a request its agent
    /// cancelled.
    ///
    /// # Errors
    /// Storage failures.
    pub async fn is_cancelled(&self, token: &str) -> Result<bool, RequestError> {
        Ok(sqlx::query(
            "SELECT 1 FROM requests WHERE approval_token_hash = ? AND status = 'cancelled'",
        )
        .bind(sha256_hex(token))
        .fetch_optional(&self.pool)
        .await?
        .is_some())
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
    /// has expired or its agent was revoked; [`RequestError::Audit`] if an
    /// entry could not be written; [`RequestError::ReplacedChanged`] if the GitHub
    /// token grants this approval ends are not exactly `replaces`, the ones the
    /// owner's page showed and the passkey was bound to (nothing changes then).
    pub async fn mark_approved(
        &self,
        token: &str,
        window: Window,
        grant: GrantView,
        passkey_id: &str,
        replaces: &[Id],
    ) -> Result<(), RequestError> {
        self.mark_approved_with_rules(token, window, grant, passkey_id, replaces, None)
            .await
    }

    pub(crate) async fn mark_approved_with_rules(
        &self,
        token: &str,
        window: Window,
        grant: GrantView,
        passkey_id: &str,
        replaces: &[Id],
        rules: Option<RulePlan>,
    ) -> Result<(), RequestError> {
        let this = self.clone();
        let (token, passkey_id) = (token.to_owned(), passkey_id.to_owned());
        let replaces = replaces.to_vec();
        detached(async move {
            this.mark_approved_now(
                &token,
                window,
                grant,
                &passkey_id,
                &replaces,
                rules.as_ref(),
            )
            .await
        })
        .await
    }

    async fn mark_approved_now(
        &self,
        token: &str,
        window: Window,
        grant: GrantView,
        passkey_id: &str,
        replaces: &[Id],
        rules: Option<&RulePlan>,
    ) -> Result<(), RequestError> {
        let hash = sha256_hex(token);
        let now = self.clock.now();
        let window_secs = u32::try_from(window.secs())
            .map_err(|_| RequestError::Internal("window length out of range"))?;
        // The grant must span exactly the approved window.
        if grant.not_after.checked_sub(grant.not_before) != Some(i64::from(window_secs)) {
            return Err(RequestError::Internal(
                "grant validity does not match the window",
            ));
        }
        let _change = self.recorded_change.lock().await;
        // Checked here so an approval that cannot apply writes nothing; the
        // update below checks again.
        let Some(row) = sqlx::query(
            "SELECT id, agent FROM requests \
             WHERE approval_token_hash = ?1 AND status = 'pending' AND expires_at > ?2 \
             AND EXISTS (SELECT 1 FROM agents \
                         WHERE agents.name = requests.agent AND agents.revoked_at IS NULL)",
        )
        .bind(&hash)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?
        else {
            return Err(self.not_pending(&hash).await);
        };
        let id: Id = parse(&row, "id")?;
        let agent: AgentName = parse(&row, "agent")?;
        let view = serde_json::to_string(&grant)?;
        let renews = renewal::replaced_kind(&grant.access);
        let (mut events, github_replaced) = self
            .approval_events(&id, &agent, &grant, renews, passkey_id, window_secs)
            .await?;
        // What the owner saw must be what ends: the digest bound `replaces`, and a
        // grant approved since then changes the answer.
        if !same_ids(&github_replaced, replaces) {
            return Err(RequestError::ReplacedChanged);
        }
        let prepared = rules
            .map(|plan| PreparedRules::new(plan, passkey_id))
            .transpose()?;
        if let Some(prepared) = &prepared {
            events.extend(prepared.events());
        }
        let transition = format!("approval of request {id}");
        record(&self.audit, events, &transition).await?;
        let applied = async {
            let mut tx = begin(&self.pool).await?;
            // The time again: writing the log may have taken long. The token again
            // too: a link that was replaced approves nothing.
            let approved = sqlx::query(
                "UPDATE requests SET status = 'approved', decided_at = ?1 \
                 WHERE id = ?2 AND approval_token_hash = ?3 \
                 AND status = 'pending' AND expires_at > ?1 \
                 AND EXISTS (SELECT 1 FROM agents \
                             WHERE agents.name = requests.agent AND agents.revoked_at IS NULL)",
            )
            .bind(self.clock.now())
            .bind(id.as_str())
            .bind(&hash)
            .execute(&mut *tx)
            .await?;
            if approved.rows_affected() == 0 {
                return Err(RequestError::AlreadyDecided);
            }
            sqlx::query(
                "INSERT INTO grants \
                 (id, request_id, agent, window_secs, not_before, not_after, view) \
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(grant.grant_id.as_str())
            .bind(id.as_str())
            .bind(agent.as_str())
            .bind(window_secs)
            .bind(grant.not_before)
            .bind(grant.not_after)
            .bind(&view)
            .execute(&mut *tx)
            .await?;
            let ended = self
                .end_replaced(&mut tx, &agent, &grant, renews, &github_replaced)
                .await?;
            if let Some(prepared) = &prepared {
                prepared.store(&mut tx, self.clock.now()).await?;
                // Removing this rule should also end the grant the owner
                // approved alongside it. The original approval token hash
                // distinguishes this passkey decision from later matches.
                prepared.link_grant(&mut tx, &id, &grant.grant_id).await?;
            }
            tx.commit().await?;
            Ok(ended)
        }
        .await;
        note_if_not_applied(&self.audit, &applied, &transition).await;
        for request in applied? {
            self.bus.publish(&request);
        }
        self.bus.publish(&id);
        Ok(())
    }

    /// End, in `tx`, the grants the stored `grant` of `agent` replaces: those of its
    /// release, of its kind when only one is held at a time (`renews`), or sharing a
    /// repository with it (`github_replaced`, which must be exactly what is found).
    /// Returns their requests.
    async fn end_replaced(
        &self,
        tx: &mut Transaction<'static, Sqlite>,
        agent: &AgentName,
        grant: &GrantView,
        renews: Option<&'static str>,
        github_replaced: &[Id],
    ) -> Result<Vec<Id>, RequestError> {
        let now = self.clock.now();
        let mut ended = Vec::new();
        match &grant.access {
            GrantAccess::Release(new) => {
                release_approval::insert_steps(tx, &grant.grant_id).await?;
                ended =
                    release_approval::end_replaced(tx, agent, &grant.grant_id, new, now).await?;
            }
            GrantAccess::GithubToken(new) => {
                ended = github_overlap::end_overlapping(
                    tx,
                    agent,
                    &grant.grant_id,
                    &new.repositories,
                    github_extras_of(new)?.as_ref(),
                    github_replaced,
                    now,
                )
                .await?;
            }
            _ => {}
        }
        if let Some(kind) = renews {
            ended.extend(renewal::end_renewed(tx, agent, &grant.grant_id, kind, now).await?);
        }
        Ok(ended)
    }

    /// The entries written with an approval, and the GitHub token grants it ends.
    async fn approval_events(
        &self,
        id: &Id,
        agent: &AgentName,
        grant: &GrantView,
        renews: Option<&'static str>,
        passkey_id: &str,
        window_secs: u32,
    ) -> Result<(Vec<AuditEvent>, Vec<Id>), RequestError> {
        let mut events = vec![AuditEvent::Approved {
            id: id.clone(),
            grant_id: grant.grant_id.clone(),
            window_secs,
            passkey_id: passkey_id.to_owned(),
            permissions: match &grant.access {
                GrantAccess::GithubToken(token) => Some(token.permissions.to_string()),
                _ => None,
            },
        }];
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
        let (replaced, github_replaced) = self
            .github_replaced_events(agent, &grant.grant_id, &grant.access)
            .await?;
        events.extend(replaced);
        Ok((events, github_replaced))
    }

    /// Why a token matched no pending request.
    pub(super) async fn not_pending(&self, hash: &str) -> RequestError {
        match sqlx::query("SELECT 1 FROM requests WHERE approval_token_hash = ?")
            .bind(hash)
            .fetch_optional(&self.pool)
            .await
        {
            Ok(Some(_)) => RequestError::AlreadyDecided,
            Ok(None) => RequestError::NotFound,
            Err(e) => e.into(),
        }
    }
}

fn to_status(row: &SqliteRow) -> Result<RequestStatus, RequestError> {
    let status: String = row.try_get("status")?;
    Ok(match status.as_str() {
        "pending" => RequestStatus::Pending,
        "approved" => {
            let view: Option<String> = row.try_get("view")?;
            let view = view
                .ok_or_else(|| RequestError::Corrupt("approved request has no grant".to_owned()))?;
            RequestStatus::Approved(serde_json::from_str(&view)?)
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
        other => return Err(RequestError::Corrupt(format!("unknown status {other}"))),
    })
}

/// Whether `a` and `b` hold the same ids, in any order.
pub(super) fn same_ids(a: &[Id], b: &[Id]) -> bool {
    let sorted = |ids: &[Id]| {
        let mut ids: Vec<String> = ids.iter().map(|id| id.as_str().to_owned()).collect();
        ids.sort_unstable();
        ids
    };
    sorted(a) == sorted(b)
}
