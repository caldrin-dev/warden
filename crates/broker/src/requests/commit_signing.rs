//! The commit signing grant's own lifecycle: finding an agent's active grant, its
//! daily limit and recording refusals. Renewing it and the notice before it ends are
//! in `renewal`, with the GitHub token grant's.
//!
//! An agent holds at most one: approving a new grant ends the one it replaces, in
//! the same transaction, so that revoking the grant on the owner's screen really
//! does stop that agent's signatures.

use std::ops::Range;
use std::sync::{Mutex, MutexGuard, PoisonError};

use sqlx::Row as _;
use warden_broker_proto::{AgentName, CommitSigningGrant, GrantAccess, Id};

use super::transition::detached;
use super::{RequestError, Requests, parse};
use crate::audit::{AuditEvent, bounded_text};
use crate::notify::Doorbell;
use crate::policy::{CommitSigningPolicy, PolicyError, check_separate_from_other_keys};

/// Signatures per grant per UTC day, unless the server says otherwise. Far more than
/// rebases need, and small enough that a looping agent cannot fill the audit log's
/// disk in the life of a grant.
pub const SIGNATURES_PER_DAY: u32 = 5000;

/// How long the public half of the key is answered without reading the key again, in
/// seconds.
const KNOWN_KEY_SECS: i64 = 60;

/// How long a failed read is answered without trying again, in seconds.
const FAILED_READ_SECS: i64 = 5;

/// The public half of the commit signing key, as last read for an agent. Never the
/// private key.
#[derive(Debug, Default)]
pub(super) struct KnownKey {
    /// Held while reading for an agent, so that concurrent calls make one read. Only
    /// agents wait for it, never an approval.
    reading: tokio::sync::Mutex<()>,
    last: Mutex<LastRead>,
}

#[derive(Debug, Default)]
struct LastRead {
    /// The times at which `found` is the answer.
    valid: Range<i64>,
    found: Option<Result<CommitSigningPolicy, PolicyError>>,
    /// How often this was forgotten. What a read finds is dropped if that happened
    /// while it ran: it may have found the key before it was replaced.
    forgotten: u64,
}

impl KnownKey {
    fn last(&self) -> MutexGuard<'_, LastRead> {
        self.last.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn forget(&self) {
        let mut last = self.last();
        last.found = None;
        last.forgotten = last.forgotten.wrapping_add(1);
    }
}

/// A usable commit signing grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveCommitSigning {
    /// The grant.
    pub grant_id: Id,
    /// What was approved.
    pub grant: CommitSigningGrant,
}

impl Requests {
    /// Allow each commit signing grant `limit` signatures per UTC day, instead of
    /// [`SIGNATURES_PER_DAY`].
    #[must_use]
    pub const fn with_commit_signing_per_day(mut self, limit: u32) -> Self {
        self.commit_signing_per_day = limit;
        self
    }

    /// Take one of `grant`'s signatures for today, or say there are none left. In one
    /// statement, so that concurrent calls cannot pass the limit, and in the database,
    /// so that a restart does not reset it.
    ///
    /// # Errors
    /// Storage failures: the caller refuses.
    pub(crate) async fn take_signature(&self, grant: &Id) -> Result<bool, RequestError> {
        let taken = sqlx::query(
            "UPDATE grants SET signing_day = ?1, signing_count = \
             CASE WHEN signing_day = ?1 THEN signing_count + 1 ELSE 1 END \
             WHERE id = ?2 AND (signing_day IS NOT ?1 OR signing_count < ?3)",
        )
        .bind(self.clock.now().div_euclid(86_400))
        .bind(grant.as_str())
        .bind(self.commit_signing_per_day)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(taken > 0)
    }

    /// Record that `grant` of `agent` reached its limit and tell the owner, once a day
    /// per grant, without holding up the refusal. One try: a failure is logged and
    /// recorded, and the refusals keep being recorded either way.
    pub(crate) async fn signature_limit_reached(&self, agent: &AgentName, grant: &Id) {
        let claimed = sqlx::query(
            "UPDATE grants SET signing_limit_noticed_day = ?1 \
             WHERE id = ?2 AND signing_limit_noticed_day IS NOT ?1",
        )
        .bind(self.clock.now().div_euclid(86_400))
        .bind(grant.as_str())
        .execute(&self.pool)
        .await;
        match claimed {
            Ok(done) if done.rows_affected() == 0 => return,
            Ok(_) => {}
            Err(e) => {
                tracing::error!(grant = %grant, error = %e, "could not record a signing limit");
                return;
            }
        }
        let reached = AuditEvent::CommitSigningLimitReached {
            grant_id: grant.clone(),
            agent: agent.clone(),
            limit: self.commit_signing_per_day,
        };
        if let Err(e) = self.audit.append(reached).await {
            tracing::error!(grant = %grant, error = %e, "could not audit a signing limit");
        }
        let this = self.clone();
        let (agent, grant) = (agent.clone(), grant.clone());
        tokio::spawn(async move { this.notify_signature_limit(&agent, &grant).await });
    }

    async fn notify_signature_limit(&self, agent: &AgentName, grant: &Id) {
        let mut url = self.public_url.clone();
        let Ok(mut path) = url.path_segments_mut() else {
            tracing::error!("public URL cannot be a base; not sending a signing limit notice");
            return;
        };
        path.pop_if_empty().push("grants");
        drop(path);
        let bell = Doorbell {
            title: format!("warden: {agent} reached its commit signing limit"),
            message: format!(
                "It made {} signatures today, so its commits fail until 00:00 UTC. If you do not \
                 expect this many, revoke its grant.",
                self.commit_signing_per_day
            ),
            url,
        };
        let event = match self.notifier.ring(&bell).await {
            Ok(channel) => AuditEvent::CommitSigningLimitNotified {
                grant_id: grant.clone(),
                channel: channel.to_owned(),
            },
            Err(e) => {
                tracing::warn!(grant = %grant, error = %e, "signing limit notice failed");
                AuditEvent::Error {
                    context: "commit signing limit notice".to_owned(),
                    message: bounded_text(format!("grant {grant}: {e}")),
                }
            }
        };
        if let Err(e) = self.audit.append(event).await {
            tracing::error!(grant = %grant, error = %e, "could not audit a signing limit notice");
        }
    }

    /// The commit signing policy, at most [`KNOWN_KEY_SECS`] old: reading it means
    /// reading the private key, which an agent must not be able to cause at will. Only
    /// for showing the public key: signing and approving read the key itself. A failed
    /// read is the answer for [`FAILED_READ_SECS`].
    ///
    /// # Errors
    /// [`RequestError::Rejected`] if no key is configured,
    /// [`RequestError::Unavailable`] if it cannot be read.
    pub(crate) async fn known_commit_signing_policy(
        &self,
    ) -> Result<CommitSigningPolicy, RequestError> {
        // Detached, so that an agent that hangs up does not lose what the read finds
        // and cause another.
        let this = self.clone();
        detached(async move { Ok(this.read_known_policy().await?) }).await
    }

    async fn read_known_policy(&self) -> Result<CommitSigningPolicy, PolicyError> {
        let _reading = self.signing_key.reading.lock().await;
        let began = self.clock.now();
        let forgotten = {
            let last = self.signing_key.last();
            if let Some(found) = &last.found
                && last.valid.contains(&began)
            {
                return found.clone();
            }
            last.forgotten
        };
        let found = match self.backend.commit_signing_key().await {
            Ok(key) => key.policy(),
            Err(e) => Err(e),
        };
        let valid = if found.is_ok() {
            began..began.saturating_add(KNOWN_KEY_SECS)
        } else {
            // From its end: failing can take longer than this lasts.
            let ended = self.clock.now();
            ended..ended.saturating_add(FAILED_READ_SECS)
        };
        let mut last = self.signing_key.last();
        if last.forgotten == forgotten {
            last.valid = valid;
            last.found = Some(found.clone());
        }
        drop(last);
        found
    }

    /// The commit signing policy, if a grant may be approved under it: not if the key
    /// is also the SSH CA key or a release signing key. A grant is bound to the key it
    /// was approved for, so it cannot come to use another one. A release item can still
    /// gain this key later, which each signature checks.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] if there is no key, or it is not known to be a key of
    /// its own, and [`RequestError::Unavailable`] if the backend cannot answer.
    pub(super) async fn approvable_commit_signing_policy(
        &self,
    ) -> Result<CommitSigningPolicy, RequestError> {
        let key = self.backend.commit_signing_key().await?;
        // The approval may be for a key that was just replaced, and its agent asks for
        // the public half right after.
        self.signing_key.forget();
        match check_separate_from_other_keys(self.backend.as_ref(), &key).await {
            Err(PolicyError::CommitSigningKey(reason)) => Err(RequestError::Rejected(reason)),
            Err(e) => Err(e.into()),
            Ok(()) => Ok(key.policy()?),
        }
    }

    /// The commit signing grant `agent` may sign with now, if any. Read for every
    /// signature, so that a revocation or the end of the window stops the next one.
    ///
    /// # Errors
    /// Storage failures or an unreadable stored grant: the caller refuses.
    pub async fn active_commit_signing(
        &self,
        agent: &AgentName,
    ) -> Result<Option<ActiveCommitSigning>, RequestError> {
        let Some(row) = self
            .active_rows(agent, "commit_signing")
            .await?
            .into_iter()
            .next()
        else {
            return Ok(None);
        };
        let view: String = row.try_get("view")?;
        let view = super::stored_view(&view)?;
        let GrantAccess::CommitSigning(grant) = view.access else {
            return Err(RequestError::Corrupt(
                "commit signing grant changed kind".to_owned(),
            ));
        };
        Ok(Some(ActiveCommitSigning {
            grant_id: parse(&row, "id")?,
            grant,
        }))
    }

    /// Record a refusal to sign for `agent`: one by one, up to a limit per minute,
    /// and after that as a count. Cannot change the outcome: the agent is refused
    /// already, so a failure here is logged.
    pub(crate) async fn record_commit_signing_refusal(
        &self,
        agent: &AgentName,
        grant_id: Option<Id>,
        reason: String,
        payload_sha256: Option<String>,
    ) {
        let event = AuditEvent::CommitSigningRefused {
            agent: agent.clone(),
            grant_id,
            reason: bounded_text(reason),
            payload_sha256,
        };
        self.signing_refusals
            .record(&self.audit, agent, self.clock.now(), 1, event)
            .await;
    }
}
