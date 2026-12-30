//! A request's status and its decisions other than approval: the long-poll, what the owner
//! decides on, denial and cancellation. Also ending the grants that an approval replaces.

use std::time::Duration;

use sqlx::Row as _;
use sqlx::postgres::PgRow;
use warden_broker_proto::{Access, AgentName, AppName, CreateRequest, Id, RequestStatus};

use super::app_call::asker;
use super::automatic::check_neither;
use super::bus::next_change;
use super::choice::{Choice, NOT_IN_PART};
use super::ended::NotPending;
use super::operation::{TOLD_AGENT, TOLD_APP};
use super::revocation::{commit_ending, end_access};
use super::transition::detached;
use super::trimmed;
use super::{
    AuditOutcome, LinkHash, PendingView, RequestError, Requests, Scope, begin, over_by, parse,
    sha256_hex,
};
use crate::audit::AuditEvent;
use crate::audit::Log;

/// SQL for what [`Requests::view_of`] reads of the request whose column `$which` is `$1`, if it is
/// pending at `$2`.
macro_rules! select_viewed {
    ($which:literal) => {
        concat!(
            "SELECT id, ",
            asker!("requests"),
            " AS agent, fingerprint, body, expires_at, accepts_partial = 1 AS partial, \
                    left_at IS NOT NULL AS is_left \
             FROM requests WHERE ",
            $which,
            " = $1 AND status = 'pending' AND expires_at > $2"
        )
    };
}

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
        self.status_of(agent.as_str(), id, wait).await
    }

    /// As [`Self::status`], for `asker` as the column `agent` has it.
    pub(super) async fn status_of(
        &self,
        asker: &str,
        id: &Id,
        wait: Duration,
    ) -> Result<RequestStatus, RequestError> {
        // Subscribe before the first read so no change can slip between them.
        let mut rx = self.bus.subscribe();
        let deadline = tokio::time::Instant::now() + wait.min(MAX_WAIT);
        let mut listening = None;
        loop {
            let status = self.read_status(asker, id).await?;
            if status != RequestStatus::Pending || wait.is_zero() {
                return Ok(status);
            }
            // Only now is it known to be the asker's own request.
            if listening.is_none() {
                listening = Some(self.listen(id).await);
            }
            match tokio::time::timeout_at(deadline, next_change(&mut rx, id)).await {
                Ok(true) => {}
                Ok(false) | Err(_) => return self.read_status(asker, id).await,
            }
        }
    }

    /// The state of request `id` of `asker`, as the column `agent` has it: the name of an agent,
    /// or how the ledger names a trusted app.
    pub(super) async fn read_status(
        &self,
        asker: &str,
        id: &Id,
    ) -> Result<RequestStatus, RequestError> {
        let mut row = self.status_row(asker, id).await?;
        let status: String = row.try_get("status")?;
        let expires_at: i64 = row.try_get("expires_at")?;
        if status == "pending" && expires_at <= self.clock.now() {
            self.expire_due(Scope::Request(id.clone())).await?;
            row = self.status_row(asker, id).await?;
        }
        if row.try_get("gives_neither")? {
            let request: CreateRequest = serde_json::from_str(row.try_get("body")?)?;
            check_neither(&row, &request.access)?;
        }
        match approved_without_grant(&row)? {
            Some(Access::Operation(_)) => self.approved_call(id, &TOLD_AGENT).await,
            Some(Access::Call(_)) => self.approved_call(id, &TOLD_APP).await,
            Some(Access::Permission(_) | Access::ReleasePermission { .. }) => {
                self.approved_permission(id).await
            }
            Some(Access::TrustedApp(_)) => self.approved_app_role(id).await,
            _ => to_status(&row),
        }
    }

    async fn status_row(&self, asker: &str, id: &Id) -> Result<PgRow, RequestError> {
        sqlx::query(
            "SELECT CASE WHEN d.reused = 1 AND g.revoked_at IS NOT NULL THEN 'revoked' \
                                      WHEN d.reused = 1 AND g.not_after <= $1 THEN 'expired' \
                                      ELSE r.status END AS status, r.error, r.expires_at, r.body, g.view, \
                                d.request_id IS NOT NULL AND d.grant_id IS NULL \
                                    AND d.operation IS NULL AS gives_neither, \
                                t.withheld \
                         FROM requests r LEFT JOIN automatic_decisions d ON d.request_id = r.id \
                         LEFT JOIN grants g ON g.agent = r.agent AND \
                             (g.id = d.grant_id OR (d.grant_id IS NULL AND g.request_id = r.id)) \
                         LEFT JOIN trimmed_approvals t ON t.request_id = r.id AND g.request_id = r.id \
                         WHERE r.id = $2 AND r.agent = $3",
        )
        .bind(self.clock.now())
        .bind(id.as_str())
        .bind(asker)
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
        self.pending_with_choice(&LinkHash::of_token(token), None)
            .await
    }

    /// As [`Self::pending_for_token`], for what `choice` keeps of the request behind `link`:
    /// the grants approving would end, what cannot be granted now and the digest are those of
    /// the access that is left.
    ///
    /// # Errors
    /// Those of [`Self::pending_for_token`]; [`RequestError::Rejected`], with a fixed
    /// text, for a choice that is not made of what was asked or keeps too little.
    pub async fn pending_with_choice(
        &self,
        link: &LinkHash,
        choice: Option<&Choice>,
    ) -> Result<PendingView, RequestError> {
        let row = sqlx::query(select_viewed!("approval_token_hash"))
            .bind(link.as_str())
            .bind(self.clock.now())
            .fetch_optional(&self.pool)
            .await?
            .ok_or(RequestError::NotFound)?;
        self.view_of(&row, choice).await
    }

    /// As [`Self::pending_for_token`], for the request `id`, whichever link it has now.
    ///
    /// # Errors
    /// Those of [`Self::pending_for_token`].
    pub(crate) async fn pending_by_id(&self, id: &Id) -> Result<PendingView, RequestError> {
        let row = sqlx::query(select_viewed!("id"))
            .bind(id.as_str())
            .bind(self.clock.now())
            .fetch_optional(&self.pool)
            .await?
            .ok_or(RequestError::NotFound)?;
        self.view_of(&row, None).await
    }

    /// The pending request in `row`, or what `choice` keeps of it, with the current policy of
    /// what it asks for. The columns are those that [`Self::pending_with_choice`] reads.
    pub(super) async fn view_of(
        &self,
        row: &PgRow,
        choice: Option<&Choice>,
    ) -> Result<PendingView, RequestError> {
        let body: String = row.try_get("body")?;
        let request: CreateRequest = serde_json::from_str(&body)?;

        let id: Id = parse(row, "id")?;
        let release = match request.access {
            Access::Release { .. } => Some(self.release_facts(&id).await?),
            _ => None,
        };
        let agent: AgentName = parse(row, "agent")?;
        let (destination, github) = match &request.access {
            Access::GithubToken(access) => {
                // A pre-scoping request can only display its refusal on a legacy broker.
                let owner = if access.is_legacy() {
                    ""
                } else {
                    super::github_scope::owner(&access.repositories)?
                };
                let app = self.github_app_of(owner).await?;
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
            | Access::Call(_)
            | Access::Permission(_)
            | Access::ReleasePermission { .. }
            | Access::TrustedApp(_)
                if choice.is_some() =>
            {
                return Err(RequestError::Rejected(NOT_IN_PART.to_owned()));
            }
            _ => (
                self.destination_of(&id, &agent, &request.access).await?,
                None,
            ),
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
            is_left: row.try_get("is_left")?,
            id,
            operation,
            api,
            agent,
            fingerprint: parse(row, "fingerprint")?,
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
                "UPDATE requests SET status = 'denied', ended_by = 'owner', decided_at = $1 \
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
        self.finish_denial(&log, tx, (&[id], None), now).await
    }

    /// Commit the denial of the requests `ids` made in `tx`, with an audit entry for each, which
    /// names the app that the owner denied them in, if any, and tell whoever waits on them.
    pub(super) async fn finish_denial(
        &self,
        log: &Log,
        tx: crate::requests::WriteTx,
        (ids, app): (&[Id], Option<&AppName>),
        now: i64,
    ) -> Result<AuditOutcome, RequestError> {
        let denied = ids.iter().cloned().map(|id| AuditEvent::Denied {
            id,
            app: app.cloned(),
        });
        let entries = commit_ending(log, tx, denied.collect(), now).await?;
        let outcome = self.settle_entries(&entries).await;
        for id in ids {
            self.publish_ended(id);
        }
        Ok(outcome)
    }

    /// Withdraw `agent`'s own pending request `id`, or all that are pending of its set `id`: the
    /// requests it made together. The request becomes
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
        let rows = sqlx::query(
            "UPDATE requests SET status = 'cancelled', ended_by = 'agent', decided_at = $1 \
             WHERE (id = $2 OR set_id = $2) AND agent = $3 AND status = 'pending' \
             AND expires_at > $4 RETURNING id",
        )
        .bind(now)
        .bind(id.as_str())
        .bind(agent.as_str())
        .bind(over_by(now))
        .fetch_all(&mut *tx)
        .await?;
        if rows.is_empty() {
            drop(tx);
            // Existence is only revealed for the agent's own requests.
            let known =
                sqlx::query("SELECT 1 FROM requests WHERE (id = $1 OR set_id = $1) AND agent = $2")
                    .bind(id.as_str())
                    .bind(agent.as_str())
                    .fetch_optional(&self.pool)
                    .await?;
            return Err(if known.is_some() {
                RequestError::AlreadyDecided
            } else {
                RequestError::NotFound
            });
        }
        let cancelled = rows
            .iter()
            .map(|row| parse::<Id>(row, "id"))
            .collect::<Result<Vec<_>, _>>()?;
        let events = cancelled
            .iter()
            .map(|id| AuditEvent::RequestCancelled {
                id: id.clone(),
                agent: agent.clone(),
                app_id: None,
            })
            .collect();
        let entries = commit_ending(&log, tx, events, now).await?;
        self.settle_entries(&entries).await;
        for id in &cancelled {
            self.publish_ended(id);
        }
        Ok(())
    }

    /// The error for a token, hashed as `hash`, that matched no pending request.
    pub(super) async fn not_pending(&self, hash: &str) -> RequestError {
        match self.not_pending_reason(hash).await {
            Ok(NotPending::Unknown) => RequestError::NotFound,
            Ok(NotPending::Ended(_) | NotPending::Decided(_)) => RequestError::AlreadyDecided,
            Err(e) => e,
        }
    }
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

/// What the request in `row` asks for, if it was approved and has no grant. The ledger says what
/// became of a call through `warden launch`, and its rule what became of a permission.
fn approved_without_grant(row: &PgRow) -> Result<Option<Access>, RequestError> {
    if row.try_get::<&str, _>("status")? != "approved"
        || row.try_get::<Option<&str>, _>("view")?.is_some()
    {
        return Ok(None);
    }
    let request: CreateRequest = serde_json::from_str(row.try_get("body")?)?;
    Ok(Some(request.access))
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
pub(super) fn same_ids(a: &[Id], b: &[Id]) -> bool {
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
    use crate::requests::{Clock as _, Extent, LinkHash, RequestError};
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
        let link = LinkHash::of_token(&token);
        let other = requests.recorded_change.lock().await;
        let mut approving = pin!(requests.mark_approved_now(
            &link,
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
