//! What the owner's pending screen needs: the list of requests waiting for a
//! decision, a new approval link for one, and denying one by its id.

use sqlx::Row as _;
use sqlx::postgres::PgRow;
use url::Url;
use warden_broker_proto::{Access, AgentName, CreateRequest, Fingerprint, Id, PendingRequest};

use super::create::not_requested_here;
use super::ended::NotPending;
use super::revocation::end_access;
use super::transition::detached;
use super::{
    AuditOutcome, Destination, RequestError, Requests, approval_token, begin, begin_recorded,
    commit_recorded, over_by, parse, sha256_hex,
};
use crate::audit::{AuditEvent, Log};

/// A request waiting for the owner's decision.
#[derive(Debug, Clone)]
pub struct PendingEntry {
    /// Request id.
    pub id: Id,
    /// Requesting agent.
    pub agent: AgentName,
    /// Fingerprint the agent also sees.
    pub fingerprint: Fingerprint,
    /// The request as made.
    pub request: CreateRequest,
    /// The current policy of what it asks for, or `None` if it could not be
    /// read. The owner can still deny the request, and its approval page says
    /// why it cannot be approved.
    pub destination: Option<Destination>,
    /// When the request expires, Unix seconds.
    pub expires_at: i64,
}

/// The requests waiting for the owner's decision.
#[derive(Debug, Clone, Default)]
pub struct PendingList {
    /// Those that can be read.
    pub readable: Vec<PendingEntry>,
    /// The others, which can only be denied.
    pub unreadable: Vec<UnreadableRequest>,
}

/// A pending request that cannot be read, because the database is damaged. It holds what
/// can still be told and is needed to deny it, each `None` if that is damaged too.
#[derive(Debug, Clone)]
pub struct UnreadableRequest {
    /// Request id.
    pub id: Option<Id>,
    /// Requesting agent.
    pub agent: Option<AgentName>,
    /// When the request expires, Unix seconds.
    pub expires_at: Option<i64>,
}

impl UnreadableRequest {
    fn of(row: &PgRow) -> Self {
        Self {
            id: parse(row, "id").ok(),
            agent: parse(row, "agent").ok(),
            expires_at: row.try_get("expires_at").ok(),
        }
    }
}

/// The entry in `row`, with no policy yet.
fn read_pending(row: &PgRow) -> Result<PendingEntry, RequestError> {
    let body: String = row.try_get("body")?;
    Ok(PendingEntry {
        id: parse(row, "id")?,
        agent: parse(row, "agent")?,
        fingerprint: parse(row, "fingerprint")?,
        request: serde_json::from_str(&body)?,
        destination: None,
        expires_at: row.try_get("expires_at")?,
    })
}

impl Requests {
    /// Every request still waiting for a decision, soonest expiry first. Their
    /// number is bounded by the agents' pending limit. One past its expiry that
    /// no sweep has reached yet is left out, except by an unusable clock, which cannot
    /// tell. One that cannot be read does not hide the others: it is listed apart.
    ///
    /// # Errors
    /// Storage failures. A policy that cannot be read is not an error: see
    /// [`PendingEntry::destination`].
    pub async fn pending_requests(&self) -> Result<PendingList, RequestError> {
        let rows = sqlx::query(
            "SELECT id, agent, fingerprint, body, expires_at FROM requests \
                         WHERE status = 'pending' AND expires_at > $1 ORDER BY expires_at, rowid",
        )
        .bind(over_by(self.clock.now()))
        .fetch_all(&self.pool)
        .await?;
        let mut list = PendingList::default();
        // Once the backend is out, one wait for it is enough: the list must still
        // come up, for the owner to deny from.
        let mut backend_out = false;
        for row in &rows {
            let Ok(mut entry) = read_pending(row) else {
                list.unreadable.push(UnreadableRequest::of(row));
                continue;
            };
            if !backend_out {
                match self.destination(&entry.request.access).await {
                    Ok(destination) => entry.destination = Some(destination),
                    Err(e) => {
                        backend_out = matches!(e, RequestError::Unavailable(_));
                        tracing::warn!(error = %e, "policy of a pending request unreadable");
                    }
                }
            }
            list.readable.push(entry);
        }
        Ok(list)
    }

    /// The id and expiry of every request [`Requests::pending_requests`] lists, soonest
    /// expiry first. Reads no stored request and no policy. An expiry that cannot be read
    /// is `None`, and a request whose id cannot be read is left out.
    ///
    /// # Errors
    /// Storage failures.
    pub async fn pending_expiries(&self) -> Result<Vec<(Id, Option<i64>)>, RequestError> {
        let rows = sqlx::query(
            "SELECT id, expires_at FROM requests \
                         WHERE status = 'pending' AND expires_at > $1 ORDER BY expires_at, rowid",
        )
        .bind(over_by(self.clock.now()))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .filter_map(|row| Some((parse(row, "id").ok()?, row.try_get("expires_at").ok())))
            .collect())
    }

    /// `agent`'s own requests still waiting for a decision, soonest expiry first.
    /// Their number is bounded by its pending limit. This only reads: it asks
    /// nobody, records nothing and uses up no limit. The approval token's hash is
    /// not among the columns read, so it cannot reach the agent from here. The calls through
    /// `warden launch` are listed only with `operations`: a client that does not know that
    /// kind could not read the list.
    ///
    /// # Errors
    /// Storage failures, or stored requests of which none can be read. When some can, the
    /// others are left out, and the log names them.
    pub async fn pending_for_agent(
        &self,
        agent: &AgentName,
        operations: bool,
    ) -> Result<Vec<PendingRequest>, RequestError> {
        let rows = sqlx::query(concat!(
            "SELECT id, fingerprint, body, created_at, expires_at FROM requests \
             WHERE agent = $1 AND status = 'pending' AND expires_at > $2 AND ($3 OR NOT ",
            super::operation::is_operation!(),
            ") ORDER BY expires_at, rowid"
        ))
        .bind(agent.as_str())
        .bind(self.clock.now())
        .bind(operations)
        .fetch_all(&self.pool)
        .await?;
        super::grants::readable(&rows, "request", |row| {
            let expires_at = row.try_get("expires_at")?;
            if super::is_unusable(expires_at) {
                return Err(RequestError::Corrupt("invalid request expiry".to_owned()));
            }
            let body: String = row.try_get("body")?;
            let CreateRequest {
                goal,
                access,
                window,
                session,
                link,
            } = serde_json::from_str(&body)?;
            Ok(PendingRequest {
                id: parse(row, "id")?,
                fingerprint: parse(row, "fingerprint")?,
                goal,
                access,
                window,
                session,
                link,
                created_at: row.try_get("created_at")?,
                expires_at,
            })
        })
    }

    /// The current policy of what `access` names.
    pub(super) async fn destination(&self, access: &Access) -> Result<Destination, RequestError> {
        Ok(match access {
            Access::Ssh { target, .. } => Destination::Ssh(self.backend.ssh_target(target).await?),
            Access::Api { secret, .. } => Destination::Api(
                self.backend
                    .api_secret(secret)
                    .await
                    .map_err(RequestError::from_secret_lookup)?,
            ),
            Access::CommitSigning {} => {
                Destination::CommitSigning(self.approvable_commit_signing_policy().await?)
            }
            Access::GithubToken(github) => {
                Destination::GithubToken(self.github_token_policy(&github.repositories).await?)
            }
            Access::Release {
                repository, tag, ..
            } => Destination::Release(self.release_policy(repository, tag).await?),
            Access::Operation(call) => Destination::Operation(call.digest.clone()),
            Access::Permission(_) => return Err(not_requested_here(access)),
        })
    }

    /// Why `token`, just found to match no pending request, does not.
    ///
    /// # Errors
    /// Storage failures.
    pub(crate) async fn why_not_pending(&self, token: &str) -> Result<NotPending, RequestError> {
        self.not_pending_reason(&sha256_hex(token)).await
    }

    /// Give pending request `id` a new approval link, which is returned, and
    /// make the one it had stop working. Only a hash of a token is kept, so this
    /// is the only way to show the owner a link again. Nothing is approved by
    /// this: the link leads to the passkey, like the first one.
    ///
    /// # Errors
    /// [`RequestError::NotFound`] if no request with that id is pending any more
    /// (decided, cancelled, past its expiry, or never there);
    /// [`RequestError::Audit`] if its entry could not be written, in which case
    /// the old link keeps working; storage failures.
    pub async fn replace_link(&self, id: &Id) -> Result<Url, RequestError> {
        let this = self.clone();
        let id = id.clone();
        detached(
            &self.background,
            async move { this.replace_link_now(&id).await },
        )
        .await
    }

    async fn replace_link_now(&self, id: &Id) -> Result<Url, RequestError> {
        let token = approval_token()?;
        let link = self.approval_link(&token)?;
        // An approval on the old link holds this while it checks and applies, so
        // it finishes first or finds the link gone.
        let _change = self.recorded_change.lock().await;
        // Checked here so a replacement that cannot apply writes nothing; the
        // update below checks again.
        sqlx::query(
            "SELECT 1 FROM requests WHERE id = $1 AND status = 'pending' AND expires_at > $2",
        )
        .bind(id.as_str())
        .bind(self.clock.now())
        .fetch_optional(&self.pool)
        .await?
        .ok_or(RequestError::NotFound)?;

        let replaced = AuditEvent::ApprovalLinkReplaced { id: id.clone() };
        let events = vec![replaced];
        let mut tx = begin_recorded(&self.audit, &self.pool, &events).await?;
        // The time again: waiting for the lock may have taken long.
        let updated = sqlx::query(
            "UPDATE requests SET approval_token_hash = $1 \
                             WHERE id = $2 AND status = 'pending' AND expires_at > $3",
        )
        .bind(sha256_hex(&token))
        .bind(id.as_str())
        .bind(self.clock.now())
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() == 0 {
            return Err(RequestError::NotFound);
        }
        commit_recorded(&self.audit, tx, events).await?;

        Ok(link)
    }

    /// Deny pending request `id`, as [`Requests::deny`] does for a token: whatever
    /// state the audit log is in, with [`AuditOutcome::Missing`] saying it is not
    /// on record yet.
    ///
    /// # Errors
    /// [`RequestError::NotFound`] if no request with that id is pending any more;
    /// storage failures.
    pub async fn deny_pending(&self, id: &Id) -> Result<AuditOutcome, RequestError> {
        let this = self.clone();
        let id = id.clone();
        detached(&self.background, async move {
            end_access(&this.audit, |log| this.deny_pending_once(log, &id)).await
        })
        .await
    }

    async fn deny_pending_once(&self, log: Log, id: &Id) -> Result<AuditOutcome, RequestError> {
        let now = self.clock.now();
        let mut tx = begin(&self.pool).await?;
        let denied = sqlx::query(
            "UPDATE requests SET status = 'denied', ended_by = 'owner', decided_at = $1 \
                                 WHERE id = $2 AND status = 'pending' AND expires_at > $3",
        )
        .bind(now)
        .bind(id.as_str())
        .bind(over_by(now))
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if denied == 0 {
            return Err(RequestError::NotFound);
        }
        self.finish_denial(&log, tx, std::slice::from_ref(id), now)
            .await
    }
}

#[cfg(all(test, feature = "testkit"))]
mod tests {
    use warden_broker_proto::Window;

    use crate::audit::AuditEvent;
    use crate::testkit::TestBroker;

    /// An approval checks the link, writes its entry, then applies, all under
    /// `recorded_change`. A replacement that did not hold it through its own check,
    /// entry and update could land in the middle of one.
    #[tokio::test]
    async fn replacing_a_link_holds_out_approvals_until_it_is_applied() {
        let broker = TestBroker::new().await;
        broker.add_agent("bot").await;
        let (created, _) = broker
            .create_request("bot", TestBroker::pi_request("goal", Window::M15))
            .await;
        let state = broker.state();
        let stall = state
            .audit
            .stall_appends(|event| matches!(event, AuditEvent::ApprovalLinkReplaced { .. }));
        let replacing = {
            let requests = state.requests.clone();
            let id = created.id.clone();
            tokio::spawn(async move { requests.replace_link(&id).await })
        };
        stall.until_holding(1).await;
        assert!(
            state.requests.recorded_change.try_lock().is_err(),
            "held while the entry is being written"
        );
        drop(stall);
        replacing.await.unwrap().unwrap();
        assert!(state.requests.recorded_change.try_lock().is_ok());
    }
}
