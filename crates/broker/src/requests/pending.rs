//! What the owner's pending screen needs: the list of requests waiting for a
//! decision, a new approval link for one, and denying one by its id.

use std::collections::HashMap;

use sqlx::Row as _;
use sqlx::postgres::PgRow;
use url::Url;
use warden_broker_proto::github_permissions::PermissionSet;
use warden_broker_proto::{Access, AgentName, CreateRequest, Fingerprint, Id, PendingRequest};

use super::app_call::asker;
use super::ended::NotPending;
use super::revocation::end_access;
use super::transition::detached;
use super::{
    ActingApp, AuditOutcome, Destination, LinkHash, RequestError, Requests, approval_token, begin,
    begin_recorded, commit_recorded, over_by, parse,
};
use crate::audit::{AuditEvent, Log};

/// The later kinds of request that a client says it knows. One that does not know a kind could
/// not read a list that has it.
#[derive(Debug, Clone, Copy, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "a client says each kind by itself, whatever others it knows"
)]
pub struct KnownKinds {
    /// The calls through `warden launch`.
    pub operations: bool,
    /// The permissions for such calls.
    pub permissions: bool,
    /// The requests to trust an app.
    pub trusted_apps: bool,
    /// The permissions for the next releases of a repository.
    pub release_permissions: bool,
}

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
    /// Whether the command behind the call of a trusted app stopped waiting.
    pub(crate) is_left: bool,
}

/// Requests that an agent made together and that still wait. They expire together, and the
/// owner decides them on one page.
#[derive(Debug, Clone)]
pub struct PendingSet {
    /// Set id.
    pub id: Id,
    /// In the order in which the agent asked. There is at least one.
    pub entries: Vec<PendingEntry>,
}

/// The requests waiting for the owner's decision.
#[derive(Debug, Clone, Default)]
pub struct PendingList {
    /// Those made alone that can be read.
    pub readable: Vec<PendingEntry>,
    /// The sets, with the requests that can be read.
    pub sets: Vec<PendingSet>,
    /// What each GitHub token request of a set would give, by its id, if that can be read.
    pub permissions: HashMap<Id, PermissionSet>,
    /// The others, of a set or not, which can only be denied.
    pub unreadable: Vec<UnreadableRequest>,
}

impl PendingList {
    /// Add `entry` to the set `set`, or to those made alone.
    fn add(&mut self, entry: PendingEntry, set: Option<Id>) {
        let Some(id) = set else {
            self.readable.push(entry);
            return;
        };
        if let Some(known) = self.sets.iter_mut().find(|known| known.id == id) {
            known.entries.push(entry);
        } else {
            self.sets.push(PendingSet {
                id,
                entries: vec![entry],
            });
        }
    }
}

/// What waits for one decision of the owner, and until when: a request, or a set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingExpiry {
    /// Id of the request or of the set.
    pub id: Id,
    /// Unix seconds, or `None` if it cannot be read.
    pub expires_at: Option<i64>,
    /// The requests of the set that still wait. Empty for a request made alone.
    pub members: Vec<Id>,
}

/// The set of the request in `row`. One whose set cannot be read counts as made alone, so
/// that it can still be denied.
fn set_of(row: &PgRow) -> Option<Id> {
    let set: Option<String> = row.try_get("set_id").ok()?;
    set?.parse().ok()
}

/// The sets of `rows` in which the id of a request is damaged. Neither the page of such a set nor
/// its link can be made, so its requests count as made alone: the owner decides each by itself.
fn broken_sets(rows: &[PgRow]) -> Vec<Id> {
    rows.iter()
        .filter(|row| parse::<Id>(row, "id").is_err())
        .filter_map(set_of)
        .collect()
}

/// A pending request that cannot be read, because the database is damaged. It holds what
/// can still be told and is needed to deny it, each `None` if that is damaged too.
#[derive(Debug, Clone)]
pub struct UnreadableRequest {
    /// Request id.
    pub id: Option<Id>,
    /// The agent or the trusted app that asked for it, by its name.
    pub agent: Option<AgentName>,
    /// Whether a trusted app asked for it.
    pub is_app: bool,
    /// When the request expires, Unix seconds.
    pub expires_at: Option<i64>,
}

impl UnreadableRequest {
    fn of(row: &PgRow) -> Self {
        Self {
            id: parse(row, "id").ok(),
            agent: parse(row, "agent").ok(),
            is_app: row.try_get("is_app").unwrap_or_default(),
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
        is_left: row.try_get("is_left")?,
    })
}

impl Requests {
    /// Every request still waiting for a decision, soonest expiry first. The pending limit
    /// bounds those of each agent, and the room that they are held in the calls of each trusted
    /// app: see [`CallLimit`](super::CallLimit). One past its expiry that
    /// no sweep has reached yet is left out, except by an unusable clock, which cannot
    /// tell. One that cannot be read does not hide the others: it is listed apart.
    ///
    /// # Errors
    /// Storage failures. A policy that cannot be read is not an error: see
    /// [`PendingEntry::destination`].
    pub async fn pending_requests(&self) -> Result<PendingList, RequestError> {
        let rows = sqlx::query(concat!(
            "SELECT id, set_id, left_at IS NOT NULL AS is_left, ",
            asker!("requests"),
            " AS agent, launcher_app IS NOT NULL AS is_app, fingerprint, body, expires_at \
             FROM requests WHERE status = 'pending' AND expires_at > $1 \
             ORDER BY expires_at, set_position, rowid",
        ))
        .bind(over_by(self.clock.now()))
        .fetch_all(&self.pool)
        .await?;
        let mut list = PendingList::default();
        // Once the backend is out, one wait for it is enough: the list must still
        // come up, for the owner to deny from.
        let mut backend_out = false;
        let broken = broken_sets(&rows);
        let once = self.reading_once();
        for row in &rows {
            let Ok(mut entry) = read_pending(row) else {
                list.unreadable.push(UnreadableRequest::of(row));
                continue;
            };
            // The call of an app is held here, so it needs no backend.
            if !backend_out || matches!(entry.request.access, Access::Call(_)) {
                match once
                    .destination_of(&entry.id, &entry.agent, &entry.request.access)
                    .await
                {
                    Ok(destination) => entry.destination = Some(destination),
                    Err(e) => {
                        backend_out |= matches!(e, RequestError::Unavailable(_));
                        tracing::warn!(error = %e, "policy of a pending request unreadable");
                    }
                }
            }
            let set = set_of(row).filter(|set| !broken.contains(set));
            // The card of a set warns of them. Without them it says to review the request.
            if set.is_some() && matches!(entry.request.access, Access::GithubToken(_)) {
                match self.stored_permissions(&entry.id).await {
                    Ok(stored) => drop(list.permissions.insert(entry.id.clone(), stored.full)),
                    Err(e) => tracing::warn!(error = %e, "permissions of a request unreadable"),
                }
            }
            list.add(entry, set);
        }
        Ok(list)
    }

    /// Every request and set that [`Requests::pending_requests`] lists, soonest expiry first.
    /// Reads no stored request and no policy. A request whose id cannot be read is left out.
    ///
    /// # Errors
    /// Storage failures.
    pub async fn pending_expiries(&self) -> Result<Vec<PendingExpiry>, RequestError> {
        let rows = sqlx::query(
            "SELECT id, set_id, expires_at FROM requests \
             WHERE status = 'pending' AND expires_at > $1 \
             ORDER BY expires_at, set_position, rowid",
        )
        .bind(over_by(self.clock.now()))
        .fetch_all(&self.pool)
        .await?;
        let mut waiting: Vec<PendingExpiry> = Vec::with_capacity(rows.len());
        let broken = broken_sets(&rows);
        for row in &rows {
            let Ok(id) = parse::<Id>(row, "id") else {
                continue;
            };
            let set = set_of(row).filter(|set| !broken.contains(set));
            let known = set
                .as_ref()
                .and_then(|set| waiting.iter_mut().find(|one| one.id == *set));
            if let Some(known) = known {
                known.members.push(id);
                continue;
            }
            let expires_at = row.try_get("expires_at").ok();
            waiting.push(match set {
                Some(set) => PendingExpiry {
                    id: set,
                    expires_at,
                    members: vec![id],
                },
                None => PendingExpiry {
                    id,
                    expires_at,
                    members: Vec::new(),
                },
            });
        }
        Ok(waiting)
    }

    /// `agent`'s own requests still waiting for a decision, soonest expiry first.
    /// Their number is bounded by its pending limit. This only reads: it asks
    /// nobody, records nothing and uses up no limit. The approval token's hash is
    /// not among the columns read, so it cannot reach the agent from here. The requests of the
    /// later kinds are listed only if they are `known`.
    ///
    /// # Errors
    /// Storage failures, or stored requests of which none can be read. When some can, the
    /// others are left out, and the log names them.
    pub async fn pending_for_agent(
        &self,
        agent: &AgentName,
        known: KnownKinds,
    ) -> Result<Vec<PendingRequest>, RequestError> {
        let rows = sqlx::query(concat!(
            "SELECT id, fingerprint, body, created_at, expires_at FROM requests \
             WHERE agent = $1 AND status = 'pending' AND expires_at > $2 AND ($3 OR NOT ",
            super::operation::is_operation!(),
            ") AND ($4 OR starts_with(dedupe_key, agent || '|permission|') IS NOT TRUE) \
             AND ($5 OR starts_with(dedupe_key, agent || '|trusted_app|') IS NOT TRUE) \
             AND ($6 OR starts_with(dedupe_key, agent || '|permission|releases|') IS NOT TRUE) \
             ORDER BY expires_at, rowid"
        ))
        .bind(agent.as_str())
        .bind(self.clock.now())
        .bind(known.operations)
        .bind(known.permissions)
        .bind(known.trusted_apps)
        .bind(known.release_permissions)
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

    /// The current policy of what `access` names, for `agent`. The call of a trusted app names
    /// none: [`Self::destination_of`] finds it.
    pub(super) async fn destination(
        &self,
        agent: &AgentName,
        access: &Access,
    ) -> Result<Destination, RequestError> {
        Ok(match access {
            Access::Ssh { target, .. } => Destination::Ssh(self.ssh_policy(target).await?),
            Access::Api { secret, .. } => Destination::Api(
                self.api_policy(secret)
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
            Access::ReleasePermission { repository, count } => {
                Destination::ReleasePermission(Box::new(
                    self.release_permission_terms(agent, repository, *count)
                        .await?,
                ))
            }
            Access::Operation(call) => Destination::Operation(call.digest.clone()),
            Access::Call(_) => {
                return Err(RequestError::Internal("a call is found by its request"));
            }
            Access::Permission(wanted) => {
                Destination::Permission(Box::new(self.permission_terms(agent, wanted).await?))
            }
            Access::TrustedApp(asked) => {
                Destination::TrustedApp(Box::new(self.trusted_app_terms(asked).await?))
            }
        })
    }

    /// Why `link`, just found to lead to no pending request, does not.
    ///
    /// # Errors
    /// Storage failures.
    pub(crate) async fn why_not_pending(
        &self,
        link: &LinkHash,
    ) -> Result<NotPending, RequestError> {
        self.not_pending_reason(link.as_str()).await
    }

    /// The link that request `id` has now.
    ///
    /// # Errors
    /// [`RequestError::NotFound`] unless it is pending and not expired; storage failures.
    pub(crate) async fn link_of(&self, id: &Id) -> Result<LinkHash, RequestError> {
        let hash = sqlx::query_scalar(
            "SELECT approval_token_hash FROM requests \
             WHERE id = $1 AND status = 'pending' AND expires_at > $2",
        )
        .bind(id.as_str())
        .bind(self.clock.now())
        .fetch_optional(&self.pool)
        .await?;
        hash.map(LinkHash).ok_or(RequestError::NotFound)
    }

    /// Give the pending request or set `id` a new approval link, which is returned, and
    /// make the one it had stop working. Only a hash of a token is kept, so this
    /// is the only way to show the owner a link again. Nothing is approved by
    /// this: the link leads to the passkey, like the first one.
    ///
    /// # Errors
    /// [`RequestError::NotFound`] if no request with that id, or of that set, is pending any
    /// more (decided, cancelled, past its expiry, or never there), or if one of the set
    /// stopped waiting meanwhile;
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
        // An approval on the old link holds this while it checks and applies, so
        // it finishes first or finds the link gone.
        let _change = self.recorded_change.lock().await;
        // Checked here so a replacement that cannot apply writes nothing; the
        // update below checks again.
        let waiting = sqlx::query(
            "SELECT id FROM requests \
             WHERE (id = $1 OR set_id = $1) AND status = 'pending' AND expires_at > $2 \
             ORDER BY set_position",
        )
        .bind(id.as_str())
        .bind(self.clock.now())
        .fetch_all(&self.pool)
        .await?;
        let first = waiting.first().ok_or(RequestError::NotFound)?;
        // The id of a request of a set gives a link to that request alone.
        let alone = first.try_get::<&str, _>("id")? == id.as_str();
        let link = if alone {
            self.approval_link(&token)?
        } else {
            self.owner_link("sets", &token)?
        };
        let events = waiting
            .iter()
            .map(|row| {
                Ok(AuditEvent::ApprovalLinkReplaced {
                    id: parse(row, "id")?,
                })
            })
            .collect::<Result<Vec<_>, RequestError>>()?;
        let mut tx = begin_recorded(&self.audit, &self.pool, &events).await?;
        // The time again: waiting for the lock may have taken long. A request of the set that
        // ended keeps the old link, which can say how it ended.
        let update = if alone {
            sqlx::query(
                "UPDATE requests SET approval_token_hash = $1 \
                 WHERE id = $2 AND status = 'pending' AND expires_at > $3",
            )
        } else {
            sqlx::query(
                "UPDATE requests SET set_token_hash = $1 \
                 WHERE set_id = $2 AND status = 'pending' AND expires_at > $3",
            )
        };
        let updated = update
            .bind(LinkHash::of_token(&token).as_str())
            .bind(id.as_str())
            .bind(self.clock.now())
            .execute(&mut *tx)
            .await?;
        // Each entry is of a request whose link was replaced.
        if usize::try_from(updated.rows_affected()) != Ok(events.len()) {
            return Err(RequestError::NotFound);
        }
        commit_recorded(&self.audit, tx, events).await?;

        Ok(link)
    }

    /// Deny the pending request `id`, or all that wait of the set `id`, as [`Requests::deny`]
    /// does for a token: whatever state the audit log is in, with [`AuditOutcome::Missing`]
    /// saying it is not on record yet.
    ///
    /// # Errors
    /// [`RequestError::NotFound`] if no request with that id, or of that set, is pending any
    /// more; storage failures.
    pub async fn deny_pending(&self, id: &Id) -> Result<AuditOutcome, RequestError> {
        self.deny_pending_by(id, None).await
    }

    /// Deny the pending request `id` for the owner, who said so in the app `app`: an entry names
    /// it. The ID of a set is none of a request here, as an app shows one request.
    ///
    /// # Errors
    /// Those of [`Requests::deny_pending`].
    pub(crate) async fn deny_in_app(
        &self,
        id: &Id,
        app: ActingApp,
    ) -> Result<AuditOutcome, RequestError> {
        self.deny_pending_by(id, Some(app)).await
    }

    async fn deny_pending_by(
        &self,
        id: &Id,
        app: Option<ActingApp>,
    ) -> Result<AuditOutcome, RequestError> {
        let this = self.clone();
        let id = id.clone();
        detached(&self.background, async move {
            end_access(&this.audit, |log| {
                this.deny_pending_once(log, &id, app.as_ref())
            })
            .await
        })
        .await
    }

    async fn deny_pending_once(
        &self,
        log: Log,
        id: &Id,
        app: Option<&ActingApp>,
    ) -> Result<AuditOutcome, RequestError> {
        let now = self.clock.now();
        let mut tx = begin(&self.pool).await?;
        let denied = sqlx::query(
            "UPDATE requests SET status = 'denied', ended_by = 'owner', decided_at = $1, \
                                 denied_app_id = $5 \
             WHERE (id = $2 OR (set_id = $2 AND $4)) AND status = 'pending' AND expires_at > $3 \
             RETURNING id",
        )
        .bind(now)
        .bind(id.as_str())
        .bind(over_by(now))
        .bind(app.is_none())
        .bind(app.map(|app| app.id.as_str()))
        .fetch_all(&mut *tx)
        .await?;
        if denied.is_empty() {
            return Err(RequestError::NotFound);
        }
        let denied = denied
            .iter()
            .map(|row| parse(row, "id"))
            .collect::<Result<Vec<Id>, _>>()?;
        let name = app.map(|app| &app.name);
        self.finish_denial(&log, tx, (&denied, name), now).await
    }

    /// Why the request `id`, just found not to be pending, is not.
    ///
    /// # Errors
    /// Storage failures.
    pub(crate) async fn why_request_ended(&self, id: &Id) -> Result<NotPending, RequestError> {
        let whys = self.why_ended(vec![id.clone()]).await?;
        Ok(whys
            .into_iter()
            .next()
            .map_or(NotPending::Unknown, |(_, why)| why))
    }
}

#[cfg(all(test, feature = "testkit"))]
mod tests {
    use warden_broker_proto::Window;

    use crate::audit::AuditEvent;
    use crate::requests::{LinkHash, RequestError};
    use crate::testkit::TestBroker;

    #[tokio::test]
    async fn the_link_of_a_request_follows_a_replacement_and_ends_with_it() {
        let broker = TestBroker::new().await;
        broker.add_agent("build-agent").await;
        let request = TestBroker::pi_request("Check disks", Window::M15);
        let (created, token) = broker.create_request("build-agent", request).await;
        let requests = &broker.state().requests;
        assert_eq!(
            requests.link_of(&created.id).await.unwrap(),
            LinkHash::of_token(&token)
        );
        let link = requests.replace_link(&created.id).await.unwrap();
        let newer = link.path_segments().unwrap().next_back().unwrap();
        assert_eq!(
            requests.link_of(&created.id).await.unwrap(),
            LinkHash::of_token(newer)
        );
        requests.deny_pending(&created.id).await.unwrap();
        assert!(matches!(
            requests.link_of(&created.id).await,
            Err(RequestError::NotFound)
        ));
    }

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
