//! Grants and history: the owner's and the relay's views of them, and
//! revoking a grant or an agent.

use sqlx::postgres::PgRow;
use sqlx::{PgConnection, PgPool, Row as _};
use warden_broker_proto::{
    Access, AgentName, CreateRequest, GrantAccess, GrantView, Id, ListedGrant, TargetName,
};

use super::revocation::{StoredEntries, commit_ending, end_access};
use super::transition::detached;
use super::trimmed::grant_told;
use super::{
    ActiveGrant, AuditOutcome, GrantEnd, LISTED_BY_WRONG_CLOCK, RelayGrantRecord, ReleaseProgress,
    RequestError, Requests, begin, is_unusable, over_by, parse,
};
use crate::agents::{self, AgentError};
use crate::audit::AuditEvent;
use crate::audit::Log;
use crate::operation::{keeps_causes, stop_agent};

/// Recorded as `by` for grants ended by revoking their agent.
const AGENT_REVOKE: &str = "agent revoke";

/// Field `$field` of what the stored view or body in `$column` gives access to, and NULL
/// if that is not JSON. `json_extract` alone fails the whole query on one such row, and
/// only `CASE` keeps `SQLite` from calling it there.
macro_rules! access_field {
    ($column:literal, $field:literal) => {
        concat!(
            "CASE WHEN json_valid(",
            $column,
            ") THEN json_extract(",
            $column,
            ", '$.access.",
            $field,
            "') END"
        )
    };
}
pub(super) use access_field;

/// Active relay grants for a target (`?1` now, `?2` the target), with the
/// request that bound their key, longest lasting first. Grants are found by
/// `not_after` through its index, so a login check never scans the history.
pub(super) const ACTIVE_RELAY_GRANTS: &str = concat!(
    "SELECT g.id, g.agent, g.not_after, g.view, r.body \
         FROM grants g JOIN requests r ON r.id = g.request_id \
         WHERE g.not_after > $1 AND g.revoked_at IS NULL AND ",
    access_field!("g.view", "kind"),
    " = 'relay' AND ",
    access_field!("g.view", "target"),
    " = $2 ORDER BY g.not_after DESC, g.id"
);

/// Of the grants listed in `?2` (a JSON array of ids), those revoked or
/// past their window at `?1` (now), each with whether it was revoked. One with no row
/// counts as revoked: nothing says that it is live, and nothing could end it by its id.
/// Grants are found by primary key: the relay's periodic check costs one
/// lookup per grant with a live session.
pub(super) const ENDED_GRANTS: &str = "\
    SELECT held.value AS id, grants.id IS NULL OR grants.revoked_at IS NOT NULL AS revoked \
    FROM json_each($2) held LEFT JOIN grants ON grants.id = held.value \
    WHERE grants.id IS NULL OR grants.revoked_at IS NOT NULL OR grants.not_after <= $1";

/// The grants the owner can end.
#[derive(Debug, Clone, Default)]
pub struct ActiveGrants {
    /// Those whose record can be read.
    pub readable: Vec<ActiveGrant>,
    /// The others. One may still give access, by the part of it that can be read, so the
    /// owner must see it and be able to end it.
    pub unreadable: Vec<UnreadableGrant>,
}

impl ActiveGrants {
    /// How many there are.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.readable.len() + self.unreadable.len()
    }

    /// The id of every grant that has one that can be read, the readable grants first.
    pub fn ids(&self) -> impl Iterator<Item = &Id> {
        let unreadable = self.unreadable.iter();
        self.readable
            .iter()
            .map(|grant| &grant.grant_id)
            .chain(unreadable.filter_map(|grant| grant.grant_id.as_ref()))
    }
}

/// A grant whose record this version cannot read, because the database is damaged or
/// because it is an old one of a kind no longer known. It holds what can still be told and
/// is needed to end it, each `None` if that is damaged too.
#[derive(Debug, Clone)]
pub struct UnreadableGrant {
    /// Grant id.
    pub grant_id: Option<Id>,
    /// The agent holding it.
    pub agent: Option<AgentName>,
    /// End of validity, Unix seconds.
    pub not_after: Option<i64>,
}

impl UnreadableGrant {
    fn of(row: &PgRow) -> Self {
        Self {
            grant_id: parse(row, "id").ok(),
            agent: parse(row, "agent").ok(),
            not_after: row.try_get("not_after").ok(),
        }
    }
}

fn read_active(row: &PgRow) -> Result<ActiveGrant, RequestError> {
    let not_after = row.try_get("not_after")?;
    if is_unusable(not_after) {
        return Err(RequestError::Corrupt("invalid grant expiry".to_owned()));
    }
    let body: String = row.try_get("body")?;
    let view: String = row.try_get("view")?;
    let view = super::stored_view(&view)?;
    let request: CreateRequest = serde_json::from_str(&body)?;
    let withheld = super::trimmed::withheld(row)?;
    if let GrantAccess::Api(api) = &view.access {
        super::methods::check_told(Some(&request.access), api, withheld.as_ref())?;
    }
    if let GrantAccess::GithubToken(grant) = &view.access {
        super::github_permissions::check_listed(row, grant)?;
    }
    Ok(ActiveGrant {
        grant_id: parse(row, "id")?,
        agent: parse(row, "agent")?,
        fingerprint: parse(row, "fingerprint")?,
        request,
        release: matches!(view.access, GrantAccess::Release(_))
            .then(|| ReleaseProgress::of(row))
            .transpose()?,
        access: view.access,
        withheld,
        not_before: row.try_get("not_before")?,
        not_after,
        auto_approved: row.try_get("auto_approved")?,
        automatic_rule: row
            .try_get::<Option<String>, _>("rule_id")?
            .map(|_| parse(row, "rule_id"))
            .transpose()?,
        unused: None,
    })
}

impl Requests {
    /// Say of each of `grants` that nobody uses for how long, for the Access page.
    pub(crate) async fn add_unused(&self, grants: &mut ActiveGrants) {
        let unused = self.unused_grants().await;
        for grant in &mut grants.readable {
            grant.unused = unused.get(&grant.grant_id).copied();
        }
    }

    /// Which of `grant_ids` are revoked or past their window now.
    ///
    /// # Errors
    /// Storage failures or unreadable stored rows.
    pub(crate) async fn ended_grants(
        &self,
        grant_ids: &[Id],
    ) -> Result<Vec<(Id, GrantEnd)>, RequestError> {
        let ids = serde_json::to_string(&grant_ids.iter().map(Id::as_str).collect::<Vec<_>>())?;
        sqlx::query(ENDED_GRANTS)
            .bind(self.clock.now())
            .bind(ids)
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(|row| {
                let end = if row.try_get::<bool, _>("revoked")? {
                    GrantEnd::Revoked
                } else {
                    GrantEnd::Expired
                };
                Ok((parse(row, "id")?, end))
            })
            .collect()
    }

    /// End a grant now, whatever state the audit log is in: if its entry cannot
    /// be written, the owner is told and this returns [`AuditOutcome::Missing`].
    /// Revoking an already revoked grant changes nothing, and reports the same.
    ///
    /// # Errors
    /// [`RequestError::NotFound`] if no such grant exists; storage failures,
    /// which mean the grant was not revoked.
    pub async fn revoke_grant(
        &self,
        grant_id: &Id,
        by: &str,
    ) -> Result<AuditOutcome, RequestError> {
        let this = self.clone();
        let (grant_id, by) = (grant_id.clone(), by.to_owned());
        detached(&self.background, async move {
            end_access(&this.audit, |log| {
                this.revoke_grant_now(log, &grant_id, &by)
            })
            .await
        })
        .await
    }

    async fn revoke_grant_now(
        &self,
        log: Log,
        grant_id: &Id,
        by: &str,
    ) -> Result<AuditOutcome, RequestError> {
        let now = self.clock.now();
        let mut tx = begin(&self.pool).await?;
        let Some(row) = sqlx::query(
            "UPDATE grants SET revoked_at = $1, revoked_by = $2 WHERE id = $3 AND revoked_at IS NULL \
                         RETURNING request_id",
        )
        .bind(now)
        .bind(by)
        .bind(grant_id.as_str())
        .fetch_optional(&mut *tx)
        .await?
        else {
            let exists = sqlx::query("SELECT 1 FROM grants WHERE id = $1")
                .bind(grant_id.as_str())
                .fetch_optional(&mut *tx)
                .await?;
            // Revoked already, perhaps by another process: its sessions and
            // calls end now rather than at their next check.
            drop(tx);
            exists.ok_or(RequestError::NotFound)?;
            self.sessions.revoke_grant(grant_id);
            self.proxy_calls.revoke_grant(grant_id);
            let entries = StoredEntries::of_revoked_grant(&self.pool, grant_id).await?;
            return Ok(self.settle_entries(&entries).await);
        };
        let request_id = revoke_request_of(&mut tx, &row).await?;
        let revoked = AuditEvent::GrantRevoked {
            grant_id: grant_id.clone(),
            by: by.to_owned(),
        };
        let entries = commit_ending(&log, tx, vec![revoked], now).await?;
        self.sessions.revoke_grant(grant_id);
        self.proxy_calls.revoke_grant(grant_id);
        let outcome = self.settle_entries(&entries).await;
        if let Some(request_id) = &request_id {
            self.bus.publish(request_id);
        }
        if outcome == AuditOutcome::Missing {
            self.tell_owner_unaudited(format!("Revoking grant {grant_id}"));
        }
        Ok(outcome)
    }

    /// Revoke an agent and everything it holds, whatever state the audit log is
    /// in (the owner is told if its entries cannot be written); see
    /// [`revoke_agent`].
    ///
    /// # Errors
    /// [`RequestError::UnknownAgent`] or storage failures.
    pub async fn revoke_agent(&self, name: &AgentName) -> Result<AuditOutcome, RequestError> {
        let this = self.clone();
        let name = name.clone();
        detached(&self.background, async move {
            let AgentRevoked { affected, entries } = end_access(&this.audit, |log| {
                revoke_agent_to(log, &this.pool, &name, this.clock.now())
            })
            .await?;
            this.sessions.revoke_agent(&name);
            this.proxy_calls.revoke_agent(&name);
            let outcome = this.settle_entries(&entries).await;
            for id in &affected {
                this.publish_ended(id);
            }
            if outcome == AuditOutcome::Missing {
                this.tell_owner_unaudited(format!("Revoking agent {name}"));
            }
            Ok(outcome)
        })
        .await
    }

    /// Grants that are neither revoked nor expired, soonest expiry first, for the owner to
    /// see and end. One that cannot be read must not hide the others, so it is listed
    /// apart. Nothing that gives access goes by this list.
    ///
    /// An unusable clock cannot tell which have expired: these are then the grants not
    /// revoked, latest expiry first, so that the live ones come before those that ran
    /// out, and at most 100 of them (`LISTED_BY_WRONG_CLOCK`).
    ///
    /// # Errors
    /// Storage failures.
    pub async fn active_grants(&self) -> Result<ActiveGrants, RequestError> {
        let now = self.clock.now();
        let wrong = is_unusable(now);
        // PostgreSQL treats a NULL limit as unbounded.
        let limit = wrong.then_some(i64::from(LISTED_BY_WRONG_CLOCK));
        let mut rows = sqlx::query(
            "SELECT g.id, g.agent, g.not_before, g.not_after, g.view, r.body, r.fingerprint, d.rule_id, \
                         (r.device_read = 1 OR r.approval_token_hash LIKE 'automatic:%') AS auto_approved, \
                         s.tag_claimed_at, s.manifest_claimed_at, s.publish_claimed_at, t.withheld, \
                         COALESCE(t.permissions, p.permissions) AS approved_permissions \
                         FROM grants g LEFT JOIN requests r ON r.id = g.request_id \
                         LEFT JOIN github_permissions p ON p.request_id = g.request_id \
                         LEFT JOIN trimmed_approvals t ON t.request_id = g.request_id \
                         LEFT JOIN release_steps s ON s.grant_id = g.id \
                         LEFT JOIN automatic_decisions d ON d.grant_id = g.id AND d.reused = 0 \
                         WHERE g.rowid IN (SELECT rowid FROM grants WHERE revoked_at IS NULL AND not_after > $1 \
                                           ORDER BY not_after DESC, id DESC LIMIT $2) \
                         ORDER BY g.not_after, g.id",
        )
        .bind(over_by(now))
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        if wrong {
            rows.reverse();
        }
        let mut grants = ActiveGrants::default();
        for row in &rows {
            match read_active(row) {
                Ok(grant) => grants.readable.push(grant),
                Err(_) => grants.unreadable.push(UnreadableGrant::of(row)),
            }
        }
        Ok(grants)
    }

    /// The usable grants (neither revoked nor expired) of `agent`, soonest
    /// expiry first, each with the goal and session label of its request. A request
    /// that cannot be read leaves both out: it decides no access, and the agent must
    /// still be able to see its grants and end them. A grant that cannot be read is left
    /// out, and the log names it.
    ///
    /// # Errors
    /// Storage failures, or stored grants of which none can be read.
    pub async fn grants_for(&self, agent: &AgentName) -> Result<Vec<ListedGrant>, RequestError> {
        let rows = sqlx::query(
            "SELECT g.id, g.view, r.body, t.withheld \
                         FROM grants g LEFT JOIN requests r ON r.id = g.request_id \
                         LEFT JOIN trimmed_approvals t ON t.request_id = g.request_id \
                         WHERE g.agent = $1 AND g.revoked_at IS NULL AND g.not_after > $2 \
                         ORDER BY g.not_after, g.id",
        )
        .bind(agent.as_str())
        .bind(self.clock.now())
        .fetch_all(&self.pool)
        .await?;
        readable(&rows, "grant", |row| {
            let view: String = row.try_get("view")?;
            let grant = grant_told(row, &view)?;
            let request = row
                .try_get::<String, _>("body")
                .ok()
                .and_then(|body| serde_json::from_str::<CreateRequest>(&body).ok());
            if request.is_none() {
                // Without the parser's error, which can quote the request.
                tracing::warn!(
                    grant = %grant.grant_id,
                    "the stored request of a live grant cannot be read"
                );
            }
            let (goal, session) = request.map_or((None, None), |r| (Some(r.goal), r.session));
            Ok(ListedGrant {
                grant,
                goal,
                session,
            })
        })
    }

    /// Grant `grant_id` of `agent` as approved, whatever its state, and
    /// whether it was revoked. Whether it expired is the caller's check
    /// against `not_after`.
    ///
    /// # Errors
    /// [`RequestError::NotFound`] if the grant does not exist or belongs to
    /// another agent; storage failures or an unreadable stored grant.
    pub async fn agent_grant(
        &self,
        agent: &AgentName,
        grant_id: &Id,
    ) -> Result<(GrantView, bool), RequestError> {
        let row = sqlx::query("SELECT view, revoked_at FROM grants WHERE id = $1 AND agent = $2")
            .bind(grant_id.as_str())
            .bind(agent.as_str())
            .fetch_optional(&self.pool)
            .await?
            .ok_or(RequestError::NotFound)?;
        let view: String = row.try_get("view")?;
        let revoked_at: Option<i64> = row.try_get("revoked_at")?;
        Ok((serde_json::from_str(&view)?, revoked_at.is_some()))
    }

    /// The active (neither revoked nor expired) relay grant for `target`
    /// whose approved request bound `public_key`, if there is one: the relay
    /// admits an agent offering that key for that target. Keys are compared
    /// by key data, so comments do not matter. If several match, the one
    /// lasting longest is returned. A grant that cannot be read admits nobody, and keeps
    /// no other one from doing so.
    ///
    /// # Errors
    /// Storage failures, or no match while a grant for `target` cannot be read.
    pub async fn active_relay_grant(
        &self,
        target: &TargetName,
        public_key: &ssh_key::PublicKey,
    ) -> Result<Option<RelayGrantRecord>, RequestError> {
        let rows = sqlx::query(ACTIVE_RELAY_GRANTS)
            .bind(self.clock.now())
            .bind(target.as_str())
            .fetch_all(&self.pool)
            .await?;
        let mut failed = None;
        for row in &rows {
            match relay_grant_for(row, target, public_key) {
                Ok(None) => {}
                Ok(found) => return Ok(found),
                Err(e) => {
                    failed.get_or_insert(e);
                }
            }
        }
        failed.map_or(Ok(None), Err)
    }

    /// End a grant on behalf of the agent that holds it, as
    /// [`Requests::revoke_grant`] does. Revoking an already revoked grant does
    /// nothing.
    ///
    /// # Errors
    /// [`RequestError::NotFound`] if the grant does not exist or belongs to
    /// another agent; storage failures.
    pub async fn revoke_agent_grant(
        &self,
        agent: &AgentName,
        grant_id: &Id,
    ) -> Result<AuditOutcome, RequestError> {
        sqlx::query("SELECT 1 FROM grants WHERE id = $1 AND agent = $2")
            .bind(grant_id.as_str())
            .bind(agent.as_str())
            .fetch_optional(&self.pool)
            .await?
            .ok_or(RequestError::NotFound)?;
        self.revoke_grant(grant_id, &format!("agent:{agent}")).await
    }
}

/// What `read` makes of `rows`, an agent's own `what`s. One that cannot be read is left
/// out, and the log names it. If none can be read, this is an error: an empty list would
/// tell the agent that it has none.
pub(super) fn readable<T>(
    rows: &[PgRow],
    what: &'static str,
    read: impl Fn(&PgRow) -> Result<T, RequestError>,
) -> Result<Vec<T>, RequestError> {
    let mut entries = Vec::new();
    let mut failed = None;
    for row in rows {
        match read(row) {
            Ok(entry) => entries.push(entry),
            Err(e) => {
                // Without the error, which can quote the record.
                let id = parse::<Id>(row, "id").ok();
                let id = id.as_ref().map(Id::as_str);
                tracing::warn!(what, id, "left out of its agent's list: it cannot be read");
                failed.get_or_insert(e);
            }
        }
    }
    match failed {
        Some(e) if entries.is_empty() => Err(e),
        _ => Ok(entries),
    }
}

/// The relay grant in `row`, of [`ACTIVE_RELAY_GRANTS`] for `target`, if its request
/// bound `public_key`.
fn relay_grant_for(
    row: &PgRow,
    target: &TargetName,
    public_key: &ssh_key::PublicKey,
) -> Result<Option<RelayGrantRecord>, RequestError> {
    let body: String = row.try_get("body")?;
    let request: CreateRequest = serde_json::from_str(&body)?;
    let Access::Ssh {
        public_key: bound, ..
    } = &request.access
    else {
        return Err(RequestError::Corrupt(
            "relay grant for a non-SSH request".to_owned(),
        ));
    };
    let bound = ssh_key::PublicKey::from_openssh(bound)
        .map_err(|e| RequestError::Corrupt(format!("bound public key: {e}")))?;
    if bound.key_data() != public_key.key_data() {
        return Ok(None);
    }
    let view: String = row.try_get("view")?;
    let view = super::stored_view(&view)?;
    let GrantAccess::Relay(grant) = view.access else {
        return Err(RequestError::Corrupt("relay grant changed kind".to_owned()));
    };
    if grant.target != *target {
        return Err(RequestError::Corrupt(
            "relay grant changed target".to_owned(),
        ));
    }
    Ok(Some(RelayGrantRecord {
        grant_id: parse(row, "id")?,
        agent: parse(row, "agent")?,
        target: grant.target,
        user: grant.user,
        destination_digest: grant.digest,
        not_after: row.try_get("not_after")?,
    }))
}

/// The entry for the grant just revoked by `by`, `row`, which was one of `whose`. One
/// whose id is damaged ended like the others, which must not depend on its name.
pub(super) fn revoked_entry(row: &PgRow, by: &str, whose: &str) -> AuditEvent {
    parse(row, "id").map_or_else(
        |_| AuditEvent::Error {
            context: by.to_owned(),
            message: format!("a grant of {whose} was revoked, but its id is damaged"),
        },
        |grant_id| AuditEvent::GrantRevoked {
            grant_id,
            by: by.to_owned(),
        },
    )
}

/// Mark the request of the grant just revoked, `row`, as revoked, and return its id. A
/// damaged one names no request, which must not keep the grant from ending.
pub(super) async fn revoke_request_of(
    conn: &mut PgConnection,
    row: &PgRow,
) -> Result<Option<Id>, sqlx::Error> {
    let Ok(request_id) = parse::<Id>(row, "request_id") else {
        tracing::error!("the request of a revoked grant cannot be told: its id is damaged");
        return Ok(None);
    };
    sqlx::query("UPDATE requests SET status = 'revoked' WHERE id = $1 AND status = 'approved'")
        .bind(request_id.as_str())
        .execute(conn)
        .await?;
    Ok(Some(request_id))
}

/// What revoking an agent ended.
#[derive(Debug, Clone)]
pub struct AgentRevoked {
    /// Every request it ended, so that a running server can wake their long-polls.
    pub affected: Vec<Id>,
    /// Its audit entries, waiting in the database.
    pub entries: StoredEntries,
}

/// Revoke agent `name` at `now` in one transaction: its key stops working,
/// its pending requests end as revoked, or as expired if their time was over,
/// and its active grants are revoked (their requests too).
///
/// This does not touch the audit log: the entries wait in the database, and the
/// caller then writes them with [`write_entries`](crate::requests::write_entries) and reports what it could not.
///
/// When this runs in another process (the `agent revoke` admin command), the
/// server's in-process [`StatusBus`](crate::requests::StatusBus) is not told; its long-polls see
/// `revoked` on their next re-read, within the 30 s wait cap, and its relay
/// ends the agent's sessions at its next grant check (every second).
///
/// # Errors
/// [`RequestError::UnknownAgent`] if no such agent exists; storage failures
/// (nothing changes then).
pub async fn revoke_agent(
    pool: &PgPool,
    name: &AgentName,
    now: i64,
) -> Result<AgentRevoked, RequestError> {
    revoke_agent_to(Log::Waiting, pool, name, now).await
}

/// [`revoke_agent`], with its entries to `log`.
async fn revoke_agent_to(
    log: Log,
    pool: &PgPool,
    name: &AgentName,
    now: i64,
) -> Result<AgentRevoked, RequestError> {
    let mut tx = begin(pool).await?;
    agents::revoke(&mut *tx, name, now)
        .await
        .map_err(|e| match e {
            AgentError::Unknown => RequestError::UnknownAgent(name.clone()),
            AgentError::Db(e) => RequestError::Db(e),
            other => RequestError::Agent(other),
        })?;
    let mut events = vec![AuditEvent::AgentRevoked {
        agent: name.clone(),
    }];
    let mut affected = Vec::new();
    for row in sqlx::query(if keeps_causes(&mut tx).await? {
        "UPDATE requests SET decided_at = $1, \
                    status = CASE WHEN expires_at > $3 THEN 'revoked' ELSE 'expired' END, \
                    ended_by = CASE WHEN expires_at > $3 THEN 'agent revoked' ELSE 'no answer' END \
                 WHERE agent = $2 AND status = 'pending' RETURNING id, status"
    } else {
        "UPDATE requests SET decided_at = $1, \
                    status = CASE WHEN expires_at > $3 THEN 'revoked' ELSE 'expired' END \
                 WHERE agent = $2 AND status = 'pending' RETURNING id, status"
    })
    .bind(now)
    .bind(name.as_str())
    .bind(over_by(now))
    .fetch_all(&mut *tx)
    .await?
    {
        // Nobody waits for a request whose id is damaged.
        let Ok(id) = parse::<Id>(&row, "id") else {
            continue;
        };
        if row.try_get::<&str, _>("status")? == "expired" {
            events.push(AuditEvent::Expired { id: id.clone() });
        }
        affected.push(id);
    }
    let grants = sqlx::query(
        "UPDATE grants SET revoked_at = $1, revoked_by = 'agent revoked' \
                 WHERE agent = $2 AND revoked_at IS NULL AND not_after > $3 \
                 RETURNING id, request_id",
    )
    .bind(now)
    .bind(name.as_str())
    .bind(over_by(now))
    .fetch_all(&mut *tx)
    .await?;
    events.extend(stop_agent(&mut tx, name, now).await?);
    for row in &grants {
        affected.extend(revoke_request_of(&mut tx, row).await?);
        events.push(revoked_entry(row, AGENT_REVOKE, name.as_str()));
    }
    let entries = commit_ending(&log, tx, events, now).await?;
    Ok(AgentRevoked { affected, entries })
}
