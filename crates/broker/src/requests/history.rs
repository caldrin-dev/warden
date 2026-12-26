//! Bounded, indexed request history on the owner's listener.

use serde::Deserialize;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row as _};
use url::form_urlencoded::Serializer;
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{AgentName, CreateRequest, Id, fingerprint};

use super::revocation::{commit_refusal, end_access};
use super::{HistoryEntry, RequestError, Requests, begin, limits, parse};
use crate::audit::AuditEvent;
use crate::audit::Log;
use crate::operation::is_over;

pub(crate) const OUTCOMES: [(&str, &str); 12] = [
    ("", "Any outcome"),
    ("automatic", "Automatically approved"),
    ("reused", "Reused grant"),
    ("approved", "Approved"),
    ("refused", "Refused by policy"),
    ("pending", "Pending"),
    ("denied", "Denied by owner"),
    ("cancelled", "Cancelled"),
    ("expired", "Expired"),
    ("revoked", "Revoked"),
    ("error", "Failed"),
    ("limited", "Rate limited"),
];

#[derive(Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Filter {
    pub agent: String,
    pub repository: String,
    pub outcome: String,
    pub rule: Option<Id>,
    pub request: Option<Id>,
    pub before: Option<Id>,
    pub before_limit: Option<i64>,
}

impl Filter {
    pub(crate) fn older(&self, before: Option<&Id>, before_limit: Option<i64>) -> String {
        let mut query = Serializer::new(String::from("/history?"));
        query
            .append_pair("agent", &self.agent)
            .append_pair("repository", &self.repository)
            .append_pair("outcome", &self.outcome);
        if let Some(rule) = &self.rule {
            query.append_pair("rule", rule.as_str());
        }
        if let Some(request) = &self.request {
            query.append_pair("request", request.as_str());
        }
        if let Some(id) = before {
            query.append_pair("before", id.as_str());
        }
        if let Some(id) = before_limit {
            query.append_pair("before_limit", &id.to_string());
        }
        query.finish()
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Details {
    pub device_read: bool,
    pub automatic: Option<AutomaticDecision>,
    pub grant: Option<Id>,
    pub grant_request: Option<Id>,
    pub refused: Option<String>,
    /// Why the broker cancelled the request, if it did.
    pub cancelled: Option<String>,
    pub decided_at: Option<i64>,
    pub permissions: Option<String>,
    /// When the grant ends, or an approved call that was not sent.
    pub grant_expires: Option<i64>,
    /// When the grant was revoked, or the approved call. One that was perhaps sent never is,
    /// whatever stopped it: its outcome is unknown.
    pub revoked_at: Option<i64>,
    pub revoked_by: Option<String>,
    /// How long the grant was unused, in seconds, if it ended for that.
    pub unused_secs: Option<i64>,
    pub grant_expired: bool,
    /// What the owner left out of this request when approving the rest of it.
    pub withheld: Option<warden_broker_proto::Withheld>,
    /// What became of an approved call of `warden launch`.
    pub call: Option<CallOutcome>,
}

/// What became of an approved call.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CallOutcome {
    pub sent: Sent,
    /// Whether nothing more can happen to it.
    pub over: bool,
    /// The registration of a deployment. The call itself is the plan before it.
    pub registration: Sent,
    /// The reads that a deployment sent after its registration.
    pub reads: i64,
}

/// How far one call to the provider went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sent {
    No,
    /// Its approval was used, which comes just before the call is sent. No answer is on
    /// record, so it may or may not have been sent and have taken effect.
    Unanswered,
    Answered,
}

impl Sent {
    fn of(phase: &str) -> Result<Self, RequestError> {
        match phase {
            "approved" | "revoked" => Ok(Self::No),
            "consumed" => Ok(Self::Unanswered),
            "completed" => Ok(Self::Answered),
            _ => Err(RequestError::Internal("unknown phase of a call")),
        }
    }
}

impl CallOutcome {
    /// Read from a row of [`SELECT_HISTORY`]. `None` if no call was approved.
    fn read(row: &PgRow) -> Result<Option<Self>, RequestError> {
        let Some(phase) = row.try_get::<Option<&str>, _>("call_phase")? else {
            return Ok(None);
        };
        // The first step of a deployment is its registration, and the ledger takes another
        // only once that one was answered.
        let steps: i64 = row.try_get("steps")?;
        let registration = match row.try_get::<Option<&str>, _>("last_step")? {
            None => Sent::No,
            Some(phase) if steps == 1 => Sent::of(phase)?,
            Some(_) => Sent::Answered,
        };
        let steps_sent: i64 = row.try_get("steps_sent")?;
        // A deployment that was revoked after its plan was answered keeps that.
        let sent = if row.try_get("answered")? {
            Sent::Answered
        } else {
            Sent::of(phase)?
        };
        Ok(Some(Self {
            sent,
            over: row.try_get("call_over")?,
            registration,
            reads: (steps_sent - 1).max(0),
        }))
    }
}

#[derive(Debug, Clone)]
pub(crate) struct AutomaticDecision {
    pub rule: Id,
    pub revision: i64,
    pub reused: bool,
}

pub(crate) struct Limited {
    pub id: i64,
    pub agent: AgentName,
    pub created_at: i64,
    pub pending: i64,
    pub rate: i64,
}

// `e.ended` says how a call ended that was approved and not sent.
const SELECT_HISTORY: &str = concat!(
    "
    SELECT r.device_read=1 AS device_read, r.id, r.agent, r.fingerprint, r.body, r.created_at, r.decided_at,
           CASE WHEN f.request_id IS NOT NULL THEN 'refused'
                WHEN g.id IS NOT NULL AND g.revoked_at IS NOT NULL THEN 'revoked'
                ELSE COALESCE(e.ended, r.status) END AS outcome,
           CASE WHEN r.status = 'cancelled' THEN r.error END AS cancelled,
           CASE WHEN r.approval_token_hash LIKE 'automatic:%' THEN d.rule_id END AS rule_id,
           d.revision, d.reused=1 AS reused, f.reason, g.id AS grant_id, g.request_id AS grant_request, g.window_secs,
           COALESCE(g.not_after, CASE WHEN o.phase = 'approved' THEN o.live_until END) AS not_after,
           COALESCE(g.revoked_at, CASE WHEN o.phase = 'revoked' THEN o.changed END) AS revoked_at,
           COALESCE(g.revoked_by, CASE WHEN o.phase = 'revoked' THEN o.ended_by END) AS revoked_by, g.unused_secs,
           CASE WHEN json_valid(g.view) THEN json_extract(g.view, '$.access.permissions') END
               AS permissions,
           NOT json_valid(g.view) AS view_damaged, t.withheld,
           o.phase AS call_phase, o.answered, s.steps, s.steps_sent, s.last_step, e.is_over AS call_over
    FROM requests r
    LEFT JOIN automatic_decisions d ON d.request_id = r.id
    LEFT JOIN grants g ON g.agent = r.agent AND
        (g.id = d.grant_id OR (d.grant_id IS NULL AND g.request_id = r.id))
    LEFT JOIN trimmed_approvals t ON t.request_id = r.id AND g.request_id = r.id
    LEFT JOIN github_request_refusals f ON f.request_id = r.id
    LEFT JOIN proxy_operations o ON o.request_id = r.id
    LEFT JOIN LATERAL (
        SELECT count(*) AS steps, max(c.phase) AS last_step,
               count(*) FILTER (WHERE c.phase IN ('consumed', 'completed')) AS steps_sent
        FROM proxy_operations c WHERE c.parent = o.operation) s ON true
    LEFT JOIN LATERAL (
        SELECT over.is_over,
               CASE WHEN o.phase = 'revoked' THEN 'revoked'
                    WHEN o.phase = 'approved' AND o.live_until <= $6 THEN 'expired'
                    WHEN o.phase = 'approved' AND over.is_over THEN 'revoked' END AS ended
        FROM (SELECT ",
    is_over!("$6"),
    " AS is_over) over) e ON true
    WHERE ($1 IS NULL OR r.agent = $1)
      AND ($2 IS NULL OR r.id IN (SELECT request_id FROM history_repositories WHERE repository_folded = lower($2 COLLATE \"C\")))
      AND ($3 IS NULL OR d.rule_id = $3)
      AND ($4 IS NULL OR (r.created_at, r.id) <
        ((SELECT created_at FROM requests WHERE id = $4), $4))
      AND CASE $5
        WHEN '' THEN true
        WHEN 'automatic' THEN r.device_read=1 OR (d.rule_id IS NOT NULL AND d.reused=0 AND r.approval_token_hash LIKE 'automatic:%')
        WHEN 'reused' THEN d.reused=1
        WHEN 'expired' THEN r.status = 'expired' OR (g.revoked_at IS NULL AND g.not_after <= $6)
            OR e.ended = 'expired'
        WHEN 'approved' THEN r.status IN ('approved', 'revoked') AND (g.id IS NOT NULL OR o.operation IS NOT NULL)
        ELSE (CASE WHEN f.request_id IS NOT NULL THEN 'refused'
                   WHEN g.id IS NOT NULL AND g.revoked_at IS NOT NULL THEN 'revoked'
                   ELSE COALESCE(e.ended, r.status) END) = $5 END
      AND ($8 IS NULL OR r.id = $8)
    ORDER BY r.created_at DESC, r.id DESC LIMIT $7"
);

/// A stored request as History shows it: its entry, or for one that cannot be read back,
/// its id if that can be told.
pub(crate) type Listed = Result<HistoryEntry, Option<Id>>;

/// A limited request as History shows it, or the number of one that cannot be read back.
pub(crate) type ListedLimited = Result<Limited, i64>;

impl Requests {
    /// Most recent stored requests, newest first.
    /// # Errors
    /// Unreadable stored rows or database failures.
    pub async fn history(&self, limit: u32) -> Result<Vec<HistoryEntry>, RequestError> {
        let (rows, now) = self.history_rows(&Filter::default(), limit).await?;
        rows.iter().map(|row| read_entry(row, now)).collect()
    }

    /// As [`Requests::history`], filtered. A row that cannot be read back takes its
    /// place in the list and does not hide the others.
    pub(crate) async fn filtered_history(
        &self,
        filter: &Filter,
        limit: u32,
    ) -> Result<Vec<Listed>, RequestError> {
        let (rows, now) = self.history_rows(filter, limit).await?;
        Ok(rows
            .iter()
            .map(|row| {
                read_entry(row, now).map_err(|_| {
                    // The error can quote what is stored, so only the id is logged.
                    let id = parse::<Id>(row, "id").ok();
                    let named = id.as_ref().map_or("unknown", Id::as_str);
                    tracing::error!(request = named, "a history entry cannot be read back");
                    id
                })
            })
            .collect())
    }

    /// The rows of [`SELECT_HISTORY`], and the time they are to be read at.
    async fn history_rows(
        &self,
        filter: &Filter,
        limit: u32,
    ) -> Result<(Vec<PgRow>, i64), RequestError> {
        // Its time stays in the database, which compares it as it sorts it: a damaged one
        // has its place in the list too.
        if let Some(id) = &filter.before {
            sqlx::query("SELECT 1 FROM requests WHERE id = $1")
                .bind(id.as_str())
                .fetch_optional(&self.pool)
                .await?
                .ok_or(RequestError::NotFound)?;
        }
        let agent = parse_filter::<AgentName>(&filter.agent)?;
        let repo = parse_filter::<RepoName>(&filter.repository)?;
        if !OUTCOMES.iter().any(|(value, _)| *value == filter.outcome) {
            return Err(RequestError::Rejected("unknown history outcome".to_owned()));
        }
        // An unusable clock cannot say that a grant has expired.
        let now = super::over_by(self.clock.now());
        let rows = sqlx::query(SELECT_HISTORY)
            .bind(agent.as_ref().map(AgentName::as_str))
            .bind(repo.as_ref().map(RepoName::as_str))
            .bind(filter.rule.as_ref().map(Id::as_str))
            .bind(filter.before.as_ref().map(Id::as_str))
            .bind(&filter.outcome)
            .bind(now)
            .bind(i64::from(limit))
            .bind(filter.request.as_ref().map(Id::as_str))
            .fetch_all(&self.pool)
            .await?;
        Ok((rows, now))
    }

    /// The times an agent went over its limits, latest first. As in
    /// [`Requests::filtered_history`], one that cannot be read back keeps its place.
    pub(crate) async fn limited_history(
        &self,
        filter: &Filter,
        limit: u32,
    ) -> Result<Vec<ListedLimited>, RequestError> {
        let agent = parse_filter::<AgentName>(&filter.agent)?;
        sqlx::query(
            "SELECT id, agent, created_at, pending, rate FROM request_limit_history
                         WHERE ($1 IS NULL OR agent = $1)
                           AND ($2 IS NULL OR (created_at, id) <
                             ((SELECT created_at FROM request_limit_history WHERE id = $2), $2))
                         ORDER BY created_at DESC, id DESC LIMIT $3",
        )
        .bind(agent.as_ref().map(AgentName::as_str))
        .bind(filter.before_limit)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(|row| {
            // The table's own row number, which is a number whatever else is damaged.
            let id: i64 = row.try_get("id")?;
            Ok(read_limited(row, id).map_err(|_| {
                tracing::error!(entry = id, "a limited request cannot be read back");
                id
            }))
        })
        .collect()
    }

    pub(super) async fn remember_github_refusal(
        &self,
        agent: &AgentName,
        request: &CreateRequest,
        slot: &str,
        place: Option<limits::Place>,
        reason: &str,
    ) -> Result<(), RequestError> {
        end_access(&self.audit, |log| {
            self.remember_refusal_once(log, agent, request, slot, place, reason)
        })
        .await
    }

    async fn remember_refusal_once(
        &self,
        log: Log,
        agent: &AgentName,
        request: &CreateRequest,
        slot: &str,
        place: Option<limits::Place>,
        reason: &str,
    ) -> Result<(), RequestError> {
        let mut tx = begin(&self.pool).await?;
        let now = self.clock.now();
        let asker = limits::Asker::Agent(place);
        limits::check_new(&mut tx, &self.limits, agent, asker, now).await?;
        if let Some(id) = save_refusal(&mut tx, agent, request, slot, reason, now).await? {
            limits::give_up(&mut tx, agent, place).await?;
            let event = AuditEvent::GithubTokenRefused {
                agent: agent.clone(),
                grant_id: None,
                request_id: Some(id),
                reason: reason.to_owned(),
            };
            let entries = commit_refusal(&log, tx, event, now).await?;
            self.settle_entries(&entries).await;
        }
        Ok(())
    }
}

fn parse_filter<T>(raw: &str) -> Result<Option<T>, RequestError>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    if raw.trim().is_empty() {
        Ok(None)
    } else {
        raw.trim()
            .parse()
            .map(Some)
            .map_err(|e: T::Err| RequestError::Rejected(e.to_string()))
    }
}

fn read_limited(row: &PgRow, id: i64) -> Result<Limited, RequestError> {
    let rate: i64 = row.try_get("rate")?;
    let pending: i64 = row.try_get("pending")?;
    if rate < 0 || pending < 0 {
        return Err(RequestError::Internal("negative request count"));
    }
    Ok(Limited {
        id,
        agent: parse(row, "agent")?,
        created_at: row.try_get("created_at")?,
        pending,
        rate,
    })
}

fn read_entry(row: &PgRow, now: i64) -> Result<HistoryEntry, RequestError> {
    // What a damaged view granted cannot be told, so nor can the entry.
    if row.try_get::<Option<bool>, _>("view_damaged")? == Some(true) {
        return Err(RequestError::Corrupt("a grant view is not JSON".to_owned()));
    }
    let automatic = row
        .try_get::<Option<String>, _>("rule_id")?
        .map(|_| -> Result<_, RequestError> {
            Ok(AutomaticDecision {
                rule: parse(row, "rule_id")?,
                revision: row.try_get("revision")?,
                reused: row.try_get("reused")?,
            })
        })
        .transpose()?;
    let body: String = row.try_get("body")?;
    let grant_expires: Option<i64> = row.try_get("not_after")?;
    let revoked_at: Option<i64> = row.try_get("revoked_at")?;
    let grant = row
        .try_get::<Option<String>, _>("grant_id")?
        .map(|_| parse(row, "grant_id"))
        .transpose()?;
    let grant_request = row
        .try_get::<Option<String>, _>("grant_request")?
        .map(|_| parse(row, "grant_request"))
        .transpose()?;
    Ok(HistoryEntry {
        id: parse(row, "id")?,
        agent: parse(row, "agent")?,
        fingerprint: parse(row, "fingerprint")?,
        request: serde_json::from_str(&body)?,
        status: row.try_get("outcome")?,
        created_at: row.try_get("created_at")?,
        granted_secs: row.try_get("window_secs")?,
        details: Details {
            device_read: row.try_get("device_read")?,
            automatic,
            grant,
            grant_request,
            revoked_at,
            grant_expires,
            refused: row.try_get("reason")?,
            cancelled: row.try_get("cancelled")?,
            decided_at: row.try_get("decided_at")?,
            permissions: row.try_get("permissions")?,
            revoked_by: row.try_get("revoked_by")?,
            unused_secs: row.try_get("unused_secs")?,
            grant_expired: revoked_at.is_none() && grant_expires.is_some_and(|end| end <= now),
            withheld: super::trimmed::withheld(row)?,
            call: CallOutcome::read(row)?,
        },
    })
}

async fn save_refusal(
    conn: &mut PgConnection,
    agent: &AgentName,
    request: &CreateRequest,
    slot: &str,
    reason: &str,
    now: i64,
) -> Result<Option<Id>, RequestError> {
    let id = Id::random();
    let mut safe = request.clone();
    safe.link = None;
    let fp = fingerprint(agent, request);
    let stored = sqlx::query(
        "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, approval_token_hash,
                                       status, created_at, expires_at, decided_at)
                 SELECT $1, $2, $3, $4, $5, $6, 'error', $7, $8, $9
                 WHERE EXISTS (SELECT 1 FROM agents WHERE name = $10 AND revoked_at IS NULL)",
    )
    .bind(id.as_str())
    .bind(agent.as_str())
    .bind(fp.as_str())
    .bind(slot)
    .bind(serde_json::to_string(&safe)?)
    .bind(format!("refused:{}", id.as_str()))
    .bind(now)
    .bind(now)
    .bind(now)
    .bind(agent.as_str())
    .execute(&mut *conn)
    .await?;
    if stored.rows_affected() == 0 {
        return Ok(None);
    }
    sqlx::query("INSERT INTO github_request_refusals (request_id, reason) VALUES ($1, $2)")
        .bind(id.as_str())
        .bind(reason)
        .execute(&mut *conn)
        .await?;
    Ok(Some(id))
}
