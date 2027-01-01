//! Bounded, indexed request history on the owner's listener.

use serde::Deserialize;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row as _};
use url::form_urlencoded::Serializer;
use warden_broker_proto::release::{ReleaseCount, RepoName};
use warden_broker_proto::{Access, AgentName, AppName, CreateRequest, Id, fingerprint};

use super::app_call::asker;
use super::automatic::{
    NO_RULE, OperationScope, approved_calls, approved_count, asks_permission, check_neither,
};
use super::call_outcome::CallOutcome;
use super::ended::Ended;
use super::operation::is_call_of_rule;
use super::passes::Carried;
use super::revocation::{commit_refusal, end_access};
use super::{HistoryEntry, LinkedRule, RequestError, Requests, begin, given_roles, limits, parse};
use crate::audit::Log;
use crate::audit::{AuditEvent, GithubTokenRefused};
use crate::operation::{ended_unsent, is_over};

pub(crate) const OUTCOMES: [(&str, &str); 13] = [
    ("", "Any outcome"),
    ("automatic", "Automatically approved"),
    ("reused", "Reused grant"),
    ("approved", "Approved"),
    ("refused", "Refused by policy"),
    ("pending", "Pending"),
    ("denied", "Denied"),
    ("cancelled", "Cancelled"),
    ("caller_timeout", "Caller timeout"),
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
    /// What approved the request, if no rule did.
    pub approved_by: Option<ApprovedBy>,
    /// The app in which the request was denied, if it was not on warden's own page.
    pub denied_in: Option<AppName>,
    /// The rule that approving a permission asked for ahead saved.
    pub saved_rule: Option<LinkedRule>,
    /// How many releases the owner approved with that rule, if it is for releases and can be read.
    pub saved_releases: Option<ReleaseCount>,
    /// Which calls the owner approved with that rule, if it is for calls and can be read.
    pub saved_calls: Option<Box<OperationScope>>,
    pub grant: Option<Id>,
    pub grant_request: Option<Id>,
    pub refused: Option<String>,
    /// What ended the request while it waited for the owner.
    pub ended: Option<Ended>,
    pub decided_at: Option<i64>,
    pub permissions: Option<String>,
    /// When the grant ends, an approved call that was not sent, or the role of a trusted app.
    pub grant_expires: Option<i64>,
    /// When the grant was revoked, the role of a trusted app, or the approved call. A call
    /// that was perhaps sent never is, whatever stopped it: its outcome is unknown.
    pub revoked_at: Option<i64>,
    /// Also without a time: for the approved call of an app that ended by something that the call's
    /// own record does not have yet, such as the end of a lease that no sweep saw.
    pub revoked_by: Option<String>,
    /// How long the grant was unused, in seconds, if it ended for that.
    pub unused_secs: Option<i64>,
    pub grant_expired: bool,
    /// What the owner left out of this request when approving the rest of it.
    pub withheld: Option<warden_broker_proto::Withheld>,
    /// What became of an approved call of `warden launch`.
    pub call: Option<CallOutcome>,
    /// What it had to do with an answer that outlived the command it was for.
    pub carried: Carried,
}

/// What the owner approved a request with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ApprovedBy {
    Passkey,
    /// An approver device, which may be removed since.
    Device {
        /// What its app calls it.
        label: String,
        /// The app that carried its enrolment, and so its decision.
        app: AppName,
    },
}

impl ApprovedBy {
    /// Of the approved request in `row`, which no rule approved.
    fn read(row: &PgRow) -> Result<Self, RequestError> {
        if row
            .try_get::<Option<String>, _>("approver_device_id")?
            .is_none()
        {
            return Ok(Self::Passkey);
        }
        Ok(Self::Device {
            label: row.try_get("device_label")?,
            app: parse(row, "device_app")?,
        })
    }
}

#[derive(Debug, Clone)]
pub(crate) struct AutomaticDecision {
    pub linked: LinkedRule,
    pub reused: bool,
}

pub(crate) struct Limited {
    pub id: i64,
    pub agent: AgentName,
    pub created_at: i64,
    pub pending: i64,
    pub rate: i64,
}

/// The requests from `$requests` that pass the filters, newest first. `$in_repository` is the
/// condition for the filter by repository.
///
/// `e.ended` says how a call ended that was approved and not sent.
macro_rules! select_history {
    ($requests:expr, $in_repository:expr) => {
        concat!(
            "
                SELECT r.device_read=1 AS device_read, r.left_at IS NOT NULL AS is_left,
                       (SELECT used_by FROM launch_passes WHERE request_id = r.id) AS pass_used_by,
                       (SELECT CASE WHEN revoked_at IS NULL THEN ends_at ELSE 0 END
                        FROM launch_passes WHERE request_id = r.id) AS pass_until,
                       (SELECT request_id FROM launch_passes WHERE used_by = r.id) AS pass_of,
                       r.id, ",
            asker!("r"),
            " AS agent, r.fingerprint, r.body, r.created_at, r.decided_at,
           CASE WHEN f.request_id IS NOT NULL THEN 'refused'
                WHEN g.id IS NOT NULL AND g.revoked_at IS NOT NULL THEN 'revoked'
                ELSE COALESCE(e.ended, r.status) END AS outcome,
           r.ended_by, r.expires_at, r.launcher_app IS NOT NULL AS of_app,
           r.status IN ('approved', 'revoked') AS was_approved, r.approver_device_id,
           (SELECT label FROM approver_devices WHERE id = r.approver_device_id) AS device_label,
           (SELECT app.name FROM approver_devices device JOIN trusted_apps app ON app.id = device.app_id
            WHERE device.id = r.approver_device_id) AS device_app,
           r.denied_app_id, (SELECT name FROM trusted_apps WHERE id = r.denied_app_id) AS denied_in,
           CASE WHEN r.approval_token_hash LIKE 'automatic:%' THEN d.rule_id END AS rule_id,
           d.request_id IS NOT NULL AND d.grant_id IS NULL AND d.operation IS NULL AS gives_neither,
           d.rule_id AS saved_rule, r.status = 'approved' AS is_approved,
           EXISTS (SELECT 1 FROM automatic_rules a JOIN automatic_rule_versions v ON v.rule_id = a.id
                   WHERE a.id = d.rule_id AND v.revision = d.revision) AS has_rule,
           CASE WHEN d.request_id IS NOT NULL AND d.grant_id IS NULL AND d.operation IS NULL THEN
               (SELECT scope FROM automatic_rule_versions
                WHERE rule_id = d.rule_id AND revision = d.revision) END AS saved_scope,
           d.revision, d.reused=1 AS reused, f.reason, g.id AS grant_id, g.request_id AS grant_request,
           COALESCE(g.window_secs, a.ends_at - a.approved_at) AS window_secs,
           COALESCE(g.not_after, CASE WHEN o.phase = 'approved' THEN o.live_until END, a.ends_at) AS not_after,
           COALESCE(g.revoked_at, CASE WHEN o.phase = 'revoked'
               AND o.ended_by NOT IN ('login refused', 'not prepared') THEN o.changed END, a.revoked_at) AS revoked_at,
           COALESCE(g.revoked_by, CASE WHEN o.phase = 'revoked'
               AND o.ended_by NOT IN ('login refused', 'not prepared') THEN o.ended_by
               WHEN o.phase = 'approved' AND r.launcher_app IS NOT NULL AND o.live_until > $6 THEN ",
            ended_unsent!("$6"),
            " END) AS revoked_by, g.unused_secs,
           CASE WHEN json_valid(g.view) THEN json_extract(g.view, '$.access.permissions') END
               AS permissions,
           NOT json_valid(g.view) AS view_damaged, t.withheld,
           o.phase AS call_phase, o.http_status, o.exit_status, e.is_over AS call_over,
           o.ended_by IS NOT DISTINCT FROM 'broker restarted' AS restarted,
           s.steps, s.steps_answered, s.last_step, s.step_status,
           o.ended_by AS call_ended_by, o.login_status, s.step_ended_by, s.step_login_status,
           n.missing, CASE WHEN n.deleted_at IS NULL THEN n.token_until END AS token_until
    FROM ",
            $requests,
            " r
    LEFT JOIN automatic_decisions d ON d.request_id = r.id
    LEFT JOIN grants g ON g.agent = r.agent AND
        g.id = COALESCE(d.grant_id, (SELECT own.id FROM grants own WHERE own.request_id = r.id))
    LEFT JOIN trimmed_approvals t ON t.request_id = r.id AND g.request_id = r.id
    LEFT JOIN github_request_refusals f ON f.request_id = r.id
    LEFT JOIN proxy_operations o ON o.request_id = r.id
    LEFT JOIN tailscale_children n ON n.request_id = r.id
    LEFT JOIN ",
            given_roles!(),
            " a ON a.request_id = r.id
    LEFT JOIN LATERAL (
        SELECT count(*) AS steps, max(c.phase) AS last_step,
               max(c.http_status) AS step_status, count(c.http_status) AS steps_answered,
               max(c.ended_by) AS step_ended_by, max(c.login_status) AS step_login_status
        FROM proxy_operations c WHERE c.parent = o.operation) s ON true
    LEFT JOIN LATERAL (
        SELECT over.is_over,
               CASE WHEN r.ended_by = 'caller timeout' THEN 'caller_timeout'
                    WHEN o.phase = 'revoked' AND o.ended_by NOT IN ('login refused', 'not prepared') THEN 'revoked'
                    WHEN o.phase = 'approved' AND o.live_until <= $6 THEN 'expired'
                    WHEN o.phase = 'approved' AND over.is_over THEN 'revoked' END AS ended
        FROM (SELECT ",
            is_over!("$6"),
            " AS is_over) over) e ON true
    WHERE ($1 IS NULL OR r.agent = $1 OR ($9::text[] IS NOT NULL AND r.agent = ANY($9)))
      AND ",
            $in_repository,
            "
      AND ($3 IS NULL OR d.rule_id = $3)
      AND ($4 IS NULL OR (r.created_at, r.id) <
        ((SELECT created_at FROM requests WHERE id = $4), $4))
      AND CASE $5
        WHEN '' THEN true
        WHEN 'automatic' THEN r.device_read=1 OR (d.rule_id IS NOT NULL AND d.reused=0 AND r.approval_token_hash LIKE 'automatic:%')
        WHEN 'reused' THEN d.reused=1
        WHEN 'expired' THEN r.status = 'expired' OR (g.revoked_at IS NULL AND g.not_after <= $6)
            OR e.ended = 'expired' OR (a.revoked_at IS NULL AND a.ends_at <= $6)
        WHEN 'caller_timeout' THEN 'caller timeout' IN (r.ended_by, o.ended_by)
        WHEN 'approved' THEN r.status IN ('approved', 'revoked') AND (g.id IS NOT NULL OR o.operation IS NOT NULL
            OR (d.request_id IS NOT NULL AND d.grant_id IS NULL AND d.operation IS NULL)
            OR a.request_id IS NOT NULL OR ",
            asks_permission!(),
            ")
        WHEN 'refused' THEN f.request_id IS NOT NULL
        WHEN 'revoked' THEN f.request_id IS NULL
            AND (g.revoked_at IS NOT NULL OR a.revoked_at IS NOT NULL OR COALESCE(e.ended, r.status) = 'revoked')
        ELSE r.status = $5 AND f.request_id IS NULL AND g.revoked_at IS NULL AND e.ended IS NULL END
      AND ($8 IS NULL OR r.id = $8)
    ORDER BY r.created_at DESC, r.id DESC LIMIT $7"
        )
    };
}

/// SQL for the requests that can have an outcome other than an automatic or a plain approval:
/// all but the calls that a rule approved and that were sent and answered. There can be a
/// million of those, among which the others would have to be looked for one by one. Each arm
/// reads through partial indexes that hold none of those calls.
macro_rules! not_plainly_approved {
    () => {
        concat!(
            "(SELECT * FROM requests WHERE ",
            is_call_of_rule!(),
            " IS NOT TRUE
      UNION ALL
      SELECT requests.* FROM proxy_operations o JOIN requests ON requests.id = o.request_id
      WHERE ",
            is_call_of_rule!(),
            " AND (o.stopped OR (o.phase IN ('approved','consumed') AND NOT o.stopped)))"
        )
    };
}

/// SQL for the filter by repository.
macro_rules! in_repository {
    () => {
        "r.id IN (SELECT request_id FROM history_repositories
                  WHERE repository_folded = lower($2 COLLATE \"C\") COLLATE pg_catalog.\"default\")"
    };
}

// After the macros, whose textual scope it needs.
mod app;

/// The statement for `filter`. They differ only in where they look, for speed: a condition that
/// is not needed would keep PostgreSQL from starting with the few requests that can match.
fn history_statement(filter: &Filter, in_repository: bool) -> &'static str {
    const EVERY: &str = select_history!("requests", "$2::text IS NULL");
    const EVERY_IN: &str = select_history!("requests", in_repository!());
    const SOME: &str = select_history!(not_plainly_approved!(), "$2::text IS NULL");
    const SOME_IN: &str = select_history!(not_plainly_approved!(), in_repository!());
    let every = matches!(filter.outcome.as_str(), "" | "automatic" | "approved");
    match (every, in_repository) {
        (true, false) => EVERY,
        (true, true) => EVERY_IN,
        (false, false) => SOME,
        (false, true) => SOME_IN,
    }
}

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

    /// What History says became of the approved call of request `id`. `None` if `id` is not
    /// the request of one.
    ///
    /// # Errors
    /// An unreadable stored row or database failures.
    pub(crate) async fn call_words(&self, id: &Id) -> Result<Option<String>, RequestError> {
        let filter = Filter {
            request: Some(id.clone()),
            ..Filter::default()
        };
        let (rows, now) = self.history_rows(&filter, 1).await?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let entry = read_entry(row, now)?;
        let call = entry.details.call.as_ref();
        Ok(call.and_then(|call| call.words_of(&entry.request.access)))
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

    /// The rows that [`history_statement`] finds, and the time they are to be read at.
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
        // No request is stored for these: they are in `limited_history`.
        if filter.outcome == "limited" {
            return Ok((Vec::new(), now));
        }
        // The rows of an app have its ID, so its name finds those of every app that had it. Without
        // one this is NULL, which leaves the plan as it is for an agent.
        let apps: Option<Vec<String>> = sqlx::query_scalar(
            "SELECT array_agg('launcher:' || id) FROM trusted_apps WHERE name = $1",
        )
        .bind(agent.as_ref().map(AgentName::as_str))
        .fetch_one(&self.pool)
        .await?;
        let rows = sqlx::query(history_statement(filter, repo.is_some()))
            // Planned for these filters each time. PostgreSQL plans a kept statement for any,
            // and such a plan reads everything.
            .persistent(false)
            .bind(agent.as_ref().map(AgentName::as_str))
            .bind(repo.as_ref().map(RepoName::as_str))
            .bind(filter.rule.as_ref().map(Id::as_str))
            .bind(filter.before.as_ref().map(Id::as_str))
            .bind(&filter.outcome)
            .bind(now)
            .bind(i64::from(limit))
            .bind(filter.request.as_ref().map(Id::as_str))
            .bind(apps)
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
        let limits = self.limits.read(&mut tx).await?.requests;
        limits::check_new(&mut tx, &limits, agent, asker, now).await?;
        if let Some(id) = save_refusal(&mut tx, agent, request, slot, reason, now).await? {
            if limits::Place::counts_by_set(place) {
                sqlx::query("UPDATE requests SET counted_by_set = TRUE WHERE id = $1")
                    .bind(id.as_str())
                    .execute(&mut *tx)
                    .await?;
            }
            limits::give_up(&mut tx, agent, place).await?;
            let event = AuditEvent::GithubTokenRefused(GithubTokenRefused {
                agent: agent.clone(),
                grant_id: None,
                request_id: Some(id),
                reason: reason.to_owned(),
            });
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
    let automatic = LinkedRule::of(row)?
        .map(|linked| -> Result<_, RequestError> {
            Ok(AutomaticDecision {
                linked,
                reused: row.try_get("reused")?,
            })
        })
        .transpose()?;
    let request: CreateRequest = serde_json::from_str(row.try_get("body")?)?;
    check_neither(row, &request.access)?;
    let gives_neither: bool = row.try_get("gives_neither")?;
    // A removed rule is kept with its versions, so one that is not there is damage.
    if request.access.asks_ahead()
        && row.try_get("is_approved")?
        && !(gives_neither && row.try_get("has_rule")?)
    {
        return Err(RequestError::Corrupt(NO_RULE.to_owned()));
    }
    let saved_rule = if gives_neither {
        Some(LinkedRule {
            rule: parse(row, "saved_rule")?,
            revision: row.try_get("revision")?,
        })
    } else {
        None
    };
    let (mut saved_releases, mut saved_calls) = (None, None);
    if request.access.asks_ahead()
        && let Some(scope) = row.try_get::<Option<&str>, _>("saved_scope")?
    {
        match &request.access {
            Access::ReleasePermission { .. } => saved_releases = approved_count(scope),
            _ => saved_calls = approved_calls(scope),
        }
    }
    let device_read: bool = row.try_get("device_read")?;
    let by_owner = automatic.is_none() && !device_read && row.try_get("was_approved")?;
    let approved_by = by_owner.then(|| ApprovedBy::read(row)).transpose()?;
    let denied_in = row
        .try_get::<Option<String>, _>("denied_app_id")?
        .map(|_| parse(row, "denied_in"))
        .transpose()?;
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
        request,
        status: row.try_get("outcome")?,
        created_at: row.try_get("created_at")?,
        granted_secs: row.try_get("window_secs")?,
        details: Details {
            device_read,
            automatic,
            approved_by,
            denied_in,
            saved_rule,
            saved_releases,
            saved_calls,
            grant,
            grant_request,
            revoked_at,
            grant_expires,
            refused: row.try_get("reason")?,
            ended: Ended::read(row)?,
            decided_at: row.try_get("decided_at")?,
            permissions: row.try_get("permissions")?,
            revoked_by: row.try_get("revoked_by")?,
            unused_secs: row.try_get("unused_secs")?,
            grant_expired: revoked_at.is_none() && grant_expires.is_some_and(|end| end <= now),
            withheld: super::trimmed::withheld(row)?,
            call: CallOutcome::read(row, now)?,
            carried: Carried::read(row, now)?,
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

#[cfg(test)]
mod tests;
