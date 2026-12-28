//! The end of a GitHub token grant that its agent leaves unused, so that a long grant
//! nobody needs any more does not stay open until its last day.
//!
//! Unused time is counted in seconds that the broker was running (`broker_run_time`),
//! never by the wall clock: neither a stopped broker nor a clock that jumps can make a
//! grant look unused. A token call that the grant covers starts its count again,
//! whatever GitHub then answers.
//!
//! Whatever is unclear starts a count again or leaves time out, so a grant ends later
//! than its limit and never earlier. That keeps no access open that anything else would
//! refuse: each use is still checked by itself, and the grant's own end still holds.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use futures_util::TryStreamExt as _;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row as _};
use warden_broker_proto::github_permissions::PermissionSet;
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{AgentName, GrantAccess, Id};

use super::grants::{access_field, revoke_request_of};
use super::revocation::{StoredEntries, commit_ending, end_access};
use super::{
    ActiveGithubToken, RequestError, Requests, begin, github_permissions_of, parse, stored_view,
};
use crate::audit::Log;
use crate::audit::{AuditEvent, GithubGrantUnusedEnded};

/// Days a GitHub token grant may stay unused, unless the owner set another number.
pub const UNUSED_DAYS: u32 = 14;

/// The most days for a grant that holds a sensitive permission.
const SENSITIVE_DAYS: u32 = 3;

const DAY_SECS: i64 = 86_400;

/// Stored as `revoked_by` for a grant that ended because it was unused.
pub(crate) const UNUSED: &str = "unused";

/// How long after such an end the agent is still told of it, in seconds.
const TOLD_FOR_SECS: i64 = 30 * DAY_SECS;

/// Run time between two checks.
const CHECK_EVERY: Duration = Duration::from_secs(300);

/// The most run time that one step of the sweep counts: a longer one means that the host
/// slept or the process was frozen, and no agent could call then.
const MAX_STEP: Duration = Duration::from_secs(60);

/// The run time that this process has counted and not stored yet.
#[derive(Debug, Default)]
pub(super) struct RunTime {
    unsaved: Duration,
    /// The stored run time as this process last saw it. `None` until it is read.
    seen: Option<i64>,
}

impl RunTime {
    /// Count `step`, and say whether a check is due.
    ///
    /// Time stops adding up while a due check cannot be made, as with a wrong clock or a
    /// database that cannot be written: agents may be unable to use a grant then too.
    fn add(&mut self, step: Duration) -> bool {
        self.unsaved = (self.unsaved + step.min(MAX_STEP)).min(CHECK_EVERY + MAX_STEP);
        self.unsaved >= CHECK_EVERY
    }
}

/// How long a grant may stay unused, in seconds, when the setting is `days`.
fn limit_secs(days: u32, is_sensitive: bool) -> i64 {
    let days = if is_sensitive {
        days.min(SENSITIVE_DAYS)
    } else {
        days
    };
    i64::from(days) * DAY_SECS
}

/// The run time stored in the database, or `None` if it is missing or damaged.
async fn stored_run_time(conn: &mut PgConnection) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar("SELECT secs FROM broker_run_time WHERE id = 1 AND secs >= 0")
        .fetch_optional(conn)
        .await
}

/// Add what `run` counted to the stored run time and return the sum. If the stored time is
/// not what this process last saw, another broker on the same database counted the same
/// hours, so nothing is added. If it is missing or damaged, every count starts again.
async fn advance(tx: &mut crate::requests::WriteTx, run: &RunTime) -> Result<i64, RequestError> {
    let unsaved = i64::try_from(run.unsaved.as_secs())
        .map_err(|_| RequestError::Internal("run time out of range"))?;
    let advanced = match stored_run_time(tx).await? {
        Some(stored) if run.seen == Some(stored) => stored.checked_add(unsaved),
        other => other,
    };
    let secs = advanced.unwrap_or(0);
    if advanced.is_none() {
        tracing::error!(
            "the stored run time is missing or damaged; unused grants are counted from zero again"
        );
        sqlx::query("UPDATE grants SET unused_from = NULL WHERE revoked_at IS NULL")
            .execute(&mut **tx)
            .await?;
    }
    sqlx::query("INSERT INTO broker_run_time (id, secs) VALUES (1, $1) ON CONFLICT (id) DO UPDATE SET secs = EXCLUDED.secs")
        .bind(secs)
        .execute(&mut **tx)
        .await?;
    Ok(secs)
}

/// Start the counts of the live GitHub grants that have none at `secs`, and clear those of
/// grants that no agent could use at `now`: past their end by this clock, which may be
/// wrong, or held by an agent that is not one of `readable` (a JSON array of names).
async fn mark(
    tx: &mut crate::requests::WriteTx,
    readable: &str,
    secs: i64,
    now: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE grants SET unused_from = NULL \
                 WHERE unused_from IS NOT NULL AND revoked_at IS NULL \
                 AND (not_after <= $1 OR agent NOT IN (SELECT value FROM json_each($2)))",
    )
    .bind(now)
    .bind(readable)
    .execute(&mut **tx)
    .await?;
    sqlx::query(concat!(
        "UPDATE grants SET unused_from = $1 WHERE revoked_at IS NULL AND not_after > $2 \
                 AND agent IN (SELECT value FROM json_each($3)) AND ",
        access_field!("view", "kind"),
        " = 'github_token' AND (unused_from IS NULL \
                  OR unused_from NOT BETWEEN 0 AND $1)"
    ))
    .bind(secs)
    .bind(now)
    .bind(readable)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// What the owner is told of a live GitHub grant that nobody has used for a day or more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unused {
    /// Whole days of run time without a use, at least 1.
    pub days: i64,
    /// Seconds of run time left before it ends for that. `None` when no such end is to be
    /// claimed: the grant's own end comes first, or a pending request holds it back.
    pub ends_in: Option<i64>,
}

/// `n` days, as people say it.
fn days_said(n: i64) -> String {
    format!("{n} {}", if n == 1 { "day" } else { "days" })
}

impl Unused {
    /// For how long nobody used it, and when it ends if that goes on, if it will: the
    /// Access page and the ending-soon notice both say this.
    pub(crate) fn said(self) -> String {
        let since = format!("Not used for {}.", days_said(self.days));
        let Some(left) = self.ends_in else {
            return since;
        };
        // Rounded up, so that with the days unused it adds up to the limit.
        let when = if left < DAY_SECS {
            "within a day".to_owned()
        } else {
            format!("in {}", days_said((left + DAY_SECS - 1) / DAY_SECS))
        };
        format!("{since} Ends {when} if it stays unused.")
    }
}

/// Whether the row of `grants` is left alone while its agent has a pending request: the
/// approval page binds the grants it replaces, so ending one then would refuse the
/// approval.
macro_rules! held_back {
    () => {
        "EXISTS (SELECT 1 FROM requests \
                 WHERE requests.agent = grants.agent AND requests.status = 'pending')"
    };
}

/// What a check ended.
struct Ended {
    events: Vec<AuditEvent>,
    requests: Vec<Id>,
}

/// A GitHub grant's unused time and the most it may reach.
struct Due {
    grant_id: Id,
    agent: AgentName,
    unused: i64,
    limit: i64,
}

impl Due {
    /// Read `row`, with `id`, `agent`, `view` and `unused` seconds, when the setting is
    /// `days`. `None` if the grant is of another kind.
    ///
    /// # Errors
    /// Any column that cannot be read.
    fn read(row: &PgRow, days: u32) -> Result<Option<Self>, RequestError> {
        let view: String = row.try_get("view")?;
        let GrantAccess::GithubToken(grant) = stored_view(&view)?.access else {
            return Ok(None);
        };
        let is_sensitive = github_permissions_of(&grant)?.sensitive().next().is_some();
        Ok(Some(Self {
            grant_id: parse(row, "id")?,
            agent: parse(row, "agent")?,
            unused: row.try_get("unused")?,
            limit: limit_secs(days, is_sensitive),
        }))
    }
}

/// End the counted grants whose unused time at `secs` has reached their limit. A grant of
/// an agent with a pending request is left for a later check (see `held_back!`). So is
/// every grant of an agent with a row here that cannot be read; the other agents' grants
/// end all the same.
///
/// # Errors
/// Storage failures.
async fn end_due(
    tx: &mut crate::requests::WriteTx,
    days: u32,
    secs: i64,
    now: i64,
) -> Result<Ended, RequestError> {
    let rows = sqlx::query(concat!(
        "SELECT id, request_id, agent, view, $1 - unused_from AS unused FROM grants \
                 WHERE revoked_at IS NULL AND not_after > $2 AND $1 - unused_from >= $3 AND NOT ",
        held_back!()
    ))
    .bind(secs)
    .bind(now)
    .bind(limit_secs(days, true))
    .fetch_all(&mut **tx)
    .await?;
    let mut all_due = Vec::new();
    let mut skipped = HashSet::new();
    for row in &rows {
        match Due::read(row, days) {
            Ok(Some(due)) if due.unused >= due.limit => all_due.push((due, row)),
            Ok(_) => {}
            Err(e) => {
                let agent = row.try_get::<String, _>("agent").unwrap_or_default();
                tracing::error!(error = %e, %agent, "an unused grant cannot be read; none of its agent's ends");
                skipped.insert(agent);
            }
        }
    }
    let mut ended = Ended {
        events: Vec::new(),
        requests: Vec::new(),
    };
    for (due, row) in all_due {
        if skipped.contains(due.agent.as_str()) {
            continue;
        }
        sqlx::query(
            "UPDATE grants SET revoked_at = $1, revoked_by = $2, unused_secs = $3 WHERE id = $4",
        )
        .bind(now)
        .bind(UNUSED)
        .bind(due.unused)
        .bind(due.grant_id.as_str())
        .execute(&mut **tx)
        .await?;
        ended.requests.extend(revoke_request_of(tx, row).await?);
        ended
            .events
            .push(AuditEvent::GithubGrantUnusedEnded(GithubGrantUnusedEnded {
                grant_id: due.grant_id,
                agent: due.agent,
                unused_secs: due.unused.unsigned_abs(),
                limit_secs: due.limit.unsigned_abs(),
            }));
    }
    Ok(ended)
}

impl Requests {
    /// End a GitHub token grant that its agent leaves unused for `days`, or for 3 days if
    /// that is less and it holds a sensitive permission, instead of [`UNUSED_DAYS`]. With
    /// 0, none ends for that.
    #[must_use]
    pub const fn with_github_unused_days(mut self, days: u32) -> Self {
        self.github_unused_days = days;
        self
    }

    /// The live GitHub grants unused for a day or more, with when each ends for that, from
    /// the stored count and the limits that the check ends them by. It only informs the
    /// owner, so what cannot be read is left out. Nothing while the setting is off or the
    /// clock is unusable, as nothing ends then.
    pub(crate) async fn unused_grants(&self) -> HashMap<Id, Unused> {
        self.read_unused().await.unwrap_or_else(|e| {
            tracing::warn!(error = %e, "could not tell which grants are unused");
            HashMap::new()
        })
    }

    async fn read_unused(&self) -> Result<HashMap<Id, Unused>, RequestError> {
        let days = self.github_unused_days;
        let mut told = HashMap::new();
        let Some(now) = self.clock.usable_now().filter(|_| days > 0) else {
            return Ok(told);
        };
        let rows = sqlx::query(concat!(
            "SELECT grants.id, agent, view, not_after, run.secs - unused_from AS unused, ",
            held_back!(),
            " AS held FROM grants JOIN broker_run_time AS run \
                         ON run.id = 1 \
                         WHERE revoked_at IS NULL AND not_after > $1 AND unused_from IS NOT NULL \
                         AND unused_from BETWEEN 0 AND run.secs AND run.secs - unused_from >= $2"
        ))
        .bind(now)
        .bind(DAY_SECS)
        .fetch_all(&self.pool)
        .await?;
        let mut able = HashMap::new();
        for row in &rows {
            let Ok(Some(due)) = Due::read(row, days) else {
                continue;
            };
            // What the check would start again, as it cannot be used at all.
            if !able.contains_key(&due.agent) {
                let is_able = self.stored_github_grants(&due.agent).await.is_ok();
                able.insert(due.agent.clone(), is_able);
            }
            if able.get(&due.agent) != Some(&true) {
                continue;
            }
            let left = (due.limit - due.unused).max(0);
            let not_after: i64 = row.try_get("not_after")?;
            let is_held: bool = row.try_get("held")?;
            let unused = Unused {
                days: due.unused / DAY_SECS,
                ends_in: (!is_held && not_after.saturating_sub(now) > left).then_some(left),
            };
            told.insert(due.grant_id, unused);
        }
        Ok(told)
    }

    /// Count `step` of run time in `run`, and end the unused grants when that is due. The
    /// sweep calls this at each tick. A failure is logged, and tried again at the next.
    pub(super) async fn sweep_unused(&self, run: &mut RunTime, step: Duration) {
        if self.github_unused_days == 0 {
            return;
        }
        let ended = async {
            if run.seen.is_none() {
                run.seen = stored_run_time(&mut *self.pool.acquire().await?).await?;
            }
            if run.add(step) {
                self.end_unused(run).await
            } else {
                Ok(0)
            }
        };
        match ended.await {
            Ok(0) => {}
            Ok(count) => tracing::info!(count, "ended GitHub token grants nobody used"),
            Err(e) => tracing::error!(error = %e, "checking for unused GitHub grants failed"),
        }
    }

    /// Store what `run` counted and end each GitHub token grant that was unused for its
    /// limit. Returns how many ended. Does nothing, and keeps the time, while the clock is
    /// unusable or a change that gives access is between its entry and its commit.
    ///
    /// # Errors
    /// Storage failures or an unreadable grant: nothing ended.
    async fn end_unused(&self, run: &mut RunTime) -> Result<usize, RequestError> {
        let days = self.github_unused_days;
        let Some(now) = self.clock.usable_now().filter(|_| days > 0) else {
            return Ok(0);
        };
        let Ok(change) = self.recorded_change.try_lock() else {
            return Ok(0);
        };
        let readable = self.agents_able_to_mint(now).await?;
        let counted: &RunTime = run;
        let ended = end_access(&self.audit, |log| {
            self.end_unused_once(log, counted, &readable, now)
        });
        let (secs, requests, count, entries) = ended.await?;
        *run = RunTime {
            unsaved: Duration::ZERO,
            seen: Some(secs),
        };
        drop(change);
        if count > 0 {
            self.settle_entries(&entries).await;
        }
        for id in &requests {
            self.bus.publish(id);
        }
        Ok(count)
    }

    /// Returns the run time stored, the requests whose grants ended, how many entries that
    /// made and which of them wait.
    async fn end_unused_once(
        &self,
        log: Log,
        run: &RunTime,
        readable: &str,
        now: i64,
    ) -> Result<(i64, Vec<Id>, usize, StoredEntries), RequestError> {
        let mut tx = begin(&self.pool).await?;
        let secs = advance(&mut tx, run).await?;
        mark(&mut tx, readable, secs, now).await?;
        let Ended { events, requests } =
            end_due(&mut tx, self.github_unused_days, secs, now).await?;
        let count = events.len();
        let entries = commit_ending(&log, tx, events, now).await?;
        Ok((secs, requests, count, entries))
    }

    /// The agents that hold a live GitHub grant and whose grants can all be read, as a JSON
    /// array. A grant that cannot be read makes every token call of its agent fail, so what
    /// that agent holds is not unused by its choice.
    async fn agents_able_to_mint(&self, now: i64) -> Result<String, RequestError> {
        let rows = sqlx::query(concat!(
            "SELECT DISTINCT agent FROM grants \
                         WHERE revoked_at IS NULL AND not_after > $1 AND ",
            access_field!("view", "kind"),
            " = 'github_token'"
        ))
        .bind(now)
        .fetch_all(&self.pool)
        .await?;
        let mut able = Vec::new();
        for row in &rows {
            // No call can come from an agent whose name is damaged.
            let Ok(agent) = parse::<AgentName>(row, "agent") else {
                continue;
            };
            if self.stored_github_grants(&agent).await.is_ok() {
                able.push(agent.to_string());
            }
            self.moved();
        }
        Ok(serde_json::to_string(&able)?)
    }

    /// Note that `active` is being used, so that its unused time starts again. `false` if
    /// it ended since it was looked up: the caller refuses. At most one write per check,
    /// however often the agent calls.
    ///
    /// # Errors
    /// Storage failures: the caller refuses.
    pub(crate) async fn mark_used(&self, active: &ActiveGithubToken) -> Result<bool, RequestError> {
        if !active.is_counted_unused {
            return Ok(true);
        }
        // Serialize with the sweep's decision and revocation, including the
        // interval after it has selected a due grant but before it writes.
        let mut tx = begin(&self.pool).await?;
        let marked = sqlx::query(
            "UPDATE grants SET unused_from = NULL WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(active.grant_id.as_str())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(marked.rows_affected() > 0)
    }

    /// Whether the last grant to end of those `agent` held for `repository`, and that held
    /// `wanted` if it names permissions, ended in the last 30 days because it was unused.
    /// It only words a refusal, so what cannot be read counts as no.
    pub(crate) async fn last_ended_unused(
        &self,
        agent: &AgentName,
        repository: &RepoName,
        wanted: Option<&PermissionSet>,
    ) -> bool {
        match self.read_last_ended(agent, repository, wanted).await {
            Ok(is_unused) => is_unused,
            Err(e) => {
                tracing::warn!(error = %e, agent = %agent, "could not tell why the agent's last grant ended");
                false
            }
        }
    }

    async fn read_last_ended(
        &self,
        agent: &AgentName,
        repository: &RepoName,
        wanted: Option<&PermissionSet>,
    ) -> Result<bool, RequestError> {
        let now = self.clock.now();
        // An agent can be refused often, and most never had a grant that went unused: this
        // tells without reading any view. What ended before the first that did cannot
        // change the answer.
        let first_unused: Option<i64> = sqlx::query_scalar(
            "SELECT MIN(revoked_at) FROM grants \
                         WHERE agent = $1 AND revoked_by = $2 AND revoked_at <= $3 AND revoked_at > $4",
        )
        .bind(agent.as_str())
        .bind(UNUSED)
        .bind(now)
        .bind(now.saturating_sub(TOLD_FOR_SECS))
        .fetch_one(&self.pool)
        .await?;
        let Some(first_unused) = first_unused else {
            return Ok(false);
        };
        let mut rows = sqlx::query(concat!(
            "SELECT view, revoked_by, COALESCE(revoked_at, not_after) AS ended FROM grants \
                 WHERE agent = $1 AND COALESCE(revoked_at,not_after) BETWEEN $3 AND $2 AND ",
            access_field!("view", "kind"),
            " = 'github_token' ORDER BY ended DESC, rowid DESC"
        ))
        .bind(agent.as_str())
        .bind(now)
        .bind(first_unused)
        .fetch(&self.pool);
        while let Some(row) = rows.try_next().await? {
            let view: String = row.try_get("view")?;
            let GrantAccess::GithubToken(grant) = stored_view(&view)?.access else {
                continue;
            };
            let held = github_permissions_of(&grant)?;
            if grant.scheduled.is_none()
                && grant.repositories.covering(repository).is_some()
                && wanted.is_none_or(|set| held.covers_all(set))
            {
                let by: Option<String> = row.try_get("revoked_by")?;
                return Ok(by.as_deref() == Some(UNUSED));
            }
        }
        Ok(false)
    }

    /// Make the check that `elapsed` more run time would bring, so that a test passes days
    /// without waiting. Returns how many grants ended. Only the `testkit` feature builds
    /// it.
    ///
    /// # Errors
    /// As the check itself.
    #[cfg(feature = "testkit")]
    pub async fn end_unused_after(&self, elapsed: Duration) -> Result<usize, RequestError> {
        let mut run = RunTime {
            unsaved: elapsed,
            seen: stored_run_time(&mut *self.pool.acquire().await?).await?,
        };
        self.end_unused(&mut run).await
    }
}

#[cfg(test)]
#[cfg(feature = "testkit")]
mod tests;
