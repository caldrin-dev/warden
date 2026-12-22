//! Per-agent limits on requests: how many may be pending at once and how many
//! new ones may be made in a sliding window, so that an enrolled agent cannot
//! flood the owner with notifications, grow the database or make the broker read
//! its secret backend, which everyone shares, without bound.
//!
//! One rule: a request that the broker cannot answer from its database takes a
//! place in the agent's window before the backend is read ([`Place`]), and
//! keeps it whatever comes of it. Storing the request puts its row in `requests`
//! in the place's stead, so it counts once; one refused by the policy, or that finds
//! the backend down, leaves the place behind. Cancelling and asking again therefore
//! gains nothing. Counts are per agent: an agent can only ever use up its own
//! allowance.
//!
//! A mint is a GitHub token call that checks an automatic approval by itself, with no
//! request made. Mints have an allowance of their own, of the same size, so that those
//! that fail do not stop the agent's requests, nor the other way round. A mint keeps its
//! place even when it is stored, and its row in `requests` counts for neither.
//!
//! The counts are read from the database in the transaction that would take the
//! place or insert the request, so concurrent creates cannot slip past them, a
//! restart does not reset them and a database that cannot be read refuses the
//! request. A request the owner makes for an agent, as in a renewal, is held only to
//! the agent's stored requests that the policy did not refuse.
//!
//! A refused request stores nothing and does not ring. The first refusal is
//! audited and the rest are counted and written at most once a minute, so
//! that refused requests, which an agent can send as fast as it likes, cannot
//! fill the audit log instead; and the owner gets one notice an hour per agent
//! at most. This bookkeeping is in memory: a restart can at worst cost one more
//! entry and one more notice. A failure to record a refusal never lets the
//! request through.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use sqlx::{Row as _, SqliteConnection};
use url::Url;
use warden_broker_proto::AgentName;

use super::{PENDING_TTL_SECS, RequestError, Requests};
use crate::audit::{AuditEvent, bounded_text};
use crate::notify::Doorbell;

/// Longest between audit entries for an agent still being refused, in seconds.
const AUDIT_EVERY_SECS: i64 = 60;

/// Least time between notices to the owner about one agent, in seconds.
const NOTICE_EVERY_SECS: i64 = 3600;

/// The requests of an agent (`?1`) still pending at `?3`, newest first, from
/// `?2` on (the oldest a pending request can be); `?4` skips to the one that
/// is at the limit, which is found through the index without counting.
const PENDING_AT_LIMIT: &str = "\
    SELECT expires_at FROM requests \
    WHERE agent = ?1 AND created_at > ?2 AND status = 'pending' AND expires_at > ?3 \
    ORDER BY created_at DESC LIMIT 1 OFFSET ?4";

/// The requests of an agent (`?1`) made after `?2` and up to now (`?4`), newest first;
/// `?3` skips to the one that is at the limit, which is found through the indexes
/// without counting. If `?5`, those that the policy refused count too, stored or only
/// holding a place, but not the place in row `?6`. A row dated after now (the clock was
/// set back) does not count: it would hold the limit until the clock caught up, however
/// far that is, and the window must stay the longest this limit can last.
///
/// The slots of stored mints begin as [`Checked`](super::create::Checked) makes them.
/// Places are in `automatic_checks`, which first held only the checks of automatic
/// approvals. A mint's is told apart by its time, stored as a negative number: a broker
/// before this one takes that for a check long past, and deletes it.
const NEW_AT_LIMIT: &str = "\
    SELECT created_at AS at FROM requests \
    WHERE agent = ?1 AND created_at > ?2 AND created_at <= ?4 \
    AND substr(dedupe_key, length(?1) + 1, 14) IS NOT '|installation|' \
    AND substr(dedupe_key, length(?1) + 1, 11) IS NOT '|scheduled|' \
    AND (?5 OR NOT EXISTS \
        (SELECT 1 FROM github_request_refusals f WHERE f.request_id = requests.id)) \
    UNION ALL \
    SELECT started_at AS at FROM automatic_checks \
    WHERE ?5 AND agent = ?1 AND started_at > ?2 AND started_at <= ?4 AND rowid IS NOT ?6 \
    ORDER BY at DESC LIMIT 1 OFFSET ?3";

/// As [`NEW_AT_LIMIT`], for the mints of agent `?1`.
const MINTS_AT_LIMIT: &str = "\
    SELECT -started_at AS at FROM automatic_checks \
    WHERE agent = ?1 AND started_at < -?2 AND started_at >= -?4 \
    ORDER BY started_at LIMIT 1 OFFSET ?3";

/// A place in one of an agent's allowances.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Place {
    /// Held by a request until it is stored.
    Request {
        /// Its row.
        row: i64,
        /// When it was taken.
        taken_at: i64,
    },
    /// Held by a mint, for good.
    Mint,
}

/// What a place is taken for.
#[derive(Debug, Clone, Copy)]
enum Allowance {
    Requests,
    Mints,
}

/// Who makes the request that is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Asker {
    /// The agent, with the place this request already holds, if any.
    Agent(Option<Place>),
    /// The owner, for the agent. What the policy refused the agent does not count: it is
    /// no reason to refuse what the owner does.
    Owner,
}

/// How many requests each agent may make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestLimits {
    /// Requests of one agent that may be pending at once.
    pub max_pending: u32,
    /// Requests one agent may make per window.
    pub max_new: u32,
    /// Length of the sliding window, in seconds. It is also the longest the
    /// limit on new requests can hold back a request.
    pub window_secs: u32,
}

impl Default for RequestLimits {
    fn default() -> Self {
        Self {
            max_pending: 5,
            max_new: 10,
            window_secs: 600,
        }
    }
}

/// Why a new request of an agent was refused, as the agent is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LimitRefusal {
    /// Too many of its requests are pending.
    #[error(
        "too many pending requests: at most {max} per agent. Cancel one or wait for the owner; a slot frees within {retry_after_secs} s"
    )]
    Pending {
        /// The limit.
        max: u32,
        /// When a slot frees at the latest, in seconds.
        retry_after_secs: u32,
    },
    /// It made too many new requests, however they ended.
    #[error(
        "too many new requests: at most {max} every {window_secs} s, cancelled, refused and failed ones included. Try again in {retry_after_secs} s"
    )]
    Rate {
        /// The limit.
        max: u32,
        /// Length of the window, in seconds.
        window_secs: u32,
        /// When a new request will be accepted, in seconds.
        retry_after_secs: u32,
    },
    /// Too many of its token calls checked an automatic approval, however they ended.
    #[error(
        "too many GitHub token calls under an automatic approval: at most {max} every {window_secs} s, refused and failed ones included. Try again in {retry_after_secs} s"
    )]
    Mints {
        /// The limit.
        max: u32,
        /// Length of the window, in seconds.
        window_secs: u32,
        /// When another will be accepted, in seconds.
        retry_after_secs: u32,
    },
    /// Too many of its token calls that the device cache may answer.
    #[error(
        "too many GitHub token calls: at most {max} every {period_secs} s for all of this agent's sessions. Try again in {retry_after_secs} s"
    )]
    TokenCalls {
        /// The limit.
        max: u32,
        /// Length of the period, in seconds.
        period_secs: u32,
        /// When another will be accepted, in seconds.
        retry_after_secs: u32,
    },
}

impl LimitRefusal {
    /// How long to wait before trying again, in seconds.
    #[must_use]
    pub const fn retry_after_secs(self) -> u32 {
        match self {
            Self::Pending {
                retry_after_secs, ..
            }
            | Self::Rate {
                retry_after_secs, ..
            }
            | Self::Mints {
                retry_after_secs, ..
            }
            | Self::TokenCalls {
                retry_after_secs, ..
            } => retry_after_secs,
        }
    }
}

/// Seconds from `now` to `at`, at least 1 and at most `longest`.
fn wait_until(at: i64, now: i64, longest: u32) -> u32 {
    u32::try_from(at.saturating_sub(now))
        .unwrap_or(if at < now { 1 } else { longest })
        .clamp(1, longest)
}

/// Refuse a new request of `agent` if it is over `limits`. A request that takes
/// the dedupe path (the agent's pending request in the slot `dedupe_key`) is
/// not new: it stores nothing and rings nobody, so it is always let through. So is a
/// mint, which had to take its place to get here.
///
/// # Errors
/// [`RequestError::Limited`], or storage failures, which also refuse it.
pub(super) async fn check(
    conn: &mut SqliteConnection,
    limits: &RequestLimits,
    agent: &AgentName,
    asker: Asker,
    dedupe_key: &str,
    now: i64,
) -> Result<(), RequestError> {
    if asker == Asker::Agent(Some(Place::Mint)) {
        return Ok(());
    }
    let duplicate = sqlx::query(
        "SELECT 1 FROM requests WHERE dedupe_key = ? AND status = 'pending' AND expires_at > ?",
    )
    .bind(dedupe_key)
    .bind(now)
    .fetch_optional(&mut *conn)
    .await?;
    if duplicate.is_some() {
        return Ok(());
    }
    check_pending(conn, limits, agent, now).await?;
    check_new(conn, limits, agent, asker, now).await
}

async fn check_pending(
    conn: &mut SqliteConnection,
    limits: &RequestLimits,
    agent: &AgentName,
    now: i64,
) -> Result<(), RequestError> {
    let pending = sqlx::query(PENDING_AT_LIMIT)
        .bind(agent.as_str())
        .bind(now - PENDING_TTL_SECS)
        .bind(now)
        .bind(i64::from(limits.max_pending) - 1)
        .fetch_optional(&mut *conn)
        .await?;
    if let Some(row) = pending {
        let expires_at: i64 = row.try_get("expires_at")?;
        // Not capped at the pending time: a pending request dated ahead of a
        // clock set back really is pending until then, and the agent is told
        // so. It can cancel one to free a slot at once.
        return Err(RequestError::Limited(LimitRefusal::Pending {
            max: limits.max_pending,
            retry_after_secs: wait_until(expires_at, now, u32::MAX),
        }));
    }
    Ok(())
}

pub(super) async fn check_new(
    conn: &mut SqliteConnection,
    limits: &RequestLimits,
    agent: &AgentName,
    asker: Asker,
    now: i64,
) -> Result<(), RequestError> {
    let window = i64::from(limits.window_secs);
    let (refused, own) = match asker {
        Asker::Agent(Some(Place::Request { row, .. })) => (true, Some(row)),
        Asker::Agent(Some(Place::Mint) | None) => (true, None),
        Asker::Owner => (false, None),
    };
    let recent = sqlx::query(NEW_AT_LIMIT)
        .bind(agent.as_str())
        .bind(now - window)
        .bind(i64::from(limits.max_new) - 1)
        .bind(now)
        .bind(refused)
        .bind(own)
        .fetch_optional(&mut *conn)
        .await?;
    if let Some(row) = recent {
        let at: i64 = row.try_get("at")?;
        return Err(RequestError::Limited(LimitRefusal::Rate {
            max: limits.max_new,
            window_secs: limits.window_secs,
            retry_after_secs: wait_until(at.saturating_add(window), now, limits.window_secs),
        }));
    }
    Ok(())
}

async fn check_mints(
    conn: &mut SqliteConnection,
    limits: &RequestLimits,
    agent: &AgentName,
    now: i64,
) -> Result<(), RequestError> {
    let window = i64::from(limits.window_secs);
    let recent = sqlx::query(MINTS_AT_LIMIT)
        .bind(agent.as_str())
        .bind(now - window)
        .bind(i64::from(limits.max_new) - 1)
        .bind(now)
        .fetch_optional(conn)
        .await?;
    if let Some(row) = recent {
        let at: i64 = row.try_get("at")?;
        return Err(RequestError::Limited(LimitRefusal::Mints {
            max: limits.max_new,
            window_secs: limits.window_secs,
            retry_after_secs: wait_until(at.saturating_add(window), now, limits.window_secs),
        }));
    }
    Ok(())
}

/// Give a request's `place` of `agent` up for the row just stored in `requests`, in the
/// transaction that stores it.
pub(super) async fn give_up(
    conn: &mut SqliteConnection,
    agent: &AgentName,
    place: Option<Place>,
) -> Result<(), RequestError> {
    if let Some(Place::Request { row, taken_at }) = place {
        // The number of a row that is gone can be used again, so the rest must match.
        sqlx::query(
            "DELETE FROM automatic_checks WHERE rowid = ? AND agent = ? AND started_at = ?",
        )
        .bind(row)
        .bind(agent.as_str())
        .bind(taken_at)
        .execute(conn)
        .await?;
    }
    Ok(())
}

impl Requests {
    /// [`Requests::reserve_place`], with a refusal recorded.
    ///
    /// # Errors
    /// [`RequestError::Limited`], or storage failures, which also refuse it.
    pub(super) async fn take_place(&self, agent: &AgentName) -> Result<Place, RequestError> {
        let taken = self.reserve_place(agent).await;
        if let Err(RequestError::Limited(refusal)) = &taken {
            self.record_refusal(agent, *refusal).await;
        }
        taken
    }

    /// Take a place in `agent`'s window for a request that is about to read the
    /// backend, or refuse it.
    ///
    /// # Errors
    /// [`RequestError::Limited`], or storage failures, which also refuse it.
    pub(super) async fn reserve_place(&self, agent: &AgentName) -> Result<Place, RequestError> {
        self.reserve(agent, Allowance::Requests).await
    }

    /// Take a place among `agent`'s mints for one that is about to read the App, or
    /// refuse it.
    ///
    /// # Errors
    /// [`RequestError::Limited`], or storage failures, which also refuse it.
    pub(super) async fn reserve_mint(&self, agent: &AgentName) -> Result<Place, RequestError> {
        self.reserve(agent, Allowance::Mints).await
    }

    async fn reserve(
        &self,
        agent: &AgentName,
        allowance: Allowance,
    ) -> Result<Place, RequestError> {
        // Checked here so that a refused request writes nothing and waits for no lock;
        // the transaction that takes the place checks again.
        let mut conn = self.pool.acquire().await?;
        self.check_room(&mut conn, agent, allowance, self.clock.now())
            .await?;
        drop(conn);
        let mut tx = super::begin(&self.pool).await?;
        let now = self.clock.now();
        self.check_room(&mut tx, agent, allowance, now).await?;
        // Places dated ahead of the clock (it was set back) go too: nothing else
        // deletes them, as they do not count.
        sqlx::query("DELETE FROM automatic_checks WHERE agent = ?1 AND (abs(started_at) <= ?2 OR abs(started_at) > ?3)")
            .bind(agent.as_str())
            .bind(now.saturating_sub(i64::from(self.limits.window_secs)))
            .bind(now)
            .execute(&mut *tx)
            .await?;
        let row = sqlx::query("INSERT INTO automatic_checks (agent, started_at) VALUES (?, ?)")
            .bind(agent.as_str())
            .bind(match allowance {
                Allowance::Requests => now,
                Allowance::Mints => -now,
            })
            .execute(&mut *tx)
            .await?
            .last_insert_rowid();
        tx.commit().await?;
        Ok(match allowance {
            Allowance::Requests => Place::Request { row, taken_at: now },
            Allowance::Mints => Place::Mint,
        })
    }

    /// Refuse `agent` one more of what `allowance` is for if it has no room left.
    async fn check_room(
        &self,
        conn: &mut SqliteConnection,
        agent: &AgentName,
        allowance: Allowance,
        now: i64,
    ) -> Result<(), RequestError> {
        match allowance {
            Allowance::Requests => {
                check_pending(conn, &self.limits, agent, now).await?;
                check_new(conn, &self.limits, agent, Asker::Agent(None), now).await
            }
            Allowance::Mints => check_mints(conn, &self.limits, agent, now).await,
        }
    }
}

/// Refusals not yet in the audit log, by kind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Tally {
    pending: u64,
    rate: u64,
}

impl Tally {
    const fn is_empty(self) -> bool {
        self.pending == 0 && self.rate == 0
    }

    const fn add(&mut self, other: Self) {
        self.pending = self.pending.saturating_add(other.pending);
        self.rate = self.rate.saturating_add(other.rate);
    }
}

/// What has been recorded and told about one agent's refusals.
#[derive(Debug, Default)]
struct AgentRefusals {
    unrecorded: Tally,
    audited_at: Option<i64>,
    noticed_at: Option<i64>,
}

/// What to do about a refusal that was just counted.
#[derive(Debug, PartialEq, Eq)]
struct Steps {
    /// Write this tally to the audit log.
    audit: Option<Tally>,
    /// Tell the owner.
    notify: bool,
}

/// Whether an action last taken at `last` is due again at `now`, `every`
/// seconds later. A clock set back counts as due: nothing here is worth
/// staying silent for until it catches up.
pub(super) fn due(last: Option<i64>, now: i64, every: i64) -> bool {
    last.is_none_or(|last| now < last || now.saturating_sub(last) >= every)
}

/// The refusals of every agent. Enrolled agents are the only callers that get
/// this far, so this holds an entry per enrolled agent at most.
#[derive(Debug, Default)]
pub(super) struct Refusals {
    agents: Mutex<HashMap<AgentName, AgentRefusals>>,
}

impl Refusals {
    fn lock(&self) -> MutexGuard<'_, HashMap<AgentName, AgentRefusals>> {
        // Every update is a few steps that cannot panic, and at worst this
        // bookkeeping miscounts: requests are refused from the database.
        self.agents.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Count `refusal` of `agent` at `now`; returns what is due.
    fn note(&self, agent: &AgentName, refusal: LimitRefusal, now: i64) -> Steps {
        let mut agents = self.lock();
        let state = agents.entry(agent.clone()).or_default();
        state.unrecorded.add(match refusal {
            LimitRefusal::Pending { .. } => Tally {
                pending: 1,
                rate: 0,
            },
            LimitRefusal::Rate { .. }
            | LimitRefusal::Mints { .. }
            | LimitRefusal::TokenCalls { .. } => Tally {
                pending: 0,
                rate: 1,
            },
        });
        let notify = due(state.noticed_at, now, NOTICE_EVERY_SECS);
        if notify {
            state.noticed_at = Some(now);
        }
        let audit = due(state.audited_at, now, AUDIT_EVERY_SECS).then(|| {
            state.audited_at = Some(now);
            std::mem::take(&mut state.unrecorded)
        });
        Steps { audit, notify }
    }

    /// Put back `tally`, which could not be written. It is tried again when the
    /// next entry is due, not sooner: during an audit outage, every refusal
    /// trying again would flood the server log with the failure.
    fn restore(&self, agent: &AgentName, tally: Tally) {
        let mut agents = self.lock();
        let state = agents.entry(agent.clone()).or_default();
        state.unrecorded.add(tally);
    }

    /// Take the tallies that are due at `now`, or all of them if `all`.
    fn take_due(&self, now: i64, all: bool) -> Vec<(AgentName, Tally)> {
        self.lock()
            .iter_mut()
            .filter(|(_, state)| {
                !state.unrecorded.is_empty()
                    && (all || due(state.audited_at, now, AUDIT_EVERY_SECS))
            })
            .map(|(agent, state)| {
                state.audited_at = Some(now);
                (agent.clone(), std::mem::take(&mut state.unrecorded))
            })
            .collect()
    }
}

impl Requests {
    /// Hold agents to `limits` instead of the default [`RequestLimits`].
    #[must_use]
    pub const fn with_limits(mut self, limits: RequestLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Allow `max_per_agent` proxied calls in flight per agent and `max_total`
    /// overall, instead of the default [`ProxyLimits`](crate::proxy::ProxyLimits).
    #[must_use]
    pub fn with_call_limits(mut self, max_per_agent: usize, max_total: usize) -> Self {
        self.proxy_calls = crate::proxy::CallSlots::new(max_per_agent, max_total);
        self
    }

    /// The proxied calls in flight.
    #[must_use]
    pub const fn proxy_calls(&self) -> &std::sync::Arc<crate::proxy::CallSlots> {
        &self.proxy_calls
    }

    /// Record that `agent` was refused, and tell the owner if that is due.
    /// Neither can change the outcome: the request is refused already, so a
    /// failure here is logged and the next refusal tries again.
    pub(super) async fn record_refusal(&self, agent: &AgentName, refusal: LimitRefusal) {
        let now = self.clock.now();
        let steps = self.refusals.note(agent, refusal, now);
        // As often as the audit entry, not per refusal: refused requests must
        // not be able to fill the server's log either.
        if let Some(tally) = steps.audit {
            tracing::warn!(
                agent = %agent,
                %refusal,
                refused = tally.pending.saturating_add(tally.rate),
                "requests refused by a limit"
            );
            self.write_tally(agent, tally).await;
        }
        if steps.notify {
            self.send_limit_notice(agent).await;
        }
    }

    /// Write the refusals held back since the last entry, if a minute has
    /// passed (or whatever the time, if `all`).
    pub async fn flush_refusals(&self, all: bool) {
        self.throttles
            .flush(&self.audit, self.clock.now(), all)
            .await;
        let due = self.refusals.take_due(self.clock.now(), all);
        for (agent, tally) in due {
            self.write_tally(&agent, tally).await;
        }
    }

    async fn write_tally(&self, agent: &AgentName, tally: Tally) {
        let event = AuditEvent::RequestLimited {
            agent: agent.clone(),
            pending: tally.pending,
            rate: tally.rate,
        };
        if let Err(e) = self.audit.append(event).await {
            tracing::error!(agent = %agent, error = %e, "could not audit refused requests");
            self.refusals.restore(agent, tally);
            return;
        }
        if let Err(e) = self.store_limited_history(agent, tally).await {
            tracing::error!(agent = %agent, error = %e, "could not display refused requests in History");
        }
    }

    async fn store_limited_history(
        &self,
        agent: &AgentName,
        tally: Tally,
    ) -> Result<(), RequestError> {
        let now = self.clock.now();
        sqlx::query("INSERT INTO request_limit_history (agent, created_at, pending, rate) VALUES (?, ?, ?, ?)")
            .bind(agent.as_str()).bind(now)
            .bind(i64::try_from(tally.pending).unwrap_or(i64::MAX))
            .bind(i64::try_from(tally.rate).unwrap_or(i64::MAX))
            .execute(&self.pool).await?;
        Ok(())
    }

    /// Tell the owner, once in a while, that `agent` is being refused. The
    /// notice names the agent and nothing it wrote, and links to the history.
    async fn send_limit_notice(&self, agent: &AgentName) {
        let Some(url) = history_link(&self.public_url) else {
            tracing::error!("public URL cannot be a base; not sending a limit notice");
            return;
        };
        let bell = Doorbell {
            title: format!("warden: {agent} is over its request limit"),
            message: "Its new requests are being refused for now. If you do not expect this \
                      many, check its history or revoke the agent."
                .to_owned(),
            url,
        };
        let event = match self.notifier.ring(&bell).await {
            Ok(channel) => AuditEvent::LimitNotified {
                agent: agent.clone(),
                channel: channel.to_owned(),
            },
            Err(e) => {
                tracing::warn!(agent = %agent, error = %e, "request limit notice failed");
                AuditEvent::Error {
                    context: "request limit notice".to_owned(),
                    message: bounded_text(format!("{agent}: {e}")),
                }
            }
        };
        if let Err(e) = self.audit.append(event).await {
            tracing::error!(agent = %agent, error = %e, "could not audit a request limit notice");
        }
    }
}

/// The owner's request history under `public_url`.
fn history_link(public_url: &Url) -> Option<Url> {
    let mut url = public_url.clone();
    url.path_segments_mut().ok()?.pop_if_empty().push("history");
    Some(url)
}

#[cfg(test)]
mod tests {
    use std::future::{Future as _, poll_fn};
    use std::task::Poll;

    use sqlx::Row as _;
    use url::Url;
    use warden_broker_proto::{AgentName, Window};

    use super::super::create::Attached;
    use super::{
        AUDIT_EVERY_SECS, Asker, LimitRefusal, MINTS_AT_LIMIT, NEW_AT_LIMIT, NOTICE_EVERY_SECS,
        PENDING_AT_LIMIT, Refusals, RequestError, RequestLimits, Steps, Tally, check, due,
        history_link, wait_until,
    };
    use crate::requests::Clock as _;
    use crate::store;
    use crate::testkit::TestBroker;

    fn agent(name: &str) -> AgentName {
        name.parse().unwrap()
    }

    const PENDING: LimitRefusal = LimitRefusal::Pending {
        max: 1,
        retry_after_secs: 1,
    };
    const RATE: LimitRefusal = LimitRefusal::Rate {
        max: 1,
        window_secs: 60,
        retry_after_secs: 1,
    };

    const fn tally(pending: u64, rate: u64) -> Tally {
        Tally { pending, rate }
    }

    #[test]
    fn first_refusal_is_audited_and_told_then_held_back() {
        let refusals = Refusals::default();
        let bot = agent("bot");
        assert_eq!(
            refusals.note(&bot, PENDING, 1000),
            Steps {
                audit: Some(tally(1, 0)),
                notify: true
            }
        );
        for _ in 0..3 {
            assert_eq!(
                refusals.note(&bot, RATE, 1000 + AUDIT_EVERY_SECS - 1),
                Steps {
                    audit: None,
                    notify: false
                }
            );
        }
        assert_eq!(
            refusals.note(&bot, PENDING, 1000 + AUDIT_EVERY_SECS),
            Steps {
                audit: Some(tally(1, 3)),
                notify: false
            }
        );
    }

    #[test]
    fn notice_is_due_again_only_after_an_hour() {
        let refusals = Refusals::default();
        let bot = agent("bot");
        assert!(refusals.note(&bot, RATE, 1000).notify);
        assert!(
            !refusals
                .note(&bot, RATE, 1000 + NOTICE_EVERY_SECS - 1)
                .notify
        );
        assert!(refusals.note(&bot, RATE, 1000 + NOTICE_EVERY_SECS).notify);
    }

    #[test]
    fn one_agent_being_refused_changes_nothing_for_another() {
        let refusals = Refusals::default();
        assert!(refusals.note(&agent("bot"), RATE, 1000).notify);
        assert_eq!(
            refusals.note(&agent("other"), PENDING, 1000),
            Steps {
                audit: Some(tally(1, 0)),
                notify: true
            }
        );
    }

    #[test]
    fn a_tally_that_could_not_be_written_is_tried_again() {
        let refusals = Refusals::default();
        let bot = agent("bot");
        let Some(lost) = refusals.note(&bot, RATE, 1000).audit else {
            panic!("the first refusal is audited");
        };
        refusals.restore(&bot, lost);
        // Not on every refusal, which would flood the server log during an outage.
        assert_eq!(refusals.note(&bot, PENDING, 1001).audit, None);
        assert_eq!(
            refusals.note(&bot, PENDING, 1000 + AUDIT_EVERY_SECS).audit,
            Some(tally(2, 1))
        );
    }

    #[test]
    fn flush_takes_only_what_is_due_unless_asked_for_all() {
        let refusals = Refusals::default();
        let bot = agent("bot");
        let nothing: [(AgentName, Tally); 0] = [];
        refusals.note(&bot, RATE, 1000);
        // Recorded with the first refusal: nothing is held back.
        assert_eq!(refusals.take_due(1000 + AUDIT_EVERY_SECS, true), nothing);
        refusals.note(&bot, RATE, 1001);
        assert_eq!(refusals.take_due(1001, false), nothing);
        assert_eq!(
            refusals.take_due(1000 + AUDIT_EVERY_SECS, false),
            [(bot.clone(), tally(0, 1))]
        );
        assert_eq!(
            refusals.take_due(1000 + 2 * AUDIT_EVERY_SECS, false),
            nothing
        );
        refusals.note(&bot, PENDING, 1000 + AUDIT_EVERY_SECS + 1);
        assert_eq!(
            refusals.take_due(1000 + AUDIT_EVERY_SECS + 1, true),
            [(bot, tally(1, 0))]
        );
    }

    #[test]
    fn a_clock_set_back_makes_things_due_rather_than_silent() {
        assert!(due(Some(1000), 999, 60));
        assert!(due(None, 0, 60));
        assert!(!due(Some(1000), 1059, 60));
        assert!(due(Some(1000), 1060, 60));
    }

    #[test]
    fn waits_are_stated_within_bounds() {
        assert_eq!(wait_until(1100, 1000, 600), 100);
        assert_eq!(wait_until(1000, 1000, 600), 1);
        assert_eq!(wait_until(900, 1000, 600), 1);
        // A row dated far ahead of the clock.
        assert_eq!(wait_until(5000, 1000, 600), 600);
        assert_eq!(wait_until(i64::MAX, i64::MIN, 600), 600);
        assert_eq!(wait_until(i64::MIN, i64::MAX, 600), 1);
    }

    #[test]
    fn refusals_say_what_to_do_and_when() {
        let pending = LimitRefusal::Pending {
            max: 5,
            retry_after_secs: 90,
        };
        assert_eq!(pending.retry_after_secs(), 90);
        assert_eq!(
            pending.to_string(),
            "too many pending requests: at most 5 per agent. Cancel one or wait for the owner; a slot frees within 90 s"
        );
        let rate = LimitRefusal::Rate {
            max: 10,
            window_secs: 600,
            retry_after_secs: 42,
        };
        assert_eq!(rate.retry_after_secs(), 42);
        assert_eq!(
            rate.to_string(),
            "too many new requests: at most 10 every 600 s, cancelled, refused and failed ones included. Try again in 42 s"
        );
        let mints = LimitRefusal::Mints {
            max: 10,
            window_secs: 600,
            retry_after_secs: 42,
        };
        assert_eq!(mints.retry_after_secs(), 42);
        assert_eq!(
            mints.to_string(),
            "too many GitHub token calls under an automatic approval: at most 10 every 600 s, refused and failed ones included. Try again in 42 s"
        );
    }

    #[test]
    fn history_link_keeps_a_path_prefix() {
        let link = |base: &str| history_link(&Url::parse(base).unwrap()).unwrap();
        assert_eq!(
            link("https://warden.example.ts.net/").as_str(),
            "https://warden.example.ts.net/history"
        );
        assert_eq!(
            link("https://warden.example.ts.net/w/").as_str(),
            "https://warden.example.ts.net/w/history"
        );
    }

    #[tokio::test]
    async fn a_database_that_cannot_be_read_refuses_the_request() {
        let dir = tempfile::tempdir().unwrap();
        let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
        let mut conn = pool.acquire().await.unwrap();
        sqlx::query("ALTER TABLE requests RENAME TO requests_gone")
            .execute(&mut *conn)
            .await
            .unwrap();
        let got = check(
            &mut conn,
            &RequestLimits::default(),
            &agent("bot"),
            Asker::Agent(None),
            "slot",
            1000,
        )
        .await;
        assert!(matches!(got, Err(RequestError::Db(_))), "{got:?}");
    }

    #[tokio::test]
    async fn limit_lookups_read_through_the_agent_index() {
        let dir = tempfile::tempdir().unwrap();
        let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
        for (sql, index) in [
            (PENDING_AT_LIMIT, "INDEX requests_agent_created_at"),
            (NEW_AT_LIMIT, "INDEX requests_agent_created_at"),
            (NEW_AT_LIMIT, "INDEX automatic_checks_recent"),
            (MINTS_AT_LIMIT, "INDEX automatic_checks_recent"),
        ] {
            // Test-only: `sql` is one of this module's constant queries.
            let steps: Vec<String> =
                sqlx::query(sqlx::AssertSqlSafe(format!("EXPLAIN QUERY PLAN {sql}")))
                    .bind("bot")
                    .bind(0_i64)
                    .bind(0_i64)
                    .bind(0_i64)
                    .fetch_all(&pool)
                    .await
                    .unwrap()
                    .iter()
                    .map(|row| row.get::<String, _>("detail"))
                    .collect();
            assert!(steps.iter().any(|s| s.contains(index)), "{steps:?}");
            // The index gives the order, so nothing is sorted or scanned.
            assert!(
                !steps.iter().any(|s| s.contains("TEMP B-TREE")),
                "{steps:?}"
            );
        }
    }

    #[tokio::test]
    async fn places_are_taken_before_github_is_asked_even_if_no_grant_is_created() {
        let broker = TestBroker::with_request_limits(RequestLimits {
            max_pending: 1,
            max_new: 2,
            window_secs: 300,
        })
        .await;
        broker.add_agent("bot").await;
        broker.backend.set_api_secret(
            crate::testkit::FakeBackend::example_api_secret(),
            "not-a-real-secret",
        );
        let bot = agent("bot");
        let state = broker.state();
        let (a, b, c) = tokio::join!(
            state.requests.reserve_place(&bot),
            state.requests.reserve_place(&bot),
            state.requests.reserve_place(&bot),
        );
        let counted = [a, b, c];
        assert_eq!(counted.iter().filter(|result| result.is_ok()).count(), 2);
        assert_eq!(
            counted
                .iter()
                .filter(|result| matches!(
                    result,
                    Err(RequestError::Limited(LimitRefusal::Rate { .. }))
                ))
                .count(),
            1
        );
        broker.clock.advance(300);
        state.requests.reserve_place(&bot).await.unwrap();
        broker
            .create_request(
                "bot",
                TestBroker::api_request("github", "read status", Window::M15),
            )
            .await;
        let limited = state.requests.reserve_place(&bot).await;
        assert!(matches!(
            limited,
            Err(RequestError::Limited(LimitRefusal::Pending { .. }))
        ));
    }

    /// A clock that was wrong for a while must not hold back an agent until it catches
    /// up.
    #[tokio::test]
    async fn places_dated_ahead_of_a_repaired_clock_do_not_count() {
        let broker = TestBroker::with_request_limits(RequestLimits {
            max_pending: 1,
            max_new: 1,
            window_secs: 300,
        })
        .await;
        broker.add_agent("bot").await;
        let bot = agent("bot");
        let state = broker.state();
        let now = broker.clock.now();
        broker.clock.set(crate::requests::FAR_FUTURE);
        state.requests.reserve_place(&bot).await.unwrap();
        state.requests.reserve_mint(&bot).await.unwrap();
        broker.clock.set(now);
        state.requests.reserve_place(&bot).await.unwrap();
        state.requests.reserve_mint(&bot).await.unwrap();
        assert!(matches!(
            state.requests.reserve_place(&bot).await,
            Err(RequestError::Limited(LimitRefusal::Rate { .. }))
        ));
        assert!(matches!(
            state.requests.reserve_mint(&bot).await,
            Err(RequestError::Limited(LimitRefusal::Mints { .. }))
        ));
        // Only the two that count are left.
        let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM automatic_checks")
            .fetch_one(&state.pool)
            .await
            .unwrap();
        assert_eq!(left, 2);
    }

    /// A create that queued for the write lock counts what was added while it
    /// waited. If it read the clock before taking the lock, those rows would
    /// look newer than itself, be taken for the work of a clock set back, and
    /// go uncounted.
    #[tokio::test]
    async fn a_create_queued_for_the_write_lock_counts_what_it_waited_for() {
        let broker = TestBroker::with_request_limits(RequestLimits {
            max_pending: 10,
            max_new: 1,
            window_secs: 300,
        })
        .await;
        broker.add_agent("bot").await;
        let state = broker.state();

        let mut holder = state.pool.acquire().await.unwrap();
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *holder)
            .await
            .unwrap();

        // One poll runs everything up to the wait for the lock, which `holder`
        // keeps from being granted, so any earlier clock read happens now.
        let bot = agent("bot");
        let req = TestBroker::api_request("github", "triage issue 42", Window::M15);
        let create =
            state
                .requests
                .insert(&bot, &req, "subject", "slot", "token", Attached::default());
        tokio::pin!(create);
        poll_fn(|cx| {
            assert!(create.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;

        broker.clock.advance(1);
        sqlx::query(
            "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, \
             approval_token_hash, status, created_at, expires_at) \
             VALUES ('earlier', 'bot', 'f', 'other-slot', '{}', 'h', 'pending', ?1, ?1 + 900)",
        )
        .bind(broker.clock.now())
        .execute(&mut *holder)
        .await
        .unwrap();
        sqlx::query("COMMIT").execute(&mut *holder).await.unwrap();

        assert!(matches!(
            create.await,
            Err(RequestError::Limited(LimitRefusal::Rate { .. }))
        ));
    }
}
