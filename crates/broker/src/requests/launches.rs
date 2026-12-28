//! The end of a launch, and with it of everything it asked for: its waiting requests are
//! cancelled and its approved calls revoked, in the transaction that retires its generation.
//! Its launcher ends it, or the sweep does once its lease is over, or once its trusted app is no
//! launcher any more.

use sqlx::{Row as _, postgres::PgRow};
use warden_broker_proto::operation::Principal;
use warden_broker_proto::{AgentName, Id};

use super::operation::is_operation;
use super::revocation::{commit_ending, end_access};
use super::transition::detached;
use super::{RequestError, Requests, WriteTx, begin, over_by, parse};
use crate::audit::{AuditEvent, Log};
use crate::operation::{EndedBy, is_launcher, lease_over, principal, stop_launch};

/// How a launch ends.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Ending {
    /// Its launcher closed it.
    Closed,
    /// Its launcher did not renew its lease, so nobody waits for its requests.
    Lapsed,
}

impl Ending {
    /// What ended the requests of the launch and its approved calls.
    const fn ended_by(self) -> EndedBy {
        match self {
            Self::Closed => EndedBy::LaunchClosed,
            Self::Lapsed => EndedBy::LaunchNotRenewed,
        }
    }
}

/// SQL for the launches `l` whose lease is over at `$1`, that were not ended, and of which
/// something waits, may be sent or is being sent.
pub(super) const LAPSED: &str = concat!(
    "SELECT l.agent, l.launcher_app, l.generation FROM proxy_launches l \
     WHERE l.confirmed_before <= $1 \
     AND NOT EXISTS (SELECT 1 FROM proxy_closed c \
                     WHERE (c.principal, c.generation) = (l.principal, l.generation)) \
     AND (l.principal, l.generation) IN ( \
         SELECT 'agent:' || agent, ",
    super::grants::access_field!("body", "generation"),
    " FROM requests WHERE status = 'pending' AND ",
    is_operation!(),
    " UNION SELECT principal, generation FROM proxy_operations \
         WHERE phase IN ('approved','consumed') AND NOT stopped AND live_until > $1)"
);

/// SQL for the launches `l` whose lease is not over at `$1`, that were not ended, and whose app is
/// no launcher any more. Also those of which nothing waits: the owner can give the role again
/// while the lease goes on.
pub(super) const WITHOUT_ROLE: &str = concat!(
    "SELECT l.agent, l.launcher_app, l.generation \
     FROM trusted_apps t JOIN proxy_launches l ON l.principal = 'launcher:' || t.id \
     WHERE l.confirmed_before > $1 AND NOT ",
    is_launcher!("t.id", "$1"),
    " AND NOT EXISTS (SELECT 1 FROM proxy_closed c \
                      WHERE (c.principal, c.generation) = (l.principal, l.generation))"
);

/// Whose launch `row` of `proxy_launches` is, and its generation.
pub(super) fn launch(row: &PgRow) -> Result<(Principal, Id), RequestError> {
    let is_app = row.try_get::<Option<&str>, _>("launcher_app")?.is_some();
    let who = if is_app {
        Principal::Launcher(parse(row, "launcher_app")?)
    } else {
        Principal::Agent(parse(row, "agent")?)
    };
    Ok((who, parse(row, "generation")?))
}

impl Requests {
    /// Retire `who`'s launch `generation` permanently: cancel its waiting requests, revoke
    /// what was approved, and refuse whatever races this. Does nothing to one that ended.
    /// Returns whether it is over: one said to have [`Ending::Lapsed`] is not if its launcher
    /// renewed it in the meantime.
    ///
    /// # Errors
    /// Storage failures.
    pub(crate) async fn end_launch(
        &self,
        who: &Principal,
        generation: &Id,
        ending: Ending,
    ) -> Result<bool, RequestError> {
        let change = |log| self.end_launch_once(log, who, generation, ending);
        let Some(cancelled) = end_access(&self.audit, change).await? else {
            return Ok(false);
        };
        self.reviews.end_launch(who, generation);
        for request in &cancelled {
            self.bus.publish(request);
        }
        Ok(true)
    }

    /// Returns the requests that this cancelled, or `None` if the launch goes on.
    async fn end_launch_once(
        &self,
        log: Log,
        who: &Principal,
        generation: &Id,
        ending: Ending,
    ) -> Result<Option<Vec<Id>>, RequestError> {
        let mut tx = begin(&self.pool).await?;
        let now = self.clock.now();
        let actor = principal(who);
        if matches!(ending, Ending::Lapsed) && !self.is_lapsed(&mut tx, &actor, generation).await? {
            return Ok(None);
        }
        let inserted = sqlx::query(
            "INSERT INTO proxy_closed (principal,generation) VALUES ($1,$2) ON CONFLICT DO NOTHING",
        )
        .bind(&actor)
        .bind(generation.as_str())
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() == 0 {
            return Ok(Some(Vec::new()));
        }
        let mut events = Vec::new();
        let mut cancelled = Vec::new();
        // Every row of `requests` is of an agent, which its foreign key ensures.
        if let Principal::Agent(agent) = who {
            let by = ending.ended_by().as_str();
            cancelled = cancel_requests(&mut tx, agent, generation, by, now).await?;
            events.extend(cancelled.iter().map(|id| AuditEvent::RequestEnded {
                id: id.clone(),
                by: by.to_owned(),
            }));
        }
        events.extend(stop_launch(&mut tx, who, generation, ending.ended_by(), now).await?);
        events.push(AuditEvent::ProxyLaunchClosed {
            principal: who.clone(),
            generation: generation.clone(),
        });
        let entries = commit_ending(&log, tx, events, now).await?;
        self.settle_entries(&entries).await;
        Ok(Some(cancelled))
    }

    /// Whether the lease of `actor`'s launch `generation` is over in `tx`, whose write lock
    /// keeps it from being renewed. It is not while the clock is unusable.
    async fn is_lapsed(
        &self,
        tx: &mut WriteTx,
        actor: &str,
        generation: &Id,
    ) -> Result<bool, RequestError> {
        let Some(now) = self.clock.usable_now() else {
            return Ok(false);
        };
        let is_over = sqlx::query_scalar(concat!("SELECT ", lease_over!("$1", "$2", "$3")))
            .bind(actor)
            .bind(generation.as_str())
            .bind(now)
            .fetch_one(&mut **tx)
            .await?;
        Ok(is_over)
    }

    /// End the launches whose lease is over while something of theirs waits, may be sent or
    /// is being sent, and those of trusted apps that are no launchers any more, and forget the
    /// calls of agents that another process revoked. Returns how many launches. Nothing of any
    /// could be sent any more: this ends what the owner would review for nothing, and gives up
    /// the bytes. Does nothing while the clock is unusable, as every lease would be over.
    ///
    /// A launch of an app without the role ends for good, also if the owner gives the role again
    /// in the meantime: it was not live in between.
    ///
    /// A launch that cannot be ended, or whose record is damaged, is logged and holds up no
    /// other. The next call tries it again. Nothing of it can be sent meanwhile.
    ///
    /// # Errors
    /// Storage failures.
    pub async fn sweep_launches(&self) -> Result<usize, RequestError> {
        self.forget_revoked_agents().await?;
        self.note_approvals().await?;
        let Some(now) = self.clock.usable_now() else {
            return Ok(0);
        };
        let lapsed = self.lapsed_launches(now).await?;
        let closed = self.launches_without_role(now).await?;
        let lapsed = lapsed.into_iter().map(|launch| (launch, Ending::Lapsed));
        let closed = closed.into_iter().map(|launch| (launch, Ending::Closed));
        let mut ended = 0;
        for ((who, generation), how) in lapsed.chain(closed) {
            let (this, id) = (self.clone(), generation.clone());
            let ending = detached(&self.background, async move {
                this.end_launch(&who, &id, how).await
            });
            match ending.await {
                Ok(is_over) => ended += usize::from(is_over),
                Err(e) => {
                    tracing::error!(generation = %generation, error = %e, "a launch that is over was not ended");
                }
            }
        }
        Ok(ended)
    }

    /// The launches whose lease is over at `now` and that something still goes by, without those
    /// whose record is damaged.
    async fn lapsed_launches(&self, now: i64) -> Result<Vec<(Principal, Id)>, RequestError> {
        self.launches(LAPSED, now).await
    }

    /// The launches of apps that are no launchers at `now`, without those whose lease is over too
    /// and those whose record is damaged.
    async fn launches_without_role(&self, now: i64) -> Result<Vec<(Principal, Id)>, RequestError> {
        self.launches(WITHOUT_ROLE, now).await
    }

    async fn launches(
        &self,
        sql: &'static str,
        now: i64,
    ) -> Result<Vec<(Principal, Id)>, RequestError> {
        let rows = sqlx::query(sql).bind(now).fetch_all(&self.pool).await?;
        Ok(rows
            .iter()
            .filter_map(|row| {
                launch(row)
                    .inspect_err(|e| {
                        tracing::error!(error = %e, "a launch that is over has a damaged record, so it was not ended");
                    })
                    .ok()
            })
            .collect())
    }

    /// Have the calls held for approved requests end when their approval does. The approval
    /// says so itself, unless the database did not confirm it.
    async fn note_approvals(&self) -> Result<(), RequestError> {
        let held = self.reviews.with_whole_time();
        if held.is_empty() {
            return Ok(());
        }
        let ids: Vec<&str> = held.keys().map(Id::as_str).collect();
        let approved = sqlx::query(
            "SELECT request_id, live_until FROM proxy_operations WHERE request_id = ANY($1)",
        )
        .bind(ids)
        .fetch_all(&self.pool)
        .await?;
        for row in &approved {
            if let Some(review) = held.get(&parse(row, "request_id")?) {
                review.approved_until(row.try_get("live_until")?);
            }
        }
        Ok(())
    }

    async fn forget_revoked_agents(&self) -> Result<(), RequestError> {
        let held = self.reviews.agents();
        if held.is_empty() {
            return Ok(());
        }
        let names: Vec<&str> = held.iter().map(AgentName::as_str).collect();
        let revoked: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM agents WHERE name = ANY($1) AND revoked_at IS NOT NULL",
        )
        .bind(names)
        .fetch_all(&self.pool)
        .await?;
        for agent in &held {
            if revoked.iter().any(|name| name == agent.as_str()) {
                self.reviews.end_agent(agent);
            }
        }
        Ok(())
    }
}

/// Cancel in `tx` the pending requests of `agent`'s launch `generation`, which `by` ended.
/// Returns them. One whose time is over is left to expire.
async fn cancel_requests(
    tx: &mut WriteTx,
    agent: &AgentName,
    generation: &Id,
    by: &str,
    now: i64,
) -> Result<Vec<Id>, RequestError> {
    let rows = sqlx::query(concat!(
        "UPDATE requests SET status = 'cancelled', ended_by = $1, decided_at = $2 \
         WHERE agent = $3 AND status = 'pending' AND ",
        is_operation!(),
        " AND ",
        super::grants::access_field!("body", "generation"),
        " = $4 AND expires_at > $5 RETURNING id"
    ))
    .bind(by)
    .bind(now)
    .bind(agent.as_str())
    .bind(generation.as_str())
    .bind(over_by(now))
    .fetch_all(&mut **tx)
    .await?;
    // Nobody waits for a request whose id is damaged.
    Ok(rows
        .iter()
        .filter_map(|row| parse(row, "id").ok())
        .collect())
}
