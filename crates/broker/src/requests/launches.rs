//! The end of a launch, and with it of everything it asked for: its waiting requests are
//! cancelled and its approved calls revoked, in the transaction that retires its generation.
//! Its launcher ends it, or the sweep does once its lease is over.

use sqlx::Row as _;
use warden_broker_proto::operation::Principal;
use warden_broker_proto::{AgentName, Id};

use super::operation::is_operation;
use super::revocation::{commit_ending, end_access};
use super::transition::detached;
use super::{RequestError, Requests, WriteTx, begin, parse};
use crate::audit::{AuditEvent, Log};
use crate::operation::{EndedBy, lease_over, principal, stop_launch};

/// Why the requests of an ended launch are cancelled.
const LAUNCH_ENDED: &str = "the launch ended";

/// How a launch ends.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Ending {
    /// Its launcher closed it.
    Closed,
    /// Its launcher did not renew its lease, so nobody waits for its requests.
    Lapsed,
}

impl Ending {
    /// The audit entry for `agent`'s request `id`, which waited.
    fn cancelled(self, agent: &AgentName, id: &Id) -> AuditEvent {
        match self {
            Self::Closed => AuditEvent::RequestCancelled {
                id: id.clone(),
                agent: agent.clone(),
            },
            Self::Lapsed => AuditEvent::RequestUnheard { id: id.clone() },
        }
    }

    /// What the ledger says ended the approved calls of the launch.
    const fn ended_by(self) -> EndedBy {
        match self {
            Self::Closed => EndedBy::LaunchClosed,
            Self::Lapsed => EndedBy::LaunchNotRenewed,
        }
    }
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
        if let Principal::Agent(agent) = who {
            cancelled = cancel_requests(&mut tx, agent, generation, now).await?;
            events.extend(cancelled.iter().map(|id| ending.cancelled(agent, id)));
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
    /// is being sent, and forget the calls of agents that another process revoked. Returns
    /// how many launches. Nothing of either could be sent any more: this ends what the owner
    /// would review for nothing, and gives up the bytes. Does nothing while the clock is
    /// unusable, as every lease would be over.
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
        let mut ended = 0;
        for (agent, generation) in self.lapsed_launches(now).await? {
            let (this, id) = (self.clone(), generation.clone());
            let ending = detached(&self.background, async move {
                let who = Principal::Agent(agent);
                this.end_launch(&who, &id, Ending::Lapsed).await
            });
            match ending.await {
                Ok(is_over) => ended += usize::from(is_over),
                Err(e) => {
                    tracing::error!(generation = %generation, error = %e, "a launch whose lease is over was not ended");
                }
            }
        }
        Ok(ended)
    }

    /// The launches to end at `now`, without those whose record is damaged.
    async fn lapsed_launches(&self, now: i64) -> Result<Vec<(AgentName, Id)>, RequestError> {
        let rows = sqlx::query(concat!(
            "SELECT l.agent, l.generation FROM proxy_launches l \
             WHERE l.confirmed_before <= $1 \
             AND NOT EXISTS (SELECT 1 FROM proxy_closed c \
                             WHERE (c.principal, c.generation) = ('agent:' || l.agent, l.generation)) \
             AND (l.agent, l.generation) IN ( \
                 SELECT agent, ",
            super::grants::access_field!("body", "generation"),
            " FROM requests WHERE status = 'pending' AND ",
            is_operation!(),
            " UNION SELECT substr(principal, 7), generation FROM proxy_operations \
                 WHERE phase IN ('approved','consumed') AND NOT stopped AND live_until > $1)"
        ))
        .bind(now)
        .fetch_all(&self.pool)
        .await?;
        let launch = |row| Ok::<_, RequestError>((parse(row, "agent")?, parse(row, "generation")?));
        Ok(rows
            .iter()
            .filter_map(|row| {
                launch(row)
                    .inspect_err(|e| {
                        tracing::error!(error = %e, "a launch whose lease is over has a damaged record, so it was not ended");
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

/// Cancel in `tx` the pending requests of `agent`'s launch `generation`. Returns them.
async fn cancel_requests(
    tx: &mut WriteTx,
    agent: &AgentName,
    generation: &Id,
    now: i64,
) -> Result<Vec<Id>, RequestError> {
    let rows = sqlx::query(concat!(
        "UPDATE requests SET status = 'cancelled', error = $1, decided_at = $2 \
         WHERE agent = $3 AND status = 'pending' AND ",
        is_operation!(),
        " AND ",
        super::grants::access_field!("body", "generation"),
        " = $4 RETURNING id"
    ))
    .bind(LAUNCH_ENDED)
    .bind(now)
    .bind(agent.as_str())
    .bind(generation.as_str())
    .fetch_all(&mut **tx)
    .await?;
    // Nobody waits for a request whose id is damaged.
    Ok(rows
        .iter()
        .filter_map(|row| parse(row, "id").ok())
        .collect())
}
