//! The end of a launch, and with it of everything it asked for: its waiting requests are
//! cancelled and its approved calls revoked, in the transaction that retires its generation.
//! Its launcher ends it, or the sweep does once its lease is over.

use warden_broker_proto::operation::Principal;
use warden_broker_proto::{AgentName, Id};

use super::operation::is_operation;
use super::revocation::{commit_ending, end_access};
use super::transition::detached;
use super::{RequestError, Requests, WriteTx, begin, parse};
use crate::audit::{AuditEvent, Log};
use crate::operation::principal;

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
}

impl Requests {
    /// Retire `who`'s launch `generation` permanently: cancel its waiting requests, revoke
    /// what was approved, and refuse whatever races this. Does nothing to one that ended.
    ///
    /// # Errors
    /// Storage failures.
    pub(crate) async fn end_launch(
        &self,
        who: &Principal,
        generation: &Id,
        ending: Ending,
    ) -> Result<(), RequestError> {
        let change = |log| self.end_launch_once(log, who, generation, ending);
        let cancelled = end_access(&self.audit, change).await?;
        self.reviews.end_launch(who, generation);
        for request in &cancelled {
            self.bus.publish(request);
        }
        Ok(())
    }

    /// Returns the requests that this cancelled.
    async fn end_launch_once(
        &self,
        log: Log,
        who: &Principal,
        generation: &Id,
        ending: Ending,
    ) -> Result<Vec<Id>, RequestError> {
        let mut tx = begin(&self.pool).await?;
        let now = self.clock.now();
        let actor = principal(who);
        let inserted = sqlx::query(
            "INSERT INTO proxy_closed (principal,generation) VALUES ($1,$2) ON CONFLICT DO NOTHING",
        )
        .bind(&actor)
        .bind(generation.as_str())
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() == 0 {
            return Ok(Vec::new());
        }
        let mut events = Vec::new();
        let mut cancelled = Vec::new();
        if let Principal::Agent(agent) = who {
            cancelled = cancel_requests(&mut tx, agent, generation, now).await?;
            events.extend(cancelled.iter().map(|id| ending.cancelled(agent, id)));
        }
        sqlx::query(
            "UPDATE proxy_operations SET stopped=true, changed=$1,
                phase=CASE WHEN phase='consumed' THEN phase ELSE 'revoked' END
                WHERE principal=$2 AND generation=$3 AND NOT stopped
                AND phase IN ('approved','consumed')",
        )
        .bind(now)
        .bind(actor)
        .bind(generation.as_str())
        .execute(&mut *tx)
        .await?;
        events.push(AuditEvent::ProxyLaunchClosed {
            principal: who.clone(),
            generation: generation.clone(),
        });
        let entries = commit_ending(&log, tx, events, now).await?;
        self.settle_entries(&entries).await;
        Ok(cancelled)
    }

    /// End the launches whose lease is over while something of theirs waits, may be sent or
    /// is being sent, and forget the calls of agents that another process revoked. Returns
    /// how many launches. Nothing of either could be sent any more: this ends what the owner
    /// would review for nothing, and gives up the bytes. Does nothing while the clock is
    /// unusable, as every lease would be over.
    ///
    /// A launch that cannot be ended is logged and holds up no other. The next call tries it
    /// again.
    ///
    /// # Errors
    /// Storage failures.
    pub async fn sweep_launches(&self) -> Result<usize, RequestError> {
        self.forget_revoked_agents().await?;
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
                Ok(()) => ended += 1,
                Err(e) => {
                    tracing::error!(generation = %generation, error = %e, "a launch whose lease is over was not ended");
                }
            }
        }
        Ok(ended)
    }

    /// The launches to end at `now`. A lease that is over is never renewed.
    async fn lapsed_launches(&self, now: i64) -> Result<Vec<(AgentName, Id)>, RequestError> {
        let rows = sqlx::query(concat!(
            "SELECT l.agent, l.generation FROM proxy_launches l \
             WHERE l.confirmed_before <= $1 AND (l.agent, l.generation) IN ( \
                 SELECT agent, ",
            super::grants::access_field!("body", "generation"),
            " FROM requests WHERE status = 'pending' AND ",
            is_operation!(),
            " UNION SELECT substr(principal, 7), generation FROM proxy_operations \
                 WHERE phase IN ('approved','consumed') AND NOT stopped)"
        ))
        .bind(now)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| Ok((parse(row, "agent")?, parse(row, "generation")?)))
            .collect()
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
