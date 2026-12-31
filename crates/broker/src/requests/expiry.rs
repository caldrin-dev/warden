//! Expiry of pending requests and the periodic sweep.

use std::sync::Arc;
use std::time::Duration;

use warden_broker_proto::Id;

use super::revocation::{commit_ending, end_access};
use super::transition::detached;
use super::unused::RunTime;
use super::{RequestError, Requests, Scope, begin, parse, revocation};
use crate::audit::AuditEvent;
use crate::audit::Log;
use crate::background::Background;
use crate::tailscale::{Ceilings, Children};

/// The entry of a pending request that expired, whose `id` is `None` if it is damaged.
pub(super) fn expired_entry(id: Option<&Id>) -> AuditEvent {
    match id {
        Some(id) => AuditEvent::Expired { id: id.clone() },
        None => AuditEvent::Error {
            context: "expiry".to_owned(),
            message: "a pending request expired, but its id is damaged".to_owned(),
        },
    }
}

impl Requests {
    /// The tasks to finish before the broker exits.
    pub(crate) fn background(&self) -> Background {
        self.background.clone()
    }

    /// What warden can give a call to each tailnet, as the sweep last read it.
    #[must_use]
    pub fn ceilings(&self) -> Arc<Ceilings> {
        self.ceilings.clone()
    }

    /// The places of the streams of asks, by which the broker also knows who reads its asks.
    pub(crate) fn ask_streams(&self) -> &crate::load::AskStreams {
        &self.ask_streams
    }

    /// What makes and deletes the Tailscale identities of the broker's calls.
    pub(crate) fn children(&self) -> Children {
        Children {
            pool: self.pool.clone(),
            audit: self.audit.clone(),
            backend: self.backend.clone(),
            clock: self.clock.clone(),
            background: self.background.clone(),
            ceilings: self.ceilings.clone(),
        }
    }

    /// Read the ceilings and delete the identities that calls left at Tailscale, at the first
    /// sweep and then if ten minutes have passed. On a task of its own: Tailscale may be slow
    /// to answer. Does nothing while the clock is unusable, as no pass would be valid.
    fn sweep_tailnets(&self) {
        if self
            .clock
            .usable_now()
            .is_some_and(|now| self.ceilings.is_due(now))
        {
            let this = self.clone();
            self.background.spawn(async move {
                let (backend, clock) = (this.backend.as_ref(), this.clock.as_ref());
                this.ceilings.refresh(backend, clock).await;
                this.children().sweep().await;
            });
        }
    }

    /// Finish the calls, notices and entries under way, until `deadline` at most, then
    /// write what is held back, as [`Requests::flush_held_at_shutdown`], and wait for the
    /// audit entries nobody waits for any more. This returns 2 seconds after `deadline`
    /// at most. Call this once the servers and the sweep have stopped: they start such
    /// work, and they record refusals while they stop.
    pub async fn finish_at_shutdown(&self, deadline: tokio::time::Instant) {
        let left = self.background.finish(deadline).await;
        if left > 0 {
            tracing::warn!(
                tasks = left,
                "work under way did not finish in time; exiting without it: a notification or an \
                 audit entry can be missing"
            );
        }
        self.flush_held_at_shutdown().await;
        let settled = self.audit.settled();
        if tokio::time::timeout_at(deadline + revocation::WRITE_WAIT, settled)
            .await
            .is_err()
        {
            // What holds it can also be a check of the log, which leaves nothing out.
            tracing::error!(
                "the audit log was still in use at shutdown; exiting: an entry being written \
                 can be missing"
            );
        }
    }

    /// Write every count held back for a limit, whatever the time, waiting
    /// for the log at most 2 seconds.
    pub async fn flush_held_at_shutdown(&self) {
        let flushed = async {
            self.flush_refusals(true).await;
            // What the flush itself could not store, too.
            self.audit.drain_late().await;
        };
        if tokio::time::timeout(revocation::WRITE_WAIT, flushed)
            .await
            .is_err()
        {
            tracing::error!("the audit log did not take the refusal counts at shutdown");
        }
    }

    /// Expire every pending request past its deadline. Does nothing while the clock
    /// is unusable, as everything would be past it.
    ///
    /// # Errors
    /// Storage or audit failures.
    pub async fn sweep_expired(&self) -> Result<u64, RequestError> {
        if let Some(now) = self.clock.usable_now() {
            self.reviews.expire(now);
        }
        crate::delegate::expire(&self.pool, self.clock.as_ref()).await?;
        let expired = self.expire_due(Scope::All).await?;
        u64::try_from(expired).map_err(|_| RequestError::Internal("count out of range"))
    }

    /// Forget the nonces of signed requests whose retention has ended (see
    /// [`crate::signed::NONCE_RETENTION_SECS`]). Sweep closed controller
    /// operations after the longest budget window. Return the number of
    /// signed nonces removed. Closed launch tombstones stay in place. Does nothing
    /// while the clock is unusable: once it is repaired, a forgotten nonce could be
    /// used again.
    ///
    /// # Errors
    /// Storage failures.
    pub async fn sweep_nonces(&self) -> Result<u64, RequestError> {
        let Some(now) = self.clock.usable_now() else {
            return Ok(0);
        };
        sqlx::query(
            "DELETE FROM native_requests WHERE expires <= $1 AND EXISTS
                        (SELECT 1 FROM native_closed c WHERE c.delegate=native_requests.delegate
                        AND c.generation=native_requests.generation)",
        )
        .bind(now.saturating_sub(86_400))
        .execute(&self.pool)
        .await?;
        Ok(crate::signed::sweep_nonces(&self.pool, now).await?)
    }

    /// Expire the pending requests of `scope` past their deadline. Returns how many.
    pub(super) async fn expire_due(&self, scope: Scope) -> Result<usize, RequestError> {
        let this = self.clone();
        detached(&self.background, async move {
            end_access(&this.audit, |log| this.expire_due_now(log, &scope)).await
        })
        .await
    }

    async fn expire_due_now(&self, log: Log, scope: &Scope) -> Result<usize, RequestError> {
        let Some(now) = self.clock.usable_now() else {
            return Ok(0);
        };
        let mut tx = begin(&self.pool).await?;
        let query = match scope {
            Scope::All => sqlx::query(
                "UPDATE requests SET status = 'expired', ended_by = 'no answer', decided_at = $1 \
                                 WHERE status = 'pending' AND expires_at <= $1 RETURNING id",
            )
            .bind(now),
            Scope::Dedupe(key) => sqlx::query(
                "UPDATE requests SET status = 'expired', ended_by = 'no answer', decided_at = $1 \
                                 WHERE status = 'pending' AND expires_at <= $1 AND dedupe_key = $2 RETURNING id",
            )
            .bind(now)
            .bind(key),
            Scope::Request(id) => sqlx::query(
                "UPDATE requests SET status = 'expired', ended_by = 'no answer', decided_at = $1 \
                                 WHERE status = 'pending' AND expires_at <= $1 AND id = $2 RETURNING id",
            )
            .bind(now)
            .bind(id.as_str()),
        };
        let rows = query.fetch_all(&mut *tx).await?;
        if rows.is_empty() {
            return Ok(0);
        }
        let mut events = Vec::new();
        let mut ids = Vec::new();
        for row in &rows {
            // One whose id is damaged expires like the others. Nobody waits for it.
            let id = parse::<Id>(row, "id").ok();
            events.push(expired_entry(id.as_ref()));
            ids.extend(id);
        }
        let entries = commit_ending(&log, tx, events, now).await?;
        self.settle_entries(&entries).await;
        for id in &ids {
            self.publish_ended(id);
        }
        Ok(rows.len())
    }
}

/// Expire due pending requests, end launches that were not renewed, cancel requests nobody
/// waits for any more, forget expired nonces, record held-back limit refusals, end the GitHub
/// grants nobody uses, ring for the asks of trusted apps that no approval screen acknowledged, send the owner's notices that are due, read what warden may do in each
/// tailnet and delete the identities that calls left there (at the start and every ten
/// minutes), and check the audit log every
/// `every` until `shutdown` changes (or its sender is dropped). Failures are logged and never
/// end the loop.
pub async fn sweep_loop(
    requests: Requests,
    every: Duration,
    shutdown: tokio::sync::watch::Receiver<bool>,
) {
    sweep_with_clock(requests, every, shutdown, tokio::time::Instant::now).await;
}

/// Advance idle accounting by a fixed amount for each sweep, independently
/// of database and network deadlines.
#[cfg(feature = "testkit")]
pub async fn sweep_with_step(
    requests: Requests,
    every: Duration,
    shutdown: tokio::sync::watch::Receiver<bool>,
    step: Duration,
) {
    let mut tick = tokio::time::Instant::now();
    sweep_with_clock(requests, every, shutdown, move || {
        tick += step;
        tick
    })
    .await;
}

pub(super) async fn sweep_with_clock(
    requests: Requests,
    every: Duration,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    mut now: impl FnMut() -> tokio::time::Instant,
) {
    let mut ticker = tokio::time::interval(every);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut run_time = RunTime::default();
    let mut last_tick = now();
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                // Say after each step that it is over: see `Requests::watch`.
                let sweep = requests.sweeping.begin_or_break_off();
                requests.sweep_tailnets();
                if let Some(now)=requests.clock.usable_now(){
                    let this=requests.clone();
                    this.background.clone().spawn(async move {
                        if crate::operation::cloudflare::sweep(&this.pool,this.backend.as_ref(),now).await.is_err(){
                            tracing::warn!("Cloudflare token recovery failed");
                        }
                    });
                }
                requests.device_tokens.sweep(requests.clock.now()).await;
                if let Err(e) = requests.sync_github_file().await {
                    tracing::error!(error = %e, "GitHub file reconciliation failed");
                }
                sweep.moved();
                match requests.sweep_expired().await {
                    Ok(0) => {}
                    Ok(n) => tracing::info!(expired = n, "expired pending requests"),
                    Err(e) => tracing::error!(error = %e, "expiry sweep failed"),
                }
                sweep.moved();
                match requests.sweep_launches().await {
                    Ok(0) => {}
                    Ok(n) => tracing::info!(ended = n, "ended launches whose lease or role is over"),
                    Err(e) => tracing::error!(error = %e, "ending launches whose lease or role is over failed"),
                }
                sweep.moved();
                match requests.cancel_unheard().await {
                    Ok(0) => {}
                    Ok(n) => tracing::info!(cancelled = n, "cancelled requests nobody waits for"),
                    Err(e) => tracing::error!(error = %e, "cancelling requests nobody waits for failed"),
                }
                sweep.moved();
                // After the steps that end requests, so that none of those rings.
                if let Err(e) = requests.ring_unacknowledged().await {
                    tracing::error!(error = %e, "ringing for unacknowledged asks failed");
                }
                sweep.moved();
                if let Err(e) = requests.sweep_nonces().await {
                    tracing::error!(error = %e, "nonce sweep failed");
                }
                sweep.moved();
                let this_tick = now();
                requests.sweep_unused(&mut run_time, this_tick - last_tick).await;
                last_tick = this_tick;
                sweep.moved();
                requests.flush_waiting_entries().await;
                // On its own task: it writes the log, which may have stalled, and
                // must not hold up expiry or the waiting entries.
                let background = &requests.background;
                let flushing = requests.clone();
                background.spawn(async move { flushing.flush_refusals(false).await });
                // On tasks of their own too: they wait for the notification channels.
                let noticing = requests.clone();
                background.spawn(async move { noticing.notify_ending_grants().await });
                let telling = requests.clone();
                background.spawn(async move { telling.retry_release_notices().await });
                // And this waits for both.
                let checking = requests.clone();
                background.spawn(async move { checking.check_audit_log().await });
            }
            // Any change, or the sender going away, means stop.
            _ = shutdown.changed() => {
                requests.flush_held_at_shutdown().await;
                return;
            }
        }
    }
}
