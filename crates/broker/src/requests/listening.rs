//! How long a request waits for the owner, and ending one that nobody waits for any more.
//!
//! A long poll on a request counts as somebody listening, and so does a launcher that asks
//! what became of its operation. Once one has listened, the request ends when nobody has for
//! [`UNHEARD_AFTER`]. One that nobody ever listened to waits until its deadline.
//!
//! Only time in which a client could have been heard counts: see [`Requests::cancel_unheard`].

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::OnceCell;
use tokio::time::Instant;
use warden_broker_proto::Id;

use super::revocation::{commit_ending, end_access};
use super::transition::detached;
use super::{RequestError, Requests, begin, over_by, parse};
use crate::audit::{AuditEvent, Log};
use crate::operation::EndedBy;

/// How long a request waits for the owner by default, in seconds.
pub const DEFAULT_PENDING_SECS: u32 = 1800;

/// Longest a request can be set to wait for the owner, in seconds. No pending request was
/// made longer ago, whatever the setting was at the time.
pub const MAX_PENDING_SECS: u32 = 86_400;

/// How long nobody listens before a request that somebody listened to ends. It covers a
/// client's retries and a short loss of its network.
pub const UNHEARD_AFTER: Duration = Duration::from_secs(120);

/// Longest between two checks of who listens. The sweep makes one every 15 seconds. After
/// more, the sweep or the whole process stood still, and clients may not have been heard. A
/// gap that is not noticed leaves a client over a minute of [`UNHEARD_AFTER`] to come back.
const CHECK_WITHIN: Duration = Duration::from_secs(45);

/// Who listens to one request.
struct Heard {
    waiters: usize,
    /// When the last waiter left, while there is none. Not the clock's time, so that
    /// setting the clock ends nothing.
    quiet_since: Instant,
    /// Whether the database has that somebody listened, for the next start.
    stored: bool,
    /// Held while the request is being ended for want of a waiter, and to add a waiter: a
    /// client that comes back is counted before that is decided, or finds the request ended.
    deciding: Arc<tokio::sync::Mutex<()>>,
}

impl Heard {
    fn quiet(stored: bool) -> Self {
        Self {
            waiters: 0,
            quiet_since: Instant::now(),
            stored,
            deciding: Arc::default(),
        }
    }
}

#[derive(Default)]
struct All {
    by_id: HashMap<Id, Heard>,
    /// When the broker was last found able to hear clients.
    checked: Option<Instant>,
}

impl All {
    /// The time until the last check decides, not the time until now: the process may have
    /// stood still since.
    fn is_over(&self, heard: &Heard, after: Duration) -> bool {
        heard.waiters == 0
            && self.checked.is_some_and(|checked| {
                checked.saturating_duration_since(heard.quiet_since) >= after
            })
    }

    fn begin_again(&mut self) {
        let now = Instant::now();
        for heard in self.by_id.values_mut() {
            heard.quiet_since = now;
        }
    }
}

fn locked(heard: &Mutex<All>) -> MutexGuard<'_, All> {
    heard.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Who listens to which request. Clones share it, but not `after`.
#[derive(Clone)]
pub(super) struct Listening {
    after: Duration,
    heard: Arc<Mutex<All>>,
    /// Set once the requests that were listened to before this start are in `heard`.
    read_back: Arc<OnceCell<()>>,
}

impl Default for Listening {
    fn default() -> Self {
        Self {
            after: UNHEARD_AFTER,
            heard: Arc::default(),
            read_back: Arc::default(),
        }
    }
}

impl Listening {
    fn deciding(&self, id: &Id) -> Arc<tokio::sync::Mutex<()>> {
        let mut all = locked(&self.heard);
        let heard = all
            .by_id
            .entry(id.clone())
            .or_insert_with(|| Heard::quiet(false));
        Arc::clone(&heard.deciding)
    }

    /// Count one more waiter. Also returns whether the database has that somebody listened.
    fn count(&self, id: &Id) -> (ListenGuard, bool) {
        let mut all = locked(&self.heard);
        let heard = all
            .by_id
            .entry(id.clone())
            .or_insert_with(|| Heard::quiet(false));
        heard.waiters += 1;
        let guard = ListenGuard {
            heard: Arc::clone(&self.heard),
            id: id.clone(),
        };
        (guard, heard.stored)
    }

    fn set_stored(&self, id: &Id) {
        if let Some(heard) = locked(&self.heard).by_id.get_mut(id) {
            heard.stored = true;
        }
    }

    fn is_unheard(&self, id: &Id) -> bool {
        let all = locked(&self.heard);
        all.by_id
            .get(id)
            .is_some_and(|heard| all.is_over(heard, self.after))
    }

    fn unheard(&self) -> Vec<Id> {
        let all = locked(&self.heard);
        all.by_id
            .iter()
            .filter(|(_, heard)| all.is_over(heard, self.after))
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// The broker can hear clients now. At the first such check, and if the last one is too
    /// long ago, everyone's quiet time begins again.
    fn checked(&self) {
        let mut all = locked(&self.heard);
        let now = Instant::now();
        let last = all.checked.replace(now);
        if last.is_none_or(|last| now.duration_since(last) > CHECK_WITHIN) {
            all.begin_again();
        }
    }

    fn begin_again(&self) {
        locked(&self.heard).begin_again();
    }

    /// Begin the time again for `id`, if somebody listened to it.
    fn touch(&self, id: &Id) {
        if let Some(heard) = locked(&self.heard).by_id.get_mut(id) {
            heard.quiet_since = Instant::now();
        }
    }

    fn forget(&self, id: &Id) {
        locked(&self.heard).by_id.remove(id);
    }
}

/// One waiter on a request, until this is dropped.
#[must_use = "the waiter is gone once this is dropped"]
pub struct ListenGuard {
    heard: Arc<Mutex<All>>,
    id: Id,
}

impl Drop for ListenGuard {
    fn drop(&mut self) {
        if let Some(heard) = locked(&self.heard).by_id.get_mut(&self.id) {
            heard.waiters = heard.waiters.saturating_sub(1);
            heard.quiet_since = Instant::now();
        }
    }
}

impl Requests {
    /// Have requests made from now on wait `secs` for the owner, instead of
    /// [`DEFAULT_PENDING_SECS`]. At most [`MAX_PENDING_SECS`].
    #[must_use]
    pub fn with_pending_secs(mut self, secs: u32) -> Self {
        self.pending_secs = secs.min(MAX_PENDING_SECS);
        self
    }

    /// End a request after nobody listened for `after`, instead of [`UNHEARD_AFTER`]. Only
    /// the `testkit` feature builds it, so no configuration reaches it.
    #[cfg(feature = "testkit")]
    #[must_use]
    pub const fn with_unheard_after(mut self, after: Duration) -> Self {
        self.listening.after = after;
        self
    }

    /// When a request made at `now` expires.
    pub(crate) fn pending_until(&self, now: i64) -> i64 {
        now.saturating_add(i64::from(self.pending_secs))
    }

    /// Count one waiter on the request `id` until the result is dropped. From the first one
    /// on, the request ends once nobody listens: see [`Self::cancel_unheard`].
    pub async fn listen(&self, id: &Id) -> ListenGuard {
        let (guard, stored) = {
            let _decision = self.listening.deciding(id).lock_owned().await;
            self.listening.count(id)
        };
        if !stored {
            let storing = sqlx::query(
                "UPDATE requests SET listened = true \
                 WHERE id = $1 AND status = 'pending' AND NOT listened",
            )
            .bind(id.as_str())
            .execute(&self.pool)
            .await;
            match storing {
                Ok(_) => self.listening.set_stored(id),
                // Only the next start needs it, and the next wait stores it again. Without it
                // the request waits until its deadline then.
                Err(e) => tracing::warn!(id = %id, error = %e, "a wait could not be recorded"),
            }
        }
        guard
    }

    /// A client asked to wait for the request `id` and was refused, as its agent has too many
    /// waits: it is there all the same. This reads nothing, so it does not check whose request
    /// it is. Whoever knows the ID can only have the request wait, until its deadline at most.
    pub(crate) fn refused_wait(&self, id: &Id) {
        self.listening.touch(id);
    }

    /// Cancel, as a caller timeout, the pending requests that somebody listened to
    /// and nobody has for [`UNHEARD_AFTER`]. Returns how many. Call it every few seconds: each call first checks
    /// that a client could be heard now. That time begins again for all
    /// - at the first call after a start;
    /// - when a client could not be heard, or when the last check that found it could is over
    ///   45 seconds ago: the sweep was stuck, or the process was suspended.
    ///
    /// A cancellation that fails is logged and holds up no other. The next call tries it
    /// again.
    ///
    /// # Errors
    /// Storage failures that leave unknown whether a client could be heard.
    pub async fn cancel_unheard(&self) -> Result<usize, RequestError> {
        // By an unusable clock every signed call is refused.
        if self.clock.usable_now().is_none() {
            self.listening.begin_again();
            return Ok(0);
        }
        if let Err(e) = self.check_hearing().await {
            self.listening.begin_again();
            return Err(e);
        }
        let mut cancelled = 0;
        for id in self.listening.unheard() {
            let (this, one) = (self.clone(), id.clone());
            let ended = detached(&self.background, async move {
                this.cancel_if_unheard(&one).await
            });
            match ended.await {
                Ok(ended) => cancelled += usize::from(ended),
                Err(e) => {
                    tracing::error!(id = %id, error = %e, "a request nobody waits for was not cancelled");
                }
            }
        }
        Ok(cancelled)
    }

    /// Record that a client could be heard now, or fail.
    async fn check_hearing(&self) -> Result<(), RequestError> {
        // What a long poll needs of the database: to record its nonce and read its request.
        // It changes nothing, and a database that only reads refuses it.
        sqlx::query(
            "INSERT INTO agent_nonces (agent, nonce, expires_at) \
             SELECT agent, id, 0 FROM requests WHERE false",
        )
        .execute(&self.pool)
        .await?;
        let read_back = self
            .listening
            .read_back
            .get_or_try_init(|| self.read_back());
        read_back.await?;
        self.listening.checked();
        Ok(())
    }

    /// Begin the time again for the requests that were listened to before this start.
    async fn read_back(&self) -> Result<(), RequestError> {
        let rows = sqlx::query("SELECT id FROM requests WHERE status = 'pending' AND listened")
            .fetch_all(&self.pool)
            .await?;
        let mut all = locked(&self.listening.heard);
        for row in &rows {
            // Nobody can wait for one whose id is damaged: it stays until its deadline.
            if let Ok(id) = parse::<Id>(row, "id") {
                all.by_id.entry(id).or_insert_with(|| Heard::quiet(true));
            }
        }
        Ok(())
    }

    /// Cancel the request `id`, unless somebody listens again. Returns whether it was
    /// cancelled.
    async fn cancel_if_unheard(&self, id: &Id) -> Result<bool, RequestError> {
        let _decision = self.listening.deciding(id).lock_owned().await;
        if !self.listening.is_unheard(id) {
            return Ok(false);
        }
        let cancelled = end_access(&self.audit, |log| self.cancel_unheard_once(log, id)).await?;
        // Also when it had ended otherwise, which leaves nothing to listen for.
        self.listening.forget(id);
        Ok(cancelled)
    }

    /// One whose time is over is left to expire.
    async fn cancel_unheard_once(&self, log: Log, id: &Id) -> Result<bool, RequestError> {
        let by = EndedBy::CallerTimeout.as_str();
        let now = self.clock.now();
        let mut tx = begin(&self.pool).await?;
        let cancelled = sqlx::query(
            "UPDATE requests SET status = 'cancelled', ended_by = $1, decided_at = $2 \
             WHERE id = $3 AND status = 'pending' AND expires_at > $4",
        )
        .bind(by)
        .bind(now)
        .bind(id.as_str())
        .bind(over_by(now))
        .execute(&mut *tx)
        .await?;
        if cancelled.rows_affected() == 0 {
            return Ok(false);
        }
        let event = AuditEvent::RequestEnded {
            id: id.clone(),
            by: by.to_owned(),
        };
        let entries = commit_ending(&log, tx, vec![event], now).await?;
        self.settle_entries(&entries).await;
        self.publish_ended(id);
        Ok(true)
    }
}

#[cfg(test)]
#[cfg(feature = "testkit")]
mod tests;
