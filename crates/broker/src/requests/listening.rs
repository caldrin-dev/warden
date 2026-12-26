//! How long a request waits for the owner, and ending one that nobody waits for any more.
//!
//! A long poll on a request counts as somebody listening. Once one has listened, the
//! request ends when nobody has for [`UNHEARD_AFTER`]. One that nobody ever listened to
//! waits until its deadline.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::OnceCell;
use tokio::time::Instant;
use warden_broker_proto::Id;

use super::revocation::{commit_ending, end_access};
use super::transition::detached;
use super::{RequestError, Requests, begin, parse};
use crate::audit::{AuditEvent, Log};

/// How long a request waits for the owner by default, in seconds.
pub const DEFAULT_PENDING_SECS: u32 = 1800;

/// Longest a request can be set to wait for the owner, in seconds. No pending request was
/// made longer ago, whatever the setting was at the time.
pub const MAX_PENDING_SECS: u32 = 86_400;

/// How long nobody listens before a request that somebody listened to ends. It covers a
/// client's retries and a short loss of its network.
pub const UNHEARD_AFTER: Duration = Duration::from_secs(120);

/// Stored as the reason of a request that ended because nobody listened any more.
const UNHEARD: &str = "the agent stopped waiting";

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

type ById = HashMap<Id, Heard>;

fn locked(heard: &Mutex<ById>) -> MutexGuard<'_, ById> {
    heard.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Who listens to which request. Clones share it, but not `after`.
#[derive(Clone)]
pub(super) struct Listening {
    after: Duration,
    heard: Arc<Mutex<ById>>,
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
        let mut heard = locked(&self.heard);
        let heard = heard
            .entry(id.clone())
            .or_insert_with(|| Heard::quiet(false));
        Arc::clone(&heard.deciding)
    }

    /// Count one more waiter. Also returns whether the database has that somebody listened.
    fn count(&self, id: &Id) -> (ListenGuard, bool) {
        let mut heard = locked(&self.heard);
        let heard = heard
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
        if let Some(heard) = locked(&self.heard).get_mut(id) {
            heard.stored = true;
        }
    }

    fn is_over(&self, heard: &Heard) -> bool {
        heard.waiters == 0 && heard.quiet_since.elapsed() >= self.after
    }

    fn is_unheard(&self, id: &Id) -> bool {
        locked(&self.heard)
            .get(id)
            .is_some_and(|heard| self.is_over(heard))
    }

    fn unheard(&self) -> Vec<Id> {
        locked(&self.heard)
            .iter()
            .filter(|(_, heard)| self.is_over(heard))
            .map(|(id, _)| id.clone())
            .collect()
    }

    fn begin_again(&self) {
        for heard in locked(&self.heard).values_mut() {
            heard.quiet_since = Instant::now();
        }
    }

    fn forget(&self, id: &Id) {
        locked(&self.heard).remove(id);
    }
}

/// One waiter on a request, until this is dropped.
#[must_use = "the waiter is gone once this is dropped"]
pub struct ListenGuard {
    heard: Arc<Mutex<ById>>,
    id: Id,
}

impl Drop for ListenGuard {
    fn drop(&mut self) {
        if let Some(heard) = locked(&self.heard).get_mut(&self.id) {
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

    /// End a request after nobody listened for `after`, instead of [`UNHEARD_AFTER`].
    #[must_use]
    pub const fn with_unheard_after(mut self, after: Duration) -> Self {
        self.listening.after = after;
        self
    }

    /// When a request made at `now` expires.
    pub(super) fn pending_until(&self, now: i64) -> i64 {
        now.saturating_add(i64::from(self.pending_secs))
    }

    /// Count one waiter on the request `id` until the result is dropped. From the first one
    /// on, the request ends once nobody listens: see [`Self::cancel_unheard`].
    ///
    /// # Errors
    /// Storage failures.
    pub async fn listen(&self, id: &Id) -> Result<ListenGuard, RequestError> {
        let (guard, stored) = {
            let _decision = self.listening.deciding(id).lock_owned().await;
            self.listening.count(id)
        };
        if !stored {
            sqlx::query(
                "UPDATE requests SET listened = true \
                 WHERE id = $1 AND status = 'pending' AND NOT listened",
            )
            .bind(id.as_str())
            .execute(&self.pool)
            .await?;
            self.listening.set_stored(id);
        }
        Ok(guard)
    }

    /// Cancel the pending requests that somebody listened to and nobody has for
    /// [`UNHEARD_AFTER`]. Returns how many. The first call after a start begins that time
    /// again for those listened to before it. So does a failure, for all: while the database
    /// does not answer, no client can listen.
    ///
    /// # Errors
    /// Storage or audit failures.
    pub async fn cancel_unheard(&self) -> Result<usize, RequestError> {
        let cancelled = self.cancel_each_unheard().await;
        if cancelled.is_err() {
            self.listening.begin_again();
        }
        cancelled
    }

    async fn cancel_each_unheard(&self) -> Result<usize, RequestError> {
        let read_back = self
            .listening
            .read_back
            .get_or_try_init(|| self.read_back());
        read_back.await?;
        let mut cancelled = 0;
        for id in self.listening.unheard() {
            let this = self.clone();
            let ended = detached(&self.background, async move {
                this.cancel_if_unheard(&id).await
            });
            cancelled += usize::from(ended.await?);
        }
        Ok(cancelled)
    }

    /// Begin the time again for the requests that were listened to before this start.
    async fn read_back(&self) -> Result<(), RequestError> {
        let rows = sqlx::query("SELECT id FROM requests WHERE status = 'pending' AND listened")
            .fetch_all(&self.pool)
            .await?;
        let mut heard = locked(&self.listening.heard);
        for row in &rows {
            // Nobody can wait for one whose id is damaged: it stays until its deadline.
            if let Ok(id) = parse::<Id>(row, "id") {
                heard.entry(id).or_insert_with(|| Heard::quiet(true));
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

    async fn cancel_unheard_once(&self, log: Log, id: &Id) -> Result<bool, RequestError> {
        let now = self.clock.now();
        let mut tx = begin(&self.pool).await?;
        let cancelled = sqlx::query(
            "UPDATE requests SET status = 'cancelled', error = $1, decided_at = $2 \
             WHERE id = $3 AND status = 'pending'",
        )
        .bind(UNHEARD)
        .bind(now)
        .bind(id.as_str())
        .execute(&mut *tx)
        .await?;
        if cancelled.rows_affected() == 0 {
            return Ok(false);
        }
        let event = AuditEvent::RequestUnheard { id: id.clone() };
        let entries = commit_ending(&log, tx, vec![event], now).await?;
        self.settle_entries(&entries).await;
        self.publish_ended(id);
        Ok(true)
    }
}
