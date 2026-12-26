//! What GitHub last said an App and its installation hold, remembered for a minute at
//! most. One native operation asks for it at each of its checks. Only
//! [`GithubApi::requestable_recently`] reads it: discovery, approval pages and agents'
//! requests ask GitHub each time.
//!
//! It holds permission names and levels, never a credential, and no failure outlives
//! the callers that waited for it.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use warden_broker_proto::github_permissions::PermissionSet;

use super::catalogue::Held;
use super::{GithubApi, MintError};
use crate::policy::GithubAppKey;

/// How long an answer is used, from before GitHub was asked.
pub(super) const LIFETIME: Duration = Duration::from_secs(60);

/// How many answers are remembered. A broker has one for each installation; a changed
/// item leaves its old one behind.
const MAX_ANSWERS: usize = 64;

/// All that the answer depends on, besides the API's origin: a memory belongs to one
/// [`GithubApi`].
#[derive(Clone, PartialEq, Eq, Hash)]
struct Asked {
    app_id: String,
    installation_id: u64,
    /// Of the App's public key.
    key_digest: [u8; 32],
    /// The account the item says the installation is on, which the lookup checks.
    owner: Option<String>,
}

impl Asked {
    fn with(key: &GithubAppKey) -> Self {
        Self {
            app_id: key.app_id().to_owned(),
            installation_id: key.installation_id(),
            key_digest: key.key_digest(),
            owner: key.owner.clone(),
        }
    }
}

#[derive(Default)]
pub(super) struct Memory(Mutex<HashMap<Asked, Arc<Slot>>>);

/// One answer. The state is locked while GitHub is asked, so concurrent callers share
/// one lookup, whether it succeeds or fails.
#[derive(Default)]
struct Slot {
    /// Lookups that failed so far. A caller reads it before it queues on the lock, so
    /// it can tell a lookup that failed while it waited from an older one.
    failures: AtomicU64,
    state: tokio::sync::Mutex<State>,
}

#[derive(Default)]
struct State {
    answer: Option<(Instant, Arc<Held>)>,
    last_failure: Option<MintError>,
}

impl fmt::Debug for Memory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Memory").finish_non_exhaustive()
    }
}

impl Memory {
    fn slots(&self) -> MutexGuard<'_, HashMap<Asked, Arc<Slot>>> {
        // Each step under the lock leaves the map whole.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn slot(&self, asked: Asked) -> Arc<Slot> {
        let mut slots = self.slots();
        if slots.len() >= MAX_ANSWERS && !slots.contains_key(&asked) {
            slots.clear();
        }
        Arc::clone(slots.entry(asked).or_default())
    }

    /// Have the next lookup for this App and installation ask GitHub. One that is
    /// running already is not remembered for later callers.
    fn forget(&self, key: &GithubAppKey) {
        self.slots().retain(|asked, _| {
            asked.app_id != key.app_id() || asked.installation_id != key.installation_id()
        });
    }
}

impl Slot {
    /// The answer that is still recent `at` this time, else what `look_up` finds, and
    /// whether it was remembered.
    async fn recall(
        &self,
        at: Instant,
        look_up: impl Future<Output = Result<Held, MintError>>,
    ) -> Result<(Arc<Held>, bool), MintError> {
        let failures_before = self.failures.load(Ordering::SeqCst);
        let mut state = self.state.lock().await;
        if let Some((asked_at, held)) = &state.answer
            && at.saturating_duration_since(*asked_at) < LIFETIME
        {
            return Ok((Arc::clone(held), true));
        }
        if self.failures.load(Ordering::SeqCst) != failures_before
            && let Some(failure) = &state.last_failure
        {
            return Err(failure.clone());
        }
        state.answer = None;
        match look_up.await {
            Ok(held) => {
                let held = Arc::new(held);
                state.answer = Some((at, Arc::clone(&held)));
                Ok((held, false))
            }
            Err(failure) => {
                state.last_failure = Some(failure.clone());
                self.failures.fetch_add(1, Ordering::SeqCst);
                Err(failure)
            }
        }
    }
}

impl GithubApi {
    /// The permissions agents may request of `key`'s App, by what GitHub said it holds
    /// less than [`LIFETIME`] before `at`, and whether that was remembered. The item's
    /// own limits come with `key` each time.
    pub(crate) async fn requestable_recently(
        &self,
        key: &GithubAppKey,
        now: i64,
        at: Instant,
    ) -> Result<(PermissionSet, bool), MintError> {
        let (mut offered, mut remembered) = self.offered_at(key, now, at).await?;
        // A remembered answer never refuses: ask GitHub once more.
        if remembered && offered.is_err() {
            self.forget_permissions(key);
            (offered, remembered) = self.offered_at(key, now, at).await?;
        }
        Ok((offered?, remembered))
    }

    /// What the answer for `key`'s App, remembered or asked now, offers under the
    /// item's limits, and whether it was remembered. The outer error is GitHub's.
    async fn offered_at(
        &self,
        key: &GithubAppKey,
        now: i64,
        at: Instant,
    ) -> Result<(Result<PermissionSet, MintError>, bool), MintError> {
        let look_up = self.held(key, key.owner.as_deref(), now);
        let slot = self.memory.slot(Asked::with(key));
        let (held, remembered) = slot.recall(at, look_up).await?;
        let offered = async {
            self.describe(key, &held, now)
                .await?
                .requestable(&key.permissions().allowed_extras)
        };
        Ok((offered.await, remembered))
    }

    /// Ask GitHub again at the next [`Self::requestable_recently`] for `key`'s App:
    /// something showed that it may hold other permissions by now.
    pub(crate) fn forget_permissions(&self, key: &GithubAppKey) {
        self.memory.forget(key);
    }
}
