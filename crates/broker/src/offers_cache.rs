//! The answers of `GET /v1/offers/repository/{owner}/{name}`, kept in memory for a
//! few minutes so that repeated `warden prime` runs in one checkout do not each
//! mint a token to ask GitHub. An answer that could not be told is not kept.
//!
//! It also counts, per agent, the questions it could not answer, since each spends
//! the rate limit at GitHub that every agent shares. The count is lost at a restart,
//! which an agent cannot cause.
//!
//! The last answer of `GET /v1/offers`, the same for every agent, is kept here too.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use warden_broker_proto::AgentName;
use warden_broker_proto::offers::{GithubTokenStatus, Offers, ReleaseStatus, RepositoryOffer};
use warden_broker_proto::release::RepoName;

use crate::kept::Kept;
use crate::per_agent::AgentPeriods;

/// The most answers kept at once.
const MAX_ENTRIES: usize = 256;

/// The length of the period [`RepositoryOfferCache::QUESTIONS_PER_HOUR`] counts in.
const HOUR_SECS: u32 = 3600;

/// Recent answers per repository, each with the time it was stored, under the
/// repository's lowercased name: GitHub ignores case.
type Entries = HashMap<String, (i64, RepositoryOffer)>;

/// Recent answers, and how many questions each agent asked that they did not cover.
#[derive(Debug)]
pub struct RepositoryOfferCache {
    entries: Mutex<Entries>,
    /// The questions each agent took in its current hour.
    asked: AgentPeriods,
    /// What `GET /v1/offers` answers, or why the backend could not be read.
    pub(crate) listing: Kept<Result<Offers, String>>,
}

impl Default for RepositoryOfferCache {
    fn default() -> Self {
        Self::new()
    }
}

impl RepositoryOfferCache {
    /// How long an answer is kept, in seconds.
    pub const TTL_SECS: i64 = 300;

    /// How many questions the cache could not answer one agent may ask per hour.
    pub const QUESTIONS_PER_HOUR: u32 = 60;

    /// An empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Mutex::default(),
            asked: AgentPeriods::new(Self::QUESTIONS_PER_HOUR, HOUR_SECS),
            listing: Kept::default(),
        }
    }

    /// Takes one of `agent`'s questions for its current hour, which begins with the
    /// first one. False when it has none left, and then nothing is taken.
    #[must_use]
    pub fn take_question(&self, agent: &AgentName, now: i64) -> bool {
        self.asked.take(agent, now).is_ok()
    }

    /// The cached answer, under the name as given in `repo`, if stored less than
    /// [`Self::TTL_SECS`] before `now`.
    pub fn get(&self, repo: &RepoName, now: i64) -> Option<RepositoryOffer> {
        let entries = self.lock();
        entries
            .get(&key(repo))
            .filter(|(stored, _)| fresh(*stored, now))
            .map(|(_, offer)| RepositoryOffer {
                repository: repo.clone(),
                ..offer.clone()
            })
    }

    /// Stores `offer` unless its `github_token` or `release` is `Unavailable`.
    pub fn put(&self, offer: RepositoryOffer, now: i64) {
        if offer.github_token == GithubTokenStatus::Unavailable
            || offer.release == ReleaseStatus::Unavailable
        {
            return;
        }
        let key = key(&offer.repository);
        let mut entries = self.lock();
        if !entries.contains_key(&key) && entries.len() >= MAX_ENTRIES {
            entries.retain(|_, (stored, _)| fresh(*stored, now));
            if entries.len() >= MAX_ENTRIES {
                let oldest = entries
                    .iter()
                    .min_by_key(|(_, (stored, _))| *stored)
                    .map(|(repo, _)| repo.clone());
                if let Some(oldest) = oldest {
                    entries.remove(&oldest);
                }
            }
        }
        entries.insert(key, (now, offer));
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Entries> {
        // Each step under the lock leaves the map whole, so a panic elsewhere
        // while it was held cannot have left a half-written entry behind.
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn key(repo: &RepoName) -> String {
    repo.as_str().to_ascii_lowercase()
}

/// Whether an answer stored at `stored` may still be given at `now`. One stored
/// "in the future", after the clock went back, is not.
fn fresh(stored: i64, now: i64) -> bool {
    (0..RepositoryOfferCache::TTL_SECS).contains(&now.saturating_sub(stored))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn repo(name: &str) -> RepoName {
        RepoName::try_from(format!("example-org/{name}")).unwrap()
    }

    fn offer(name: &str) -> RepositoryOffer {
        RepositoryOffer {
            repository: repo(name),
            github_permissions: None,
            github_token: GithubTokenStatus::Covered,
            commit_signing: true,
            release: ReleaseStatus::NoKey,
        }
    }

    #[test]
    fn fresh_answer_is_returned() {
        let cache = RepositoryOfferCache::new();
        cache.put(offer("example-repo"), NOW);
        assert_eq!(
            cache.get(&repo("example-repo"), NOW + 299),
            Some(offer("example-repo"))
        );
        assert_eq!(cache.get(&repo("other-repo"), NOW), None);
    }

    #[test]
    fn answer_expires_after_ttl() {
        let cache = RepositoryOfferCache::new();
        cache.put(offer("example-repo"), NOW);
        assert_eq!(cache.get(&repo("example-repo"), NOW + 300), None);
        // Nor is one given after the clock went back.
        assert_eq!(cache.get(&repo("example-repo"), NOW - 1), None);
    }

    #[test]
    fn unavailable_is_not_cached() {
        let cache = RepositoryOfferCache::new();
        let mut github = offer("github");
        github.github_token = GithubTokenStatus::Unavailable;
        let mut release = offer("release");
        release.release = ReleaseStatus::Unavailable;
        cache.put(github, NOW);
        cache.put(release, NOW);
        assert_eq!(cache.get(&repo("github"), NOW), None);
        assert_eq!(cache.get(&repo("release"), NOW), None);
        // The other answers that are not "covered" or "ready" are kept.
        let mut not_covered = offer("not-covered");
        not_covered.github_token = GithubTokenStatus::NotCovered;
        cache.put(not_covered.clone(), NOW);
        assert_eq!(cache.get(&repo("not-covered"), NOW), Some(not_covered));
    }

    #[test]
    fn questions_are_counted_per_agent_and_hour() {
        let cache = RepositoryOfferCache::new();
        let agent = |name: &str| AgentName::try_from(name.to_owned()).unwrap();
        let (bot, other) = (agent("bot"), agent("other"));
        for i in 0..RepositoryOfferCache::QUESTIONS_PER_HOUR {
            assert!(cache.take_question(&bot, NOW + i64::from(i)), "{i}");
        }
        let hour = i64::from(HOUR_SECS);
        assert!(!cache.take_question(&bot, NOW + hour - 1));
        assert!(cache.take_question(&other, NOW + hour - 1));
        // A refused question does not put the next hour off.
        assert!(cache.take_question(&bot, NOW + hour));
    }

    #[test]
    fn map_is_bounded() {
        let cache = RepositoryOfferCache::new();
        let full = i64::try_from(MAX_ENTRIES).unwrap();
        for i in 0..full {
            cache.put(offer(&format!("repo-{i}")), NOW + i);
        }
        // Full and nothing expired: the oldest goes.
        cache.put(offer("newest"), NOW + full);
        assert_eq!(cache.lock().len(), MAX_ENTRIES);
        assert_eq!(cache.get(&repo("repo-0"), NOW + full), None);
        assert!(cache.get(&repo("repo-1"), NOW + full).is_some());
        assert!(cache.get(&repo("newest"), NOW + full).is_some());

        // Full with expired entries: all of them go, and nothing fresh does.
        let later = NOW + RepositoryOfferCache::TTL_SECS + 10;
        cache.put(offer("after-expiry"), later);
        let left = cache.lock().len();
        assert!(left < MAX_ENTRIES, "{left}");
        assert!(cache.get(&repo("after-expiry"), later).is_some());
        assert!(cache.get(&repo("newest"), later).is_some());

        // Replacing an entry that is there drops nothing.
        let before = cache.lock().len();
        cache.put(offer("newest"), later);
        assert_eq!(cache.lock().len(), before);
    }
}
