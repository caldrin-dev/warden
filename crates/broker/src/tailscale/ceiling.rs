//! What the parent identity holds: the most that warden can give a call. Tailscale enforces it
//! whatever warden knows of it. Warden keeps what it last read, to tell the owner and to
//! refuse early what Tailscale would refuse.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

use warden_broker_proto::TargetName;
use warden_broker_proto::offers::TailscaleOffer;

use super::{Api, Refusal};
use crate::issuer::Issuer;
use crate::policy::{SecretBackend, TailscaleTarget};
use crate::requests::Clock;

/// How often the sweep reads the ceilings, in seconds.
const EVERY_SECS: i64 = TailscaleOffer::REFRESH_SECS;
/// How long after a read that failed it tries again, in seconds.
const RETRY_SECS: i64 = 60;

/// The scope that makes and deletes identities. It is warden's own, for a call that is known to
/// need it only.
const IDENTITIES: &str = "federated_keys";
/// The scopes that hold every other one, and every read.
const ALL: &str = "all";
const ALL_READ: &str = "all:read";
/// What a scope that only reads ends with.
const READ: &str = ":read";

/// The scopes and tags of a parent identity, as Tailscale said at `read_at`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ceiling {
    /// Its scopes.
    pub scopes: BTreeSet<String>,
    /// Its tags.
    pub tags: BTreeSet<String>,
    /// When it was read, Unix seconds.
    pub read_at: i64,
}

impl Ceiling {
    /// Whether a call can be given `scopes` and `tags`.
    ///
    /// # Errors
    /// The first scope or tag that is missing.
    pub fn allows(&self, scopes: &[String], tags: &[String]) -> Result<(), String> {
        let scope = scopes.iter().find(|scope| !self.covers(scope));
        let tag = || tags.iter().find(|tag| !self.tags.contains(*tag));
        match scope.or_else(tag) {
            None => Ok(()),
            Some(missing) => Err(missing.clone()),
        }
    }

    fn covers(&self, scope: &str) -> bool {
        let held = |scope: &str| self.scopes.contains(scope);
        let write = scope.strip_suffix(READ);
        // `:read`, and a read of a read, are no scopes, whatever the parent holds.
        let base = write.unwrap_or(scope);
        !base.is_empty()
            && !base.ends_with(READ)
            && (held(scope)
                || held(ALL)
                || write.is_some_and(|write| held(write) || held(ALL_READ)))
    }

    /// The scope held that gives every other one, or every read, if one is.
    pub(crate) fn broadest(&self) -> Option<&'static str> {
        [ALL, ALL_READ]
            .into_iter()
            .find(|scope| self.scopes.contains(*scope))
    }

    /// Whether the parent can make and delete identities, without which no call can be sent.
    pub(crate) fn makes_identities(&self) -> bool {
        self.covers(IDENTITIES)
    }

    /// The scopes and tags for a call that warden does not know: all of them, except those
    /// that would let it make, delete or read identities. `all` and `all:read` would, so they
    /// are left out, and the owner has to name the other scopes one by one.
    #[must_use]
    pub fn for_unknown(&self) -> (Vec<String>, Vec<String>) {
        let reserved =
            |scope: &str| [IDENTITIES, ALL].contains(&scope.strip_suffix(READ).unwrap_or(scope));
        let scopes = self.scopes.iter().filter(|scope| !reserved(scope));
        (
            scopes.cloned().collect(),
            self.tags.iter().cloned().collect(),
        )
    }
}

/// The ceiling that was last read of a target, and of which destination.
struct Kept {
    destination: String,
    ceiling: Ceiling,
}

/// When the sweep last began to read the ceilings, and how many seconds later it does again.
#[derive(Default)]
struct Round {
    begun: Option<i64>,
    wait: i64,
    /// When there is an identity to delete before that.
    sooner: Option<i64>,
}

/// The ceiling of each Tailscale target, as last read. In memory only.
#[derive(Default)]
pub struct Ceilings {
    kept: Mutex<BTreeMap<String, Kept>>,
    /// The targets that agents asked for calls to, as last read.
    targets: Mutex<BTreeMap<String, TailscaleTarget>>,
    round: Mutex<Round>,
    /// Held while reading, so that an older answer never replaces a newer one.
    reading: tokio::sync::Mutex<()>,
    /// Held while deleting what calls left, so that two sweeps never delete the same.
    pub(super) sweeping: tokio::sync::Mutex<()>,
}

impl Ceilings {
    /// What was last read of the target `name` with `destination`, if anything was. What was
    /// read under that name of another destination is not it.
    #[must_use]
    pub fn get(&self, name: &TargetName, destination: &str) -> Option<Ceiling> {
        let kept = self.kept();
        kept.get(name.as_str())
            .filter(|kept| kept.destination == destination)
            .map(|kept| kept.ceiling.clone())
    }

    /// Keep `ceiling` for the target `name`, whose destination it was read from.
    pub fn set(&self, name: &TargetName, destination: &str, ceiling: Ceiling) {
        let kept = Kept {
            destination: destination.to_owned(),
            ceiling,
        };
        self.kept().insert(name.as_str().to_owned(), kept);
    }

    /// The target `name` as [`Self::keep_target`] last kept it. It can have changed since, so it
    /// tells what a call would be, and never where one goes.
    pub(crate) fn target(&self, name: &TargetName) -> Option<TailscaleTarget> {
        self.targets().get(name.as_str()).cloned()
    }

    /// Keep `target`, which was just read as `name`.
    pub(crate) fn keep_target(&self, name: &TargetName, target: TailscaleTarget) {
        self.targets().insert(name.as_str().to_owned(), target);
    }

    fn targets(&self) -> MutexGuard<'_, BTreeMap<String, TailscaleTarget>> {
        self.targets.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Read the ceiling of every target of `backend`. One that cannot be read stays as it was,
    /// with its time, unless the target is gone or has another destination. The sweep then
    /// tries again sooner.
    pub async fn refresh(&self, backend: &dyn SecretBackend, clock: &dyn Clock) {
        let _reading = self.reading.lock().await;
        let is_whole = self.read_all(backend, clock).await;
        self.round().wait = if is_whole { EVERY_SECS } else { RETRY_SECS };
    }

    /// Read each ceiling. Whether all of them could be read.
    async fn read_all(&self, backend: &dyn SecretBackend, clock: &dyn Clock) -> bool {
        let targets = match backend.list_tailscale().await {
            Ok(targets) => targets,
            Err(e) => {
                tracing::warn!(error = %e, "the Tailscale targets could not be read");
                return false;
            }
        };
        self.kept().retain(|name, kept| {
            targets
                .iter()
                .any(|(target, now)| target.as_str() == name && now.destination == kept.destination)
        });
        if targets.is_empty() {
            return true;
        }
        let issuer = match backend.issuer().await {
            Ok(issuer) => issuer,
            Err(e) => {
                tracing::warn!(error = %e, "no pass for Tailscale can be signed");
                return false;
            }
        };
        let mut is_whole = true;
        for (name, target) in &targets {
            match read(target, &issuer, clock).await {
                Ok(ceiling) => self.set(name, &target.destination, ceiling),
                Err(Refusal { status, .. }) => {
                    is_whole = false;
                    tracing::warn!(
                        target_name = %name,
                        status,
                        "what warden may do in Tailscale could not be read"
                    );
                }
            }
        }
        is_whole
    }

    /// Whether the sweep is to read them at `now`: at the first call, and then ten minutes
    /// after the last time, or one if a ceiling could not be read then, or when
    /// [`Self::sweep_at`] says. If so, that is noted.
    pub(crate) fn is_due(&self, now: i64) -> bool {
        let mut round = self.round();
        // A clock that was set back does not put off the next read.
        let due = round
            .begun
            .is_none_or(|last| now < last || now - last >= round.wait)
            || round.sooner.is_some_and(|at| now >= at);
        if due {
            *round = Round {
                begun: Some(now),
                wait: EVERY_SECS,
                sooner: None,
            };
        }
        due
    }

    /// Have the sweep come at `at` if it would come later. It forgets this once it comes.
    pub(super) fn sweep_at(&self, at: i64) {
        let mut round = self.round();
        round.sooner = Some(round.sooner.map_or(at, |sooner| sooner.min(at)));
    }

    fn round(&self) -> MutexGuard<'_, Round> {
        self.round.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn kept(&self) -> MutexGuard<'_, BTreeMap<String, Kept>> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The ceiling of `target` now.
///
/// # Errors
/// The [`Refusal`] of the token or of the read.
async fn read(
    target: &TailscaleTarget,
    issuer: &Issuer,
    clock: &dyn Clock,
) -> Result<Ceiling, Refusal> {
    let api = Api::new(target, issuer, clock);
    let parent = api.parent().await?;
    api.read(&parent, &target.parent).await
}

#[cfg(test)]
mod tests {
    use super::Ceilings;
    use crate::testkit::{FakeBackend, ManualClock};

    #[test]
    fn the_sweep_reads_at_once_and_then_every_ten_minutes() {
        let ceilings = Ceilings::default();
        for (now, due) in [
            (1000, true),
            (1000, false),
            (1599, false),
            (1600, true),
            (2199, false),
            // Set back, then on from there.
            (500, true),
            (1099, false),
            (1100, true),
        ] {
            assert_eq!(ceilings.is_due(now), due, "{now}");
        }
    }

    #[tokio::test]
    async fn an_identity_to_delete_brings_the_sweep_forward_once() {
        let (ceilings, clock) = (Ceilings::default(), ManualClock::new(1000));
        assert!(ceilings.is_due(1000));
        ceilings.sweep_at(1090);
        ceilings.sweep_at(1060);
        ceilings.sweep_at(1120);
        // A read that ends meanwhile does not put it off.
        ceilings.refresh(&FakeBackend::default(), &clock).await;
        assert!(!ceilings.is_due(1059));
        assert!(ceilings.is_due(1060));
        assert!(!ceilings.is_due(1659));
        assert!(ceilings.is_due(1660));
        // Nor is it later for that.
        ceilings.sweep_at(9000);
        assert!(ceilings.is_due(2260));
    }

    #[tokio::test]
    async fn after_a_failed_read_it_is_due_in_a_minute() {
        let (ceilings, clock) = (Ceilings::default(), ManualClock::new(1000));
        let backend = FakeBackend::default();
        backend.set_tailscale_outage(Some("connect down"));
        assert!(ceilings.is_due(1000));
        ceilings.refresh(&backend, &clock).await;
        assert!(!ceilings.is_due(1059));
        assert!(ceilings.is_due(1060));
        backend.set_tailscale_outage(None);
        ceilings.refresh(&backend, &clock).await;
        assert!(!ceilings.is_due(1120));
        assert!(ceilings.is_due(1660));
    }
}
