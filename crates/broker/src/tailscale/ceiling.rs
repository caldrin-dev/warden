//! What the parent identity holds: the most that warden can give a call. Tailscale enforces it
//! whatever warden knows of it. Warden keeps what it last read, to tell the owner and to
//! refuse early what Tailscale would refuse.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

use warden_broker_proto::TargetName;

use super::{Api, Refusal};
use crate::issuer::Issuer;
use crate::policy::{SecretBackend, TailscaleTarget};
use crate::requests::Clock;

/// How often the sweep reads the ceilings, in seconds.
const EVERY_SECS: i64 = 600;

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
        held(scope)
            || held(ALL)
            || scope
                .strip_suffix(READ)
                .is_some_and(|write| held(write) || held(ALL_READ))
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

/// The ceiling of each Tailscale target, as last read. In memory only.
#[derive(Default)]
pub struct Ceilings {
    kept: Mutex<BTreeMap<String, Kept>>,
    /// When the sweep last began to read them.
    begun: Mutex<Option<i64>>,
    /// Held while reading, so that an older answer never replaces a newer one.
    reading: tokio::sync::Mutex<()>,
}

impl Ceilings {
    /// What was last read of the target `name`, if anything was.
    #[must_use]
    pub fn get(&self, name: &TargetName) -> Option<Ceiling> {
        let kept = self.kept();
        kept.get(name.as_str()).map(|kept| kept.ceiling.clone())
    }

    /// Keep `ceiling` for the target `name`, whose destination it was read from.
    pub fn set(&self, name: &TargetName, destination: &str, ceiling: Ceiling) {
        let kept = Kept {
            destination: destination.to_owned(),
            ceiling,
        };
        self.kept().insert(name.as_str().to_owned(), kept);
    }

    /// Read the ceiling of every target of `backend`. One that cannot be read stays as it was,
    /// with its time, unless the target is gone or has another destination.
    pub async fn refresh(&self, backend: &dyn SecretBackend, clock: &dyn Clock) {
        let _reading = self.reading.lock().await;
        let targets = match backend.list_tailscale().await {
            Ok(targets) => targets,
            Err(e) => {
                tracing::warn!(error = %e, "the Tailscale targets could not be read");
                return;
            }
        };
        self.kept().retain(|name, kept| {
            targets
                .iter()
                .any(|(target, now)| target.as_str() == name && now.destination == kept.destination)
        });
        if targets.is_empty() {
            return;
        }
        let issuer = match backend.issuer().await {
            Ok(issuer) => issuer,
            Err(e) => {
                tracing::warn!(error = %e, "no pass for Tailscale can be signed");
                return;
            }
        };
        for (name, target) in &targets {
            match read(target, &issuer, clock).await {
                Ok(ceiling) => self.set(name, &target.destination, ceiling),
                Err(Refusal(status, _)) => tracing::warn!(
                    target_name = %name,
                    status,
                    "what warden may do in Tailscale could not be read"
                ),
            }
        }
    }

    /// Whether the sweep is to read them at `now`: at the first call, and then every ten
    /// minutes. If so, that is noted.
    pub(crate) fn is_due(&self, now: i64) -> bool {
        let mut begun = self.begun.lock().unwrap_or_else(PoisonError::into_inner);
        // A clock that was set back does not put off the next read.
        let due = begun.is_none_or(|last| now < last || now - last >= EVERY_SECS);
        if due {
            *begun = Some(now);
        }
        due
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
}
