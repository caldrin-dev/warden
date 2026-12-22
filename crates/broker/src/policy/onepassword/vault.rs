//! Finding the configured vault's id by its name, and remembering it for a while.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::Deserialize;
use tokio::sync::Mutex;
use tokio::time::Instant;

use super::{OnePasswordConnect, check_id};
use crate::policy::PolicyError;

/// How long a resolved vault id is used before the name is looked up again, so that
/// a vault the owner renamed or replaced stops serving policy.
const VAULT_ID_LIFETIME: Duration = Duration::from_secs(60);

#[derive(Deserialize)]
pub(super) struct Vault {
    id: String,
    name: String,
}

/// The vaults of one name among those the token sees.
pub(super) enum NamedVault {
    One(Vault),
    Missing,
    /// Several: which one the owner meant cannot be told.
    Ambiguous,
}

/// The resolved vault id. The lock is held while resolving, so concurrent callers
/// share one lookup (single flight), whether it succeeds or fails.
#[derive(Default)]
pub(super) struct VaultId {
    /// Lookups that failed so far. A caller reads it before it queues on the lock,
    /// so it can tell a lookup that failed while it waited from an older one.
    failures: AtomicU64,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    resolved: Option<(String, Instant)>,
    last_failure: String,
}

impl OnePasswordConnect {
    /// The vault id, resolved by name on first use and when the last answer is old.
    ///
    /// # Errors
    /// [`PolicyError::Unavailable`] if the name does not resolve to one vault.
    pub(super) async fn vault_id(&self) -> Result<String, PolicyError> {
        self.usable_vault_id(None).await
    }

    /// Resolve the vault again after Connect answered 404 for `stale`.
    /// Returns the current id, which equals `stale` when the vault still has
    /// it (the 404 was for something else). Callers that saw the same stale
    /// id queue on the lock; the first one resolves and the rest find the
    /// new id already cached.
    ///
    /// # Errors
    /// As [`Self::vault_id`].
    pub(super) async fn refresh_vault_id(&self, stale: &str) -> Result<String, PolicyError> {
        self.usable_vault_id(Some(stale)).await
    }

    /// A recent id other than `stale`, else the answer of a new lookup. A lookup that
    /// fails clears the cache, and every caller that was waiting for it fails too:
    /// while Connect is down, each trying in turn would add up their timeouts.
    async fn usable_vault_id(&self, stale: Option<&str>) -> Result<String, PolicyError> {
        let failures_before = self.vault_id.failures.load(Ordering::SeqCst);
        let mut cache = self.vault_id.state.lock().await;
        if let Some((id, at)) = &cache.resolved
            && at.elapsed() < VAULT_ID_LIFETIME
            && stale != Some(id.as_str())
        {
            return Ok(id.clone());
        }
        if self.vault_id.failures.load(Ordering::SeqCst) != failures_before {
            return Err(PolicyError::Unavailable(cache.last_failure.clone()));
        }
        cache.resolved = None;
        match self.resolve_vault().await {
            Ok(id) => {
                cache.resolved = Some((id.clone(), Instant::now()));
                Ok(id)
            }
            Err(e) => {
                cache.last_failure = match &e {
                    PolicyError::Unavailable(detail) => detail.clone(),
                    other => other.to_string(),
                };
                self.vault_id.failures.fetch_add(1, Ordering::SeqCst);
                Err(e)
            }
        }
    }

    /// A name with a quote or backslash cannot go into a Connect filter.
    pub(super) fn vault_name_is_usable(&self) -> bool {
        !self.vault.contains(['"', '\\'])
    }

    pub(super) fn vault_filter(&self) -> String {
        format!("name eq \"{}\"", self.vault)
    }

    /// The configured vault among `vaults`.
    pub(super) fn named_vault(&self, vaults: Vec<Vault>) -> NamedVault {
        let mut named = vaults.into_iter().filter(|v| v.name == self.vault);
        match (named.next(), named.next()) {
            (None, _) => NamedVault::Missing,
            (Some(vault), None) => NamedVault::One(vault),
            (Some(_), Some(_)) => NamedVault::Ambiguous,
        }
    }

    async fn resolve_vault(&self) -> Result<String, PolicyError> {
        if !self.vault_name_is_usable() {
            return Err(PolicyError::Unavailable(
                "vault name contains unsupported characters".into(),
            ));
        }
        let filter = self.vault_filter();
        let vaults: Vec<Vault> = self.get(&["v1", "vaults"], &[("filter", &filter)]).await?;
        match self.named_vault(vaults) {
            NamedVault::One(vault) => {
                check_id(&vault.id)?;
                Ok(vault.id)
            }
            NamedVault::Missing => Err(PolicyError::Unavailable(format!(
                "vault \"{}\" not found",
                self.vault
            ))),
            NamedVault::Ambiguous => Err(PolicyError::Unavailable(format!(
                "more than one vault is named \"{}\"",
                self.vault
            ))),
        }
    }
}
