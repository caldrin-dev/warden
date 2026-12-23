//! Finding the configured vault's id by its name, and remembering it for a while.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::Deserialize;
use tokio::sync::Mutex;
use tokio::time::Instant;

use super::{FetchError, OnePasswordConnect, check_id, unreadable};
use crate::policy::PolicyError;

/// How long a resolved vault id is used before the name is looked up again, so that
/// a vault the owner renamed or replaced stops serving policy.
const VAULT_ID_LIFETIME: Duration = Duration::from_secs(60);

/// How long after Connect last gave it an id is still used while Connect cannot answer
/// the lookup.
const VAULT_ID_OUTAGE_LIFETIME: Duration = Duration::from_mins(5);

/// How long an id kept through an outage is used before the next lookup, so that each
/// request does not wait for another one to time out.
const VAULT_LOOKUP_RETRY: Duration = Duration::from_secs(15);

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
    resolved: Option<Resolved>,
    last_failure: String,
}

/// A vault id Connect gave for the configured name.
struct Resolved {
    id: String,
    /// When Connect last gave it.
    confirmed: Instant,
    /// Until when it is used without asking Connect again.
    look_up_from: Instant,
}

impl Resolved {
    /// The same id for a little longer, after a lookup that Connect did not answer;
    /// `None` once it was confirmed too long ago.
    fn through_outage(self) -> Option<Self> {
        let now = Instant::now();
        let end = self.confirmed + VAULT_ID_OUTAGE_LIFETIME;
        (now < end).then(|| Self {
            look_up_from: end.min(now + VAULT_LOOKUP_RETRY),
            ..self
        })
    }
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

    /// A recent id other than `stale`, else the answer of a new lookup. An outage
    /// during the lookup says nothing about the vault, so a known id other than `stale`
    /// is used on until [`VAULT_ID_OUTAGE_LIFETIME`] has passed since it was last
    /// confirmed. Any other failure clears the cache. Every caller that was waiting for
    /// a failed lookup shares its outcome: while Connect is down, each trying in turn
    /// would add up their timeouts.
    async fn usable_vault_id(&self, stale: Option<&str>) -> Result<String, PolicyError> {
        let failures_before = self.vault_id.failures.load(Ordering::SeqCst);
        let mut cache = self.vault_id.state.lock().await;
        if let Some(known) = &cache.resolved
            && Instant::now() < known.look_up_from
            && stale != Some(known.id.as_str())
        {
            return Ok(known.id.clone());
        }
        if self.vault_id.failures.load(Ordering::SeqCst) != failures_before {
            return Err(PolicyError::Unavailable(cache.last_failure.clone()));
        }
        let failure = match self.resolve_vault().await {
            Ok(id) => {
                let now = Instant::now();
                cache.resolved = Some(Resolved {
                    id: id.clone(),
                    confirmed: now,
                    look_up_from: now + VAULT_ID_LIFETIME,
                });
                return Ok(id);
            }
            Err(failure) => failure,
        };
        self.vault_id.failures.fetch_add(1, Ordering::SeqCst);
        let kept = match &failure {
            FetchError::Outage(_) => cache.resolved.take().and_then(Resolved::through_outage),
            FetchError::Refused(_) => None,
        };
        let usable = kept
            .as_ref()
            .map(|known| known.id.clone())
            .filter(|id| stale != Some(id.as_str()));
        cache.resolved = kept;
        let error = PolicyError::from(failure);
        cache.last_failure = match &error {
            PolicyError::Unavailable(detail) => detail.clone(),
            other => other.to_string(),
        };
        if usable.is_some() {
            tracing::warn!(error = %error, "vault lookup failed; using its last known id");
        }
        usable.ok_or(error)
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

    async fn resolve_vault(&self) -> Result<String, FetchError> {
        let refused = |detail: String| FetchError::Refused(PolicyError::Unavailable(detail));
        if !self.vault_name_is_usable() {
            return Err(refused("vault name contains unsupported characters".into()));
        }
        let filter = self.vault_filter();
        let body = self
            .get_found(&["v1", "vaults"], &[("filter", &filter)])
            .await?
            .ok_or_else(|| refused("1Password Connect does not know the vault list".into()))?;
        // Never interpolate the serde error itself: it can quote a value.
        let vaults: Vec<Vault> =
            serde_json::from_slice(&body).map_err(|e| FetchError::Refused(unreadable(&e)))?;
        match self.named_vault(vaults) {
            NamedVault::One(vault) => {
                check_id(&vault.id).map_err(FetchError::Refused)?;
                Ok(vault.id)
            }
            NamedVault::Missing => Err(refused(format!("vault \"{}\" not found", self.vault))),
            NamedVault::Ambiguous => Err(refused(format!(
                "more than one vault is named \"{}\"",
                self.vault
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use secrecy::SecretString;
    use url::Url;

    use super::OnePasswordConnect;
    use crate::policy::{PolicyError, SecretBackend as _};

    #[tokio::test(start_paused = true)]
    async fn the_reads_for_a_commit_have_a_deadline_of_their_own() {
        let connect = OnePasswordConnect::new(
            Url::parse("http://127.0.0.1:9").unwrap(),
            SecretString::from("test-token"),
            "Warden".to_owned(),
        )
        .unwrap();
        // A vault lookup that never ends: the paused clock runs to the deadline.
        let _lookup = connect.vault_id.state.lock().await;
        let started = tokio::time::Instant::now();
        let err = connect
            .commit_signing_key_and_release_keys()
            .await
            .unwrap_err();
        assert!(
            matches!(&err, PolicyError::Unavailable(m) if m.contains("more than 20 s")),
            "{err:?}"
        );
        assert_eq!(started.elapsed().as_secs(), 20);
    }
}
