//! What a test sets on [`FakeBackend`] for releases: the signing keys, the release Apps and
//! their faults.

use super::FakeBackend;
#[cfg(doc)]
use crate::policy::{PolicyError, SecretBackend};
use crate::policy::{ReleaseAppKey, ReleaseSigningKey};

impl FakeBackend {
    /// Add a release signing key for its repository. Like the 1Password backend,
    /// [`SecretBackend::release_signing`] checks all of them together.
    ///
    /// # Panics
    /// If the lock is poisoned.
    #[must_use]
    pub fn with_release_key(self, key: ReleaseSigningKey) -> Self {
        self.add_release_key(key);
        self
    }

    /// Add a release signing key to a backend a broker already holds.
    ///
    /// # Panics
    /// If the lock is poisoned.
    pub fn add_release_key(&self, key: ReleaseSigningKey) {
        self.release_keys
            .lock()
            .expect("keys lock poisoned")
            .push(key);
    }

    /// Replace every release signing key with `key`, as when the owner rotates a
    /// repository's key in 1Password.
    ///
    /// # Panics
    /// If the lock is poisoned.
    pub fn replace_release_keys(&self, key: ReleaseSigningKey) {
        let mut keys = self.release_keys.lock().expect("keys lock poisoned");
        keys.clear();
        keys.push(key);
    }

    /// Set or clear the release GitHub App on a backend a broker already holds.
    ///
    /// # Panics
    /// If the lock is poisoned.
    pub fn set_release_app(&self, app: Option<ReleaseAppKey>) {
        *self.release_app.lock().expect("app lock poisoned") =
            app.into_iter().map(|app| (None, app)).collect();
    }

    /// Replace the release Apps with explicit owner mappings.
    ///
    /// # Panics
    /// If the fake backend lock is poisoned.
    pub fn set_release_accounts(&self, apps: Vec<(&str, ReleaseAppKey)>) {
        *self.release_app.lock().expect("app lock poisoned") = apps
            .into_iter()
            .map(|(name, app)| (Some(name.to_owned()), app))
            .collect();
    }

    /// Make the release signing presence check fail with
    /// [`PolicyError::Unavailable`] carrying `detail` (`None` restores it).
    ///
    /// # Panics
    /// If the lock is poisoned.
    pub fn set_release_signing_outage(&self, detail: Option<&str>) {
        *self
            .release_signing_outage
            .lock()
            .expect("outage lock poisoned") = detail.map(str::to_owned);
    }

    /// Make [`SecretBackend::release_signing_public_keys`] fail with
    /// [`PolicyError::ReleaseKey`] carrying `reason`, as for a malformed item
    /// (`None` restores it).
    ///
    /// # Panics
    /// If the lock is poisoned.
    pub fn set_release_key_problem(&self, reason: Option<&str>) {
        *self
            .release_key_problem
            .lock()
            .expect("problem lock poisoned") = reason.map(str::to_owned);
    }

    /// Make the release App presence check fail with
    /// [`PolicyError::Unavailable`] carrying `detail` (`None` restores it).
    ///
    /// # Panics
    /// If the lock is poisoned.
    pub fn set_release_app_outage(&self, detail: Option<&str>) {
        *self
            .release_app_outage
            .lock()
            .expect("outage lock poisoned") = detail.map(str::to_owned);
    }
}
