//! [`FakeBackend`], an in-memory policy backend tests can change at any time.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use getrandom::{SysRng, rand_core::UnwrapErr};
use ssh_key::{Algorithm, PrivateKey, PublicKey};
use url::Url;
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{SecretName, TargetName, UnixUser, Window};
use zeroize::Zeroizing;

use super::{NAS_HOST, PI_HOST};
use crate::policy::{
    ApiSecretPolicy, CaKey, CommitSigningKey, GithubAppKey, GithubPermissionPolicy, Listing,
    PolicyError, RelayCredential, ReleaseAppKey, ReleaseSigningKey, SecretBackend, SecretValue,
    SshMode, SshTarget, ValueFormat, check_distinct, not_a_relay_target,
};

/// An in-memory [`SecretBackend`]: targets (with relay credentials) and API
/// secrets can be changed at any time, the CA key is generated per backend,
/// and target or CA lookups can be made to fail as if the backend were down.
pub struct FakeBackend {
    targets: Mutex<HashMap<String, (SshTarget, Option<RelayCredential>)>>,
    api_secrets: Mutex<HashMap<String, (ApiSecretPolicy, Zeroizing<String>)>>,
    api_swap: Mutex<Option<(ApiSecretPolicy, Zeroizing<String>)>>,
    api_lists: std::sync::atomic::AtomicUsize,
    api_list_hold: Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    ca: PrivateKey,
    commit_signing: Mutex<Option<PrivateKey>>,
    commit_signing_outage: Mutex<Option<String>>,
    commit_signing_reads: std::sync::atomic::AtomicUsize,
    commit_signing_hold: Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    github_app: Mutex<Vec<GithubAppKey>>,
    github_app_outage: Mutex<Option<String>>,
    github_permissions: Mutex<Option<GithubPermissionPolicy>>,
    github_permissions_outage: Mutex<Option<String>>,
    github_app_reads: std::sync::atomic::AtomicUsize,
    github_permission_reads: std::sync::atomic::AtomicUsize,
    release_keys: Mutex<Vec<ReleaseSigningKey>>,
    release_app: Mutex<Vec<(Option<String>, ReleaseAppKey)>>,
    release_signing_outage: Mutex<Option<String>>,
    release_app_outage: Mutex<Option<String>>,
    release_key_problem: Mutex<Option<String>>,
    target_outage: Mutex<Option<String>>,
    ca_outage: Mutex<Option<String>>,
    ca_state: Mutex<CaState>,
    api_outage: Mutex<Option<String>>,
    relay_read_delay: Mutex<Option<Duration>>,
    relay_reads_started: std::sync::atomic::AtomicUsize,
}

/// What [`FakeBackend`] has for an SSH CA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaState {
    /// A usable key.
    Usable,
    /// None configured.
    Absent,
    /// Configured but unusable, as with two items or a malformed key.
    Unusable,
}

impl FakeBackend {
    /// A backend holding [`FakeBackend::pi_target`] and a fresh Ed25519 CA.
    ///
    /// # Panics
    /// If no key can be generated.
    #[must_use]
    pub fn new() -> Self {
        let pi = Self::pi_target();
        Self {
            targets: Mutex::new(HashMap::from([(pi.name.as_str().to_owned(), (pi, None))])),
            api_secrets: Mutex::new(HashMap::new()),
            api_swap: Mutex::new(None),
            api_lists: std::sync::atomic::AtomicUsize::new(0),
            api_list_hold: Mutex::new(None),
            ca: PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519)
                .expect("CA key generation"),
            commit_signing: Mutex::new(Some(
                PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519)
                    .expect("key generation"),
            )),
            commit_signing_outage: Mutex::new(None),
            commit_signing_reads: std::sync::atomic::AtomicUsize::new(0),
            commit_signing_hold: Mutex::new(None),
            github_app: Mutex::new(Vec::new()),
            github_app_outage: Mutex::new(None),
            github_permissions: Mutex::new(None),
            github_permissions_outage: Mutex::new(None),
            github_app_reads: std::sync::atomic::AtomicUsize::new(0),
            github_permission_reads: std::sync::atomic::AtomicUsize::new(0),
            release_keys: Mutex::new(Vec::new()),
            release_app: Mutex::new(Vec::new()),
            release_signing_outage: Mutex::new(None),
            release_app_outage: Mutex::new(None),
            release_key_problem: Mutex::new(None),
            target_outage: Mutex::new(None),
            ca_outage: Mutex::new(None),
            ca_state: Mutex::new(CaState::Usable),
            api_outage: Mutex::new(None),
            relay_read_delay: Mutex::new(None),
            relay_reads_started: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Target `pi`: cert mode, users `alice` and `admin`, max window 1h,
    /// `192.0.2.10:22`, one random host key.
    ///
    /// # Panics
    /// If no key can be generated.
    #[must_use]
    pub fn pi_target() -> SshTarget {
        let host_key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519)
            .expect("host key generation")
            .public_key()
            .clone();
        SshTarget {
            name: TargetName::try_from("pi".to_owned()).expect("valid target name"),
            host: PI_HOST.to_owned(),
            port: 22,
            mode: SshMode::Cert,
            users: ["alice", "admin"]
                .into_iter()
                .map(|u| UnixUser::try_from(u.to_owned()).expect("valid user"))
                .collect(),
            max_window: Window::H1,
            host_keys: vec![host_key],
            listing: Listing::Full,
        }
    }

    /// Target `nas`: relay mode, user `backup`, max window 1h,
    /// `192.0.2.20:22`, one random host key. Not added to any backend by
    /// itself; see [`FakeBackend::set_relay_target`].
    ///
    /// # Panics
    /// If no key can be generated.
    #[must_use]
    pub fn relay_target() -> SshTarget {
        let host_key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519)
            .expect("host key generation")
            .public_key()
            .clone();
        SshTarget {
            name: TargetName::try_from("nas".to_owned()).expect("valid target name"),
            host: NAS_HOST.to_owned(),
            port: 22,
            mode: SshMode::Relay,
            users: vec![UnixUser::try_from("backup".to_owned()).expect("valid user")],
            max_window: Window::H1,
            host_keys: vec![host_key],
            listing: Listing::Full,
        }
    }

    /// Add or replace a target, without a relay credential.
    ///
    /// # Panics
    /// If the lock is poisoned.
    pub fn set_target(&self, target: SshTarget) {
        self.targets
            .lock()
            .expect("targets lock poisoned")
            .insert(target.name.as_str().to_owned(), (target, None));
    }

    /// Add or replace a relay target together with its onward credential.
    ///
    /// # Panics
    /// If the target is not in relay mode or the lock is poisoned.
    pub fn set_relay_target(&self, target: SshTarget, credential: RelayCredential) {
        assert_eq!(target.mode, SshMode::Relay, "not a relay target");
        self.targets
            .lock()
            .expect("targets lock poisoned")
            .insert(target.name.as_str().to_owned(), (target, Some(credential)));
    }

    /// The current definition of target `name`.
    ///
    /// # Panics
    /// If there is no such target or the lock is poisoned.
    #[must_use]
    pub fn target(&self, name: &str) -> SshTarget {
        self.targets
            .lock()
            .expect("targets lock poisoned")
            .get(name)
            .map(|(target, _)| target.clone())
            .expect("no such fake target")
    }

    /// API secret `github`: origin `https://api.example.com`, header
    /// `Authorization: Bearer {{secret}}`, `GET` only, path prefix `/`, no
    /// pinned CA, max window 1h. Not added to any backend by itself.
    ///
    /// # Panics
    /// Never: every part is a valid constant.
    #[must_use]
    pub fn example_api_secret() -> ApiSecretPolicy {
        ApiSecretPolicy {
            name: SecretName::try_from("github".to_owned()).expect("valid secret name"),
            origin: Url::parse("https://api.example.com")
                .expect("valid origin")
                .origin(),
            header: http::header::AUTHORIZATION,
            format: ValueFormat::default(),
            methods: vec![http::Method::GET],
            path_prefix: "/".to_owned(),
            ca_pem: None,
            max_window: Window::H1,
            listing: Listing::Full,
        }
    }

    /// Add or replace an API secret and its value.
    ///
    /// # Panics
    /// If the lock is poisoned.
    pub fn set_api_secret(&self, policy: ApiSecretPolicy, value: &str) {
        self.api_secrets
            .lock()
            .expect("api secrets lock poisoned")
            .insert(
                policy.name.as_str().to_owned(),
                (policy, Zeroizing::new(value.to_owned())),
            );
    }

    /// Remove API secret `name`, as if its item were deleted in 1Password.
    ///
    /// # Panics
    /// If the lock is poisoned.
    pub fn remove_api_secret(&self, name: &str) {
        self.api_secrets
            .lock()
            .expect("api secrets lock poisoned")
            .remove(name);
    }

    /// Make API secret lookups fail with [`PolicyError::Unavailable`]
    /// carrying `detail` (`None` restores them).
    ///
    /// # Panics
    /// If the lock is poisoned.
    pub fn set_api_outage(&self, detail: Option<&str>) {
        *self.api_outage.lock().expect("outage lock poisoned") = detail.map(str::to_owned);
    }

    /// Make the next listing of the API secrets answer, with what it found when it
    /// began, only once the returned sender is used or dropped. Later ones do not
    /// wait.
    ///
    /// # Panics
    /// If the lock is poisoned.
    pub fn hold_next_api_list(&self) -> tokio::sync::oneshot::Sender<()> {
        let (release, held) = tokio::sync::oneshot::channel();
        *self.api_list_hold.lock().expect("hold lock poisoned") = Some(held);
        release
    }

    /// How many times listing the API secrets was tried.
    #[must_use]
    pub fn api_lists(&self) -> usize {
        self.api_lists.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Add or replace an API secret and its value right after the next API
    /// secret read, as if the item were edited in 1Password between two
    /// reads.
    ///
    /// # Panics
    /// If the lock is poisoned.
    pub fn set_api_secret_after_next_read(&self, policy: ApiSecretPolicy, value: &str) {
        *self.api_swap.lock().expect("api swap lock poisoned") =
            Some((policy, Zeroizing::new(value.to_owned())));
    }

    /// Read API secret `name` through `pick`, then apply any change queued
    /// by [`FakeBackend::set_api_secret_after_next_read`].
    fn api_entry<T>(
        &self,
        name: &SecretName,
        pick: impl FnOnce(&(ApiSecretPolicy, Zeroizing<String>)) -> T,
    ) -> Result<T, PolicyError> {
        let poisoned = || PolicyError::Unavailable("fake backend lock poisoned".to_owned());
        Self::outage(&self.api_outage)?;
        let mut secrets = self.api_secrets.lock().map_err(|_| poisoned())?;
        let picked = secrets
            .get(name.as_str())
            .map(pick)
            .ok_or_else(|| PolicyError::UnknownSecret(name.as_str().to_owned()));
        if let Some((policy, value)) = self.api_swap.lock().map_err(|_| poisoned())?.take() {
            secrets.insert(policy.name.as_str().to_owned(), (policy, value));
        }
        picked
    }

    /// The CA's public key.
    #[must_use]
    pub fn ca_public_key(&self) -> &PublicKey {
        self.ca.public_key()
    }

    /// Make target lookups fail with [`PolicyError::Unavailable`] carrying
    /// `detail` (`None` restores them).
    ///
    /// # Panics
    /// If the lock is poisoned.
    pub fn set_target_outage(&self, detail: Option<&str>) {
        *self.target_outage.lock().expect("outage lock poisoned") = detail.map(str::to_owned);
    }

    /// Make CA lookups fail with [`PolicyError::Unavailable`] carrying
    /// `detail` (`None` restores them).
    ///
    /// # Panics
    /// If the lock is poisoned.
    pub fn set_ca_outage(&self, detail: Option<&str>) {
        *self.ca_outage.lock().expect("outage lock poisoned") = detail.map(str::to_owned);
    }

    /// Make commit signing key lookups fail with [`PolicyError::Unavailable`]
    /// carrying `detail` (`None` restores them).
    ///
    /// # Panics
    /// If the lock is poisoned.
    pub fn set_commit_signing_outage(&self, detail: Option<&str>) {
        *self
            .commit_signing_outage
            .lock()
            .expect("outage lock poisoned") = detail.map(str::to_owned);
    }

    /// Replace the commit signing key (`None`: no key is configured).
    ///
    /// # Panics
    /// If the lock is poisoned.
    pub fn set_commit_signing_key(&self, key: Option<PrivateKey>) {
        *self.commit_signing.lock().expect("key lock poisoned") = key;
    }

    /// Make the next commit signing key read answer, with what it found when it
    /// began, only once the returned sender is used or dropped. Later reads do not
    /// wait.
    ///
    /// # Panics
    /// If the lock is poisoned.
    pub fn hold_next_commit_signing_read(&self) -> tokio::sync::oneshot::Sender<()> {
        let (release, held) = tokio::sync::oneshot::channel();
        *self.commit_signing_hold.lock().expect("hold lock poisoned") = Some(held);
        release
    }

    /// How many times reading the commit signing private key was tried.
    #[must_use]
    pub fn commit_signing_reads(&self) -> usize {
        self.commit_signing_reads
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Make GitHub App lookups fail with [`PolicyError::Unavailable`] carrying
    /// `detail` (`None` restores them).
    ///
    /// # Panics
    /// If the lock is poisoned.
    pub fn set_github_app_outage(&self, detail: Option<&str>) {
        *self.github_app_outage.lock().expect("outage lock poisoned") = detail.map(str::to_owned);
    }

    /// Make only the read of the App's permission policy (the owner's default and
    /// allowlist) fail with [`PolicyError::Unavailable`] carrying `detail`, while the
    /// App's key still reads (`None` restores it).
    ///
    /// # Panics
    /// If the lock is poisoned.
    pub fn set_github_permissions_outage(&self, detail: Option<&str>) {
        *self
            .github_permissions_outage
            .lock()
            .expect("outage lock poisoned") = detail.map(str::to_owned);
    }

    /// Replace the GitHub App (`None`: none is configured, which is the default).
    ///
    /// # Panics
    /// If the lock is poisoned.
    pub fn set_github_app(&self, app: Option<GithubAppKey>) {
        *self.github_app.lock().expect("app lock poisoned") = app.into_iter().collect();
    }

    /// Configure explicit accounts for integration tests.
    ///
    /// # Panics
    /// If the fake backend lock is poisoned.
    pub fn set_github_accounts(&self, accounts: Vec<(&str, GithubAppKey)>) {
        *self.github_app.lock().expect("app lock poisoned") = accounts
            .into_iter()
            .map(|(owner, mut app)| {
                app.owner = Some(owner.to_owned());
                app
            })
            .collect();
    }

    fn selected_app(&self, owner: Option<&str>) -> Result<GithubAppKey, PolicyError> {
        let mut app = self
            .github_app
            .lock()
            .map_err(|_| PolicyError::Unavailable("fake backend lock poisoned".to_owned()))?
            .iter()
            .find(|app| {
                app.owner.as_ref().is_none_or(|account| {
                    owner.is_some_and(|name| name.eq_ignore_ascii_case(account))
                })
            })
            .cloned()
            .ok_or(PolicyError::NoGithubApp)?;
        if let Some(policy) = self
            .github_permissions
            .lock()
            .map_err(|_| PolicyError::Unavailable("fake backend lock poisoned".to_owned()))?
            .clone()
        {
            app = app.with_permissions(policy);
        }
        Ok(app)
    }

    /// Replace what [`SecretBackend::github_permissions`] answers (`None`: the
    /// permissions of the configured App, which is the default).
    ///
    /// # Panics
    /// If the lock is poisoned.
    pub fn set_github_permissions(&self, permissions: Option<GithubPermissionPolicy>) {
        *self
            .github_permissions
            .lock()
            .expect("permissions lock poisoned") = permissions;
    }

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

    /// How many times the GitHub App has been read, with its key.
    #[must_use]
    pub fn github_app_reads(&self) -> usize {
        self.github_app_reads
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// How many times the GitHub App's item has been read: as
    /// [`FakeBackend::github_app_reads`], or only for its permissions or their default.
    #[must_use]
    pub fn github_item_reads(&self) -> usize {
        self.github_app_reads()
            + self
                .github_permission_reads
                .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The SSH CA's private key, to configure the same key for something else.
    #[must_use]
    pub fn ca_private_key(&self) -> PrivateKey {
        self.ca.clone()
    }

    /// The commit signing key's public half.
    ///
    /// # Panics
    /// If the lock is poisoned or no key is configured.
    #[must_use]
    pub fn commit_signing_public_key(&self) -> PublicKey {
        self.commit_signing
            .lock()
            .expect("key lock poisoned")
            .as_ref()
            .expect("a commit signing key")
            .public_key()
            .clone()
    }

    /// The commit signing key's private half, so that a test can look for it in
    /// what the broker wrote.
    ///
    /// # Panics
    /// If the lock is poisoned or no key is configured.
    #[must_use]
    pub fn commit_signing_private_key(&self) -> PrivateKey {
        self.commit_signing
            .lock()
            .expect("key lock poisoned")
            .clone()
            .expect("a commit signing key")
    }

    /// Say whether the SSH CA is there, and usable.
    ///
    /// # Panics
    /// If the lock is poisoned.
    pub fn set_ca_state(&self, state: CaState) {
        *self.ca_state.lock().expect("CA state lock poisoned") = state;
    }

    /// Make every read of a relay target with its credential take `delay`
    /// before answering, as a slow secret backend would (`None` restores
    /// them).
    ///
    /// # Panics
    /// If the lock is poisoned.
    pub fn set_relay_read_delay(&self, delay: Option<Duration>) {
        *self.relay_read_delay.lock().expect("delay lock poisoned") = delay;
    }

    /// How many reads of a relay target with its credential have begun.
    #[must_use]
    pub fn relay_reads_started(&self) -> usize {
        self.relay_reads_started
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    fn outage(slot: &Mutex<Option<String>>) -> Result<(), PolicyError> {
        match slot
            .lock()
            .map_err(|_| PolicyError::Unavailable("fake backend lock poisoned".to_owned()))?
            .as_ref()
        {
            Some(detail) => Err(PolicyError::Unavailable(detail.clone())),
            None => Ok(()),
        }
    }
}

impl Default for FakeBackend {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl SecretBackend for FakeBackend {
    async fn ssh_target(&self, name: &TargetName) -> Result<SshTarget, PolicyError> {
        Self::outage(&self.target_outage)?;
        self.targets
            .lock()
            .map_err(|_| PolicyError::Unavailable("fake backend lock poisoned".to_owned()))?
            .get(name.as_str())
            .map(|(target, _)| target.clone())
            .ok_or_else(|| PolicyError::NotFound(name.as_str().to_owned()))
    }

    async fn relay_target_with_credential(
        &self,
        name: &TargetName,
    ) -> Result<(SshTarget, RelayCredential), PolicyError> {
        self.relay_reads_started
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let delay = *self
            .relay_read_delay
            .lock()
            .map_err(|_| PolicyError::Unavailable("fake backend lock poisoned".to_owned()))?;
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        Self::outage(&self.target_outage)?;
        let targets = self
            .targets
            .lock()
            .map_err(|_| PolicyError::Unavailable("fake backend lock poisoned".to_owned()))?;
        let (target, credential) = targets
            .get(name.as_str())
            .ok_or_else(|| PolicyError::NotFound(name.as_str().to_owned()))?;
        if target.mode != SshMode::Relay {
            return Err(not_a_relay_target(name.as_str()));
        }
        let credential = match credential {
            Some(RelayCredential::Key(key)) => RelayCredential::Key(key.clone()),
            Some(RelayCredential::Password(password)) => {
                RelayCredential::Password(password.clone())
            }
            None => {
                return Err(PolicyError::Invalid {
                    item: name.as_str().to_owned(),
                    field: "password".to_owned(),
                    reason: "missing: a relay target needs a credential".to_owned(),
                });
            }
        };
        Ok((target.clone(), credential))
    }

    async fn ssh_ca(&self) -> Result<CaKey, PolicyError> {
        Self::outage(&self.ca_outage)?;
        let state = *self
            .ca_state
            .lock()
            .map_err(|_| PolicyError::Unavailable("fake backend lock poisoned".to_owned()))?;
        match state {
            CaState::Usable => CaKey::new(self.ca.clone()),
            CaState::Absent => Err(PolicyError::Ca("no item is tagged".to_owned())),
            CaState::Unusable => Err(PolicyError::Ca("2 items are tagged".to_owned())),
        }
    }

    async fn has_ssh_ca(&self) -> Result<bool, PolicyError> {
        Self::outage(&self.ca_outage)?;
        let state = *self
            .ca_state
            .lock()
            .map_err(|_| PolicyError::Unavailable("fake backend lock poisoned".to_owned()))?;
        Ok(state != CaState::Absent)
    }

    async fn github_permissions(
        &self,
        owner: Option<&str>,
    ) -> Result<GithubPermissionPolicy, PolicyError> {
        Self::outage(&self.github_app_outage)?;
        Self::outage(&self.github_permissions_outage)?;
        self.github_permission_reads
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(self.selected_app(owner)?.permissions().clone())
    }

    async fn has_github_app(&self) -> Result<bool, PolicyError> {
        Self::outage(&self.github_app_outage)?;
        Ok(!self
            .github_app
            .lock()
            .map_err(|_| PolicyError::Unavailable("fake backend lock poisoned".to_owned()))?
            .is_empty())
    }

    async fn github_app(&self, owner: &str) -> Result<GithubAppKey, PolicyError> {
        Self::outage(&self.github_app_outage)?;
        self.github_app_reads
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.selected_app(Some(owner))
    }

    async fn release_signing(
        &self,
        repository: &RepoName,
    ) -> Result<ReleaseSigningKey, PolicyError> {
        let keys = self
            .release_keys
            .lock()
            .map_err(|_| PolicyError::Unavailable("fake backend lock poisoned".to_owned()))?
            .clone();
        // As the real backend: with no release key there is nothing to collide.
        if keys.is_empty() {
            return Err(PolicyError::NoReleaseKey);
        }
        let commit_signing = match self.commit_signing_key().await {
            Ok(key) => Some(key),
            Err(PolicyError::NoCommitSigningKey) => None,
            Err(PolicyError::CommitSigningKey(_)) => {
                return Err(PolicyError::ReleaseKey(
                    "the commit signing key cannot be read, so nothing says the release keys are different keys; fix it first".to_owned(),
                ));
            }
            Err(e) => return Err(e),
        };
        let ca = if self.has_ssh_ca().await? {
            match self.ssh_ca().await {
                Ok(ca) => Some(ca),
                Err(PolicyError::Ca(_)) => {
                    return Err(PolicyError::ReleaseKey(
                        "the SSH CA cannot be read, so nothing says the release keys are different keys; fix the CA first".to_owned(),
                    ));
                }
                Err(e) => return Err(e),
            }
        } else {
            None
        };
        check_distinct(
            &keys,
            commit_signing.as_ref(),
            ca.as_ref().map(CaKey::public_key),
        )
        .map_err(PolicyError::ReleaseKey)?;
        keys.into_iter()
            .find(|key| key.repository().matches(repository))
            .ok_or(PolicyError::NoReleaseKey)
    }

    async fn release_signing_public_keys(&self) -> Result<Vec<PublicKey>, PolicyError> {
        Self::outage(&self.release_signing_outage)?;
        let problem = self
            .release_key_problem
            .lock()
            .map_err(|_| PolicyError::Unavailable("fake backend lock poisoned".to_owned()))?
            .clone();
        if let Some(reason) = problem {
            return Err(PolicyError::ReleaseKey(reason));
        }
        Ok(self
            .release_keys
            .lock()
            .map_err(|_| PolicyError::Unavailable("fake backend lock poisoned".to_owned()))?
            .iter()
            .map(|key| key.private_key().public_key().clone())
            .collect())
    }

    async fn release_app(&self, repository: &RepoName) -> Result<ReleaseAppKey, PolicyError> {
        Self::outage(&self.release_app_outage)?;
        self.release_app
            .lock()
            .map_err(|_| PolicyError::Unavailable("fake backend lock poisoned".to_owned()))?
            .iter()
            .find_map(|(owner, app)| {
                owner
                    .as_ref()
                    .is_none_or(|name| name.eq_ignore_ascii_case(repository.owner()))
                    .then(|| app.clone())
            })
            .ok_or(PolicyError::NoReleaseApp)
    }

    async fn has_commit_signing_key(&self) -> Result<bool, PolicyError> {
        Self::outage(&self.commit_signing_outage)?;
        Ok(self
            .commit_signing
            .lock()
            .map_err(|_| PolicyError::Unavailable("fake backend lock poisoned".to_owned()))?
            .is_some())
    }

    async fn commit_signing_key(&self) -> Result<CommitSigningKey, PolicyError> {
        let outage = Self::outage(&self.commit_signing_outage);
        let key = self
            .commit_signing
            .lock()
            .map_err(|_| PolicyError::Unavailable("fake backend lock poisoned".to_owned()))?
            .clone();
        let held = self
            .commit_signing_hold
            .lock()
            .map_err(|_| PolicyError::Unavailable("fake backend lock poisoned".to_owned()))?
            .take();
        self.commit_signing_reads
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Some(held) = held {
            // A dropped sender releases the read as well.
            let _ = held.await;
        }
        outage?;
        CommitSigningKey::new(key.ok_or(PolicyError::NoCommitSigningKey)?)
    }

    async fn api_secret(&self, name: &SecretName) -> Result<ApiSecretPolicy, PolicyError> {
        self.api_entry(name, |(policy, _)| policy.clone())
    }

    async fn api_secret_with_value(
        &self,
        name: &SecretName,
    ) -> Result<(ApiSecretPolicy, SecretValue), PolicyError> {
        self.api_entry(name, |(policy, value)| {
            (policy.clone(), SecretValue::new(value.clone()))
        })
    }

    async fn list_ssh_targets(&self) -> Result<Vec<SshTarget>, PolicyError> {
        Self::outage(&self.target_outage)?;
        let mut targets: Vec<SshTarget> = self
            .targets
            .lock()
            .map_err(|_| PolicyError::Unavailable("fake backend lock poisoned".to_owned()))?
            .values()
            .map(|(target, _)| target.clone())
            .collect();
        targets.sort_by(|a, b| a.name.as_str().cmp(b.name.as_str()));
        Ok(targets)
    }

    async fn list_api_secrets(&self) -> Result<Vec<ApiSecretPolicy>, PolicyError> {
        let outage = Self::outage(&self.api_outage);
        let mut secrets: Vec<ApiSecretPolicy> = self
            .api_secrets
            .lock()
            .map_err(|_| PolicyError::Unavailable("fake backend lock poisoned".to_owned()))?
            .values()
            .map(|(policy, _)| policy.clone())
            .collect();
        secrets.sort_by(|a, b| a.name.as_str().cmp(b.name.as_str()));
        let held = self
            .api_list_hold
            .lock()
            .map_err(|_| PolicyError::Unavailable("fake backend lock poisoned".to_owned()))?
            .take();
        self.api_lists
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Some(held) = held {
            // A dropped sender releases the listing as well.
            let _ = held.await;
        }
        outage.map(|()| secrets)
    }

    async fn has_release_signing(&self) -> Result<bool, PolicyError> {
        Self::outage(&self.release_signing_outage)?;
        Ok(!self
            .release_keys
            .lock()
            .map_err(|_| PolicyError::Unavailable("fake backend lock poisoned".to_owned()))?
            .is_empty())
    }

    async fn has_release_app(&self) -> Result<bool, PolicyError> {
        Self::outage(&self.release_app_outage)?;
        Ok(!self
            .release_app
            .lock()
            .map_err(|_| PolicyError::Unavailable("fake backend lock poisoned".to_owned()))?
            .is_empty())
    }
}
