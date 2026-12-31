//! Access policy: which SSH targets and API secrets exist, and the SSH CA
//! key, sourced from a secret backend: 1Password Connect, the recommended one,
//! or files on the broker's host ([`local`]), which is weaker.

use std::fmt;

use async_trait::async_trait;
use sha2::{Digest as _, Sha256};
use ssh_key::{Algorithm, HashAlg, PrivateKey, PublicKey};
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{SecretName, TargetName, UnixUser};
use zeroize::Zeroizing;

use crate::issuer::Issuer;

mod api;
mod aws;
mod commit_signing_key;
mod github_app;
mod listing;
pub mod local;
mod nomad;
pub use nomad::{NomadManagement, NomadTarget};

/// Material resolved alongside a policy for a single approved call.
pub enum ApiTransport {
    /// A credential injected into an ordinary HTTP request.
    Header(SecretValue),
    /// A fixed Nomad query returning validated names, states and counts.
    NomadHealth(Box<NomadTarget>),
    /// Owner-approved Nomad API scope with a fresh client token per call.
    NomadApi(Box<NomadTarget>),
}
pub mod cloudflare;
pub mod onepassword;
mod release_app;
mod release_signing;
mod tailscale;

pub use aws::AwsTarget;
pub use tailscale::TailscaleTarget;
pub(crate) use tailscale::is_identity_id;

pub use api::{AllowedMethods, ApiScope, ApiSecretPolicy, ValueFormat, is_reserved_header};
pub(crate) use api::{
    check_path_prefix, folded_header_name, is_header_text, is_known_method, methods_label,
    parse_method,
};
pub(crate) use commit_signing_key::compare_with_release_keys;
pub use commit_signing_key::{
    CA_UNREADABLE, CommitSigner, CommitSigningKey, CommitSigningPolicy, CommitSigningProbe,
    RELEASE_UNREADABLE, SAME_AS_CA, SAME_AS_RELEASE, check_separate_from_other_keys,
};
pub use github_app::{
    AccountProbe, GithubAppKey, GithubAppProbe, GithubPermissionPolicy, GithubTokenPolicy,
};
pub(crate) use github_app::{MIN_MODULUS_BYTES, parse_rsa_key, rsa_key_digest};
pub use listing::Listing;
pub use local::{LocalBackend, LocalProbe};
pub use onepassword::{CaProbe, ItemsProbe, OnePasswordConnect, Removal, VaultProbe};
pub use release_app::{ReleaseAppKey, ReleaseAppProbe};
pub use release_signing::{ManifestSpec, ReleaseSigningKey, ReleaseSigningProbe, check_distinct};
pub(crate) use release_signing::{TAG_NAMESPACE, Tagger};

/// How warden grants access to an SSH target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshMode {
    /// The target trusts the warden CA; warden signs a short-lived certificate.
    Cert,
    /// Warden relays the connection itself.
    Relay,
}

impl SshMode {
    /// The item's spelling: `cert` or `relay`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cert => "cert",
            Self::Relay => "relay",
        }
    }
}

/// An SSH target as defined by its 1Password item.
#[derive(Debug, Clone)]
pub struct SshTarget {
    /// Target name (the item title).
    pub name: TargetName,
    /// Host name or IP address, without brackets or port.
    pub host: String,
    /// TCP port, 22 unless the address says otherwise.
    pub port: u16,
    /// Access mode.
    pub mode: SshMode,
    /// Unix users that may be requested.
    pub users: Vec<UnixUser>,
    /// Public host keys of the target (any OpenSSH algorithm).
    pub host_keys: Vec<PublicKey>,
    /// Whether `warden list` shows this target. Never part of the digest.
    pub listing: Listing,
}

impl SshTarget {
    /// Lowercase hex SHA-256 over where and how this target sends a
    /// connection: the mode (a certificate for the agent, or the broker's
    /// relay logging in with its own credential), host, port and the set of
    /// host keys (by SHA-256 key fingerprint, sorted, so key order and
    /// comments do not matter). Every part is length-prefixed, so distinct
    /// destinations cannot collide by concatenation.
    #[must_use]
    pub fn destination_digest(&self) -> String {
        let keys = self.host_key_fingerprints();
        let port = self.port.to_string();
        digest_parts(
            [self.mode.as_str(), self.host.as_str(), port.as_str()]
                .into_iter()
                .chain(keys.iter().map(String::as_str)),
        )
    }

    /// The SHA-256 fingerprint of each host key, sorted and without duplicates.
    pub(crate) fn host_key_fingerprints(&self) -> Vec<String> {
        let mut keys: Vec<String> = self
            .host_keys
            .iter()
            .map(|k| k.fingerprint(HashAlg::Sha256).to_string())
            .collect();
        keys.sort_unstable();
        keys.dedup();
        keys
    }
}

/// Feed length-prefixed parts into a SHA-256 and return lowercase hex, so
/// distinct part lists cannot collide by concatenation.
fn digest_parts<'a>(parts: impl IntoIterator<Item = &'a str>) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(u64::try_from(part.len()).unwrap_or(u64::MAX).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    hex::encode(hasher.finalize())
}

/// An API secret value, wiped on drop and never printed.
pub struct SecretValue(Zeroizing<String>);

impl SecretValue {
    /// Wrap a secret value.
    #[must_use]
    pub fn new(value: Zeroizing<String>) -> Self {
        Self(value)
    }

    /// The secret, for building the outbound header.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue(<redacted>)")
    }
}

/// The credential warden logs in to a relay target with, from the target's
/// 1Password item. Never printed; wiped on drop.
///
/// Zeroization is best effort, as for [`CaKey`]: the key text and the
/// password live in `Zeroizing` buffers, and the HTTP body and field values
/// they were read from are wiped when the fetch returns. Accepted residual:
/// the copies inside reqwest/hyper receive buffers, `serde_json`'s unescape
/// scratch space, and the PEM/base64/DER decoders' intermediate buffers are
/// not wiped.
pub enum RelayCredential {
    /// An unencrypted Ed25519 private key, normalised to OpenSSH format
    /// whatever format (OpenSSH or PKCS#8) the item held it in.
    Key(Zeroizing<String>),
    /// A password, verbatim.
    Password(Zeroizing<String>),
}

impl fmt::Debug for RelayCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Key(_) => "RelayCredential::Key(<redacted>)",
            Self::Password(_) => "RelayCredential::Password(<redacted>)",
        })
    }
}

/// What the broker logs in to an SSH target with: the target's own credential in relay
/// mode, or the CA key that signs a certificate for it.
#[derive(Debug)]
pub enum LoginSecret {
    /// The credential of a relay target.
    Relay(RelayCredential),
    /// The SSH CA key.
    Ca(Box<CaKey>),
}

/// The error for asking a target that is not in relay mode for its relay
/// credential.
pub(crate) fn not_a_relay_target(item: &str) -> PolicyError {
    PolicyError::Invalid {
        item: item.to_owned(),
        field: "mode".to_owned(),
        reason: "is not \"relay\"; only relay targets have an onward credential".to_owned(),
    }
}

/// A policy lookup failed. Messages name the item and field but never carry
/// secret values.
#[derive(Debug, Clone, thiserror::Error)]
pub enum PolicyError {
    /// No target with that name exists.
    #[error("unknown target \"{0}\"")]
    NotFound(String),
    /// No API secret with that name exists.
    #[error("unknown API secret \"{0}\"")]
    UnknownSecret(String),
    /// An item is present but a field is missing or malformed.
    #[error("item \"{item}\": field \"{field}\": {reason}")]
    Invalid {
        /// Item title.
        item: String,
        /// Field label.
        field: String,
        /// What is wrong.
        reason: String,
    },
    /// The SSH CA item is absent, ambiguous or unusable.
    #[error("SSH CA: {0}")]
    Ca(String),
    /// No commit signing key is configured.
    #[error("no commit signing key is configured")]
    NoCommitSigningKey,
    /// The commit signing key is ambiguous or unusable. Never quotes the key.
    #[error("commit signing key: {0}")]
    CommitSigningKey(String),
    /// No GitHub App is configured.
    #[error("no GitHub App is configured")]
    NoGithubApp,
    /// The GitHub App is ambiguous or unusable. Never quotes the key.
    #[error("GitHub App: {0}")]
    GithubApp(String),
    /// No release signing key is configured for the repository.
    #[error("no release signing key is configured for this repository")]
    NoReleaseKey,
    /// A release signing item is ambiguous or unusable, which fails every
    /// repository. Never quotes the key.
    #[error("release signing key: {0}")]
    ReleaseKey(String),
    /// No release GitHub App is configured.
    #[error("no release GitHub App is configured")]
    NoReleaseApp,
    /// The release GitHub App is ambiguous or unusable. Never quotes the key.
    #[error("release GitHub App: {0}")]
    ReleaseApp(String),
    /// The secret backend could not be reached or answered with an error.
    #[error("secret backend unavailable: {0}")]
    Unavailable(String),
}

/// The SSH CA private key. Ed25519 only; never printed.
///
/// Zeroization is best effort. The parsed key is wiped by
/// `ssh_key::private::Ed25519PrivateKey`'s `Drop` impl (`PrivateKey` does not
/// implement `Zeroize`, so it cannot be wrapped in `Zeroizing`). While the key
/// is fetched, the HTTP body and the PEM field value are held in
/// `Zeroizing` buffers and wiped when `ssh_ca` returns. Accepted residual: the
/// copies inside reqwest/hyper receive buffers, `serde_json`'s unescape scratch
/// space, and the PEM/base64 decoders in `ssh-key`/`pkcs8` are not wiped.
pub struct CaKey(PrivateKey);

impl CaKey {
    /// Wrap a private key, rejecting anything but an unencrypted Ed25519 key.
    ///
    /// # Errors
    /// [`PolicyError::Ca`] if the key is encrypted or not Ed25519.
    pub fn new(key: PrivateKey) -> Result<Self, PolicyError> {
        if key.is_encrypted() {
            return Err(PolicyError::Ca(
                "the key is passphrase-protected; an unencrypted Ed25519 key is required".into(),
            ));
        }
        if key.algorithm() != Algorithm::Ed25519 {
            return Err(PolicyError::Ca(format!(
                "the key is {}, but only Ed25519 keys are accepted",
                key.algorithm()
            )));
        }
        Ok(Self(key))
    }

    /// The private key, for signing certificates.
    #[must_use]
    pub fn private_key(&self) -> &PrivateKey {
        &self.0
    }

    /// The public half, for `TrustedUserCAKeys`.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        self.0.public_key()
    }
}

impl fmt::Debug for CaKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CaKey(<redacted>)")
    }
}

/// Source of targets, API secrets and the CA key. Always reads fresh data.
#[async_trait]
pub trait SecretBackend: Send + Sync + 'static {
    /// Resolve a named AWS role and operator policy, with the issuer that signs for it.
    ///
    /// # Errors
    /// Refuses missing, ambiguous or malformed targets, and an issuer that cannot be used.
    async fn aws_target(&self, name: &TargetName) -> Result<AwsTarget, PolicyError> {
        Err(PolicyError::NotFound(name.to_string()))
    }

    /// Every valid AWS target, in name order, as [`SecretBackend::list_ssh_targets`] lists SSH
    /// targets.
    ///
    /// # Errors
    /// As [`SecretBackend::issuer`] if there is a target, or [`PolicyError::Unavailable`] when
    /// the backend cannot be read.
    async fn list_aws(&self) -> Result<Vec<(TargetName, AwsTarget)>, PolicyError> {
        Ok(Vec::new())
    }

    /// Load warden's own issuer, whose key signs its passes. Only the 1Password backend can
    /// hold one.
    ///
    /// # Errors
    /// [`PolicyError::NotFound`] if none is configured, [`PolicyError::Invalid`] if there are
    /// several or its key is not known to be a key of its own, or
    /// [`PolicyError::Unavailable`].
    async fn issuer(&self) -> Result<Issuer, PolicyError> {
        Err(PolicyError::NotFound("warden:issuer".to_owned()))
    }

    /// Look up a tailnet by name. Only the 1Password backend can hold one.
    ///
    /// # Errors
    /// [`PolicyError::NotFound`], [`PolicyError::Invalid`] or [`PolicyError::Unavailable`].
    async fn tailscale(&self, name: &TargetName) -> Result<TailscaleTarget, PolicyError> {
        Err(PolicyError::NotFound(name.to_string()))
    }

    /// Public Cloudflare catalog bindings. Never fetch issuer credentials to list them.
    ///
    /// # Errors
    /// Returns a policy error for an invalid or ambiguous account binding.
    fn list_cloudflare(
        &self,
    ) -> Result<Vec<warden_broker_proto::offers::CloudflareOffer>, PolicyError> {
        Ok(Vec::new())
    }

    /// The pinned permission fields only. Must not read the secret backend.
    ///
    /// # Errors
    /// Missing, ambiguous or invalid catalog binding.
    fn cloudflare_binding(&self, name: &TargetName) -> Result<cloudflare::Binding, PolicyError> {
        Err(PolicyError::NotFound(name.to_string()))
    }

    /// Read the account and its private issuer, including the current catalog binding.
    async fn cloudflare(&self, name: &TargetName) -> Result<cloudflare::Target, PolicyError> {
        Err(PolicyError::NotFound(name.to_string()))
    }

    /// Whether `origin` is that of Tailscale's API, where every tailnet is and nothing else.
    fn is_tailscale(&self, origin: &str) -> bool {
        origin == tailscale::ORIGIN
    }

    /// Every valid tailnet, in name order, as [`SecretBackend::list_ssh_targets`] lists SSH
    /// targets.
    ///
    /// # Errors
    /// [`PolicyError::Unavailable`] when the backend cannot be read.
    async fn list_tailscale(&self) -> Result<Vec<(TargetName, TailscaleTarget)>, PolicyError> {
        Ok(Vec::new())
    }

    /// Load a dedicated Nomad ACL and TLS identity. Unsupported backends refuse.
    ///
    /// # Errors
    /// Returns a policy error if the target is missing, ambiguous or invalid.
    async fn nomad_target(&self, name: &TargetName) -> Result<NomadTarget, PolicyError> {
        Err(PolicyError::NotFound(name.to_string()))
    }

    /// Resolve a management-only destination outside agent and controller grants.
    ///
    /// # Errors
    /// Refuses missing, unreadable, ambiguous or shared management identities.
    async fn nomad_management(&self, name: &TargetName) -> Result<NomadManagement, PolicyError> {
        Err(PolicyError::NotFound(name.to_string()))
    }

    /// Look up an SSH target by name. The whole item is validated, a relay
    /// target's credential included, but the credential is not returned.
    ///
    /// # Errors
    /// [`PolicyError::NotFound`], [`PolicyError::Invalid`] or
    /// [`PolicyError::Unavailable`].
    async fn ssh_target(&self, name: &TargetName) -> Result<SshTarget, PolicyError>;

    /// Look up a relay target and its onward credential in one read of its
    /// item, only when a relay session is about to start, so the credential
    /// always belongs to the policy it is used with. The item is validated
    /// exactly as by [`SecretBackend::ssh_target`].
    ///
    /// # Errors
    /// As [`SecretBackend::ssh_target`]; [`PolicyError::Invalid`] on field
    /// `mode` if the target is not a relay target.
    async fn relay_target_with_credential(
        &self,
        name: &TargetName,
    ) -> Result<(SshTarget, RelayCredential), PolicyError>;

    /// Look up an SSH target and what to log in to it with, or `None` if `accept`
    /// refuses the target, whose login secret is then not loaded. A backend that has a
    /// list of items reads it once.
    ///
    /// # Errors
    /// As [`SecretBackend::ssh_target`], and then, for a target `accept` took, as
    /// [`SecretBackend::relay_target_with_credential`] or [`SecretBackend::ssh_ca`].
    async fn ssh_target_for_login(
        &self,
        name: &TargetName,
        accept: &(dyn for<'t> Fn(&'t SshTarget) -> bool + Sync),
    ) -> Result<Option<(SshTarget, LoginSecret)>, PolicyError> {
        let target = self.ssh_target(name).await?;
        if !accept(&target) {
            return Ok(None);
        }
        match target.mode {
            SshMode::Relay => {
                let (fresh, credential) = self.relay_target_with_credential(name).await?;
                Ok(accept(&fresh).then_some((fresh, LoginSecret::Relay(credential))))
            }
            SshMode::Cert => {
                let ca = Box::new(self.ssh_ca().await?);
                Ok(Some((target, LoginSecret::Ca(ca))))
            }
        }
    }

    /// Load the SSH CA key.
    ///
    /// # Errors
    /// [`PolicyError::Ca`] or [`PolicyError::Unavailable`].
    async fn ssh_ca(&self) -> Result<CaKey, PolicyError>;

    /// Whether an SSH CA is configured at all, usable or not, without reading its key.
    ///
    /// # Errors
    /// [`PolicyError::Unavailable`].
    async fn has_ssh_ca(&self) -> Result<bool, PolicyError>;

    /// Load the commit signing key.
    ///
    /// # Errors
    /// [`PolicyError::NoCommitSigningKey`] if none is configured,
    /// [`PolicyError::CommitSigningKey`] or [`PolicyError::Unavailable`].
    async fn commit_signing_key(&self) -> Result<CommitSigningKey, PolicyError>;

    /// Whether a commit signing key is configured, without reading it: what an agent
    /// with no grant can cause.
    ///
    /// # Errors
    /// [`PolicyError::Unavailable`].
    async fn has_commit_signing_key(&self) -> Result<bool, PolicyError>;

    /// Load the agent App for the requested repository owner.
    /// Only the 1Password backend can hold one.
    ///
    /// # Errors
    /// [`PolicyError::NoGithubApp`] if none is configured,
    /// [`PolicyError::GithubApp`] or [`PolicyError::Unavailable`].
    async fn github_app(&self, owner: &str) -> Result<GithubAppKey, PolicyError>;

    /// Read the default and the owner's limit on extras. With no owner, report only
    /// a global policy.
    ///
    /// # Errors
    /// [`PolicyError::NoGithubApp`] if none is configured,
    /// [`PolicyError::GithubApp`] naming a field that cannot be used, or
    /// [`PolicyError::Unavailable`].
    async fn github_permissions(
        &self,
        owner: Option<&str>,
    ) -> Result<GithubPermissionPolicy, PolicyError>;

    /// Load the App for `owner`, or `None` if `accept` refuses the permissions
    /// [`SecretBackend::github_permissions`] gives for it. A backend that has a list of
    /// items reads it once.
    ///
    /// # Errors
    /// As [`SecretBackend::github_permissions`], and then, for permissions `accept`
    /// took, as [`SecretBackend::github_app`].
    async fn github_app_if(
        &self,
        owner: &str,
        accept: &(dyn for<'p> Fn(&'p GithubPermissionPolicy) -> bool + Sync),
    ) -> Result<Option<GithubAppKey>, PolicyError> {
        if !accept(&self.github_permissions(Some(owner)).await?) {
            return Ok(None);
        }
        self.github_app(owner).await.map(Some)
    }

    /// Whether a GitHub App is configured, without reading it: what an agent with no
    /// grant can cause.
    ///
    /// # Errors
    /// [`PolicyError::Unavailable`].
    async fn has_github_app(&self) -> Result<bool, PolicyError>;

    /// Load the release signing key of `repository`. Every item tagged for release
    /// signing is read and checked to be kept apart from the others, from the
    /// commit signing key and from the SSH CA key, so one unusable item fails
    /// every repository. Only the 1Password backend can hold one.
    ///
    /// # Errors
    /// [`PolicyError::NoReleaseKey`] if the repository has no item,
    /// [`PolicyError::ReleaseKey`] or [`PolicyError::Unavailable`].
    async fn release_signing(
        &self,
        repository: &RepoName,
    ) -> Result<ReleaseSigningKey, PolicyError>;

    /// The public halves of every release signing key, to compare another key with.
    /// Unlike [`SecretBackend::release_signing`], it reads nothing else of the items
    /// and does not check the keys against one another.
    ///
    /// # Errors
    /// [`PolicyError::ReleaseKey`] if an item's key cannot be read, or
    /// [`PolicyError::Unavailable`].
    async fn release_signing_public_keys(&self) -> Result<Vec<PublicKey>, PolicyError>;

    /// What one commit signature needs: the commit signing key, and what
    /// [`SecretBackend::release_signing_public_keys`] gives to compare it with. A
    /// backend that reads over a network can read both together.
    ///
    /// # Errors
    /// As [`SecretBackend::commit_signing_key`]. A failure to read the release keys
    /// is in the second value.
    async fn commit_signing_key_and_release_keys(
        &self,
    ) -> Result<(CommitSigningKey, Result<Vec<PublicKey>, PolicyError>), PolicyError> {
        let key = self.commit_signing_key().await?;
        let release_keys = self.release_signing_public_keys().await;
        Ok((key, release_keys))
    }

    /// The commit signing key, and what [`check_separate_from_other_keys`] says of it. A
    /// backend that has a list of items reads it once for the three keys.
    ///
    /// # Errors
    /// As [`SecretBackend::commit_signing_key`]. Why the key is not known to be a key of
    /// its own is in the second value, so that the two can be told apart.
    async fn commit_signing_key_compared(
        &self,
    ) -> Result<(CommitSigningKey, Result<(), PolicyError>), PolicyError> {
        let key = self.commit_signing_key().await?;
        let own = check_separate_from_other_keys(self, &key).await;
        Ok((key, own))
    }

    /// The commit signing key, known to be a key of its own.
    ///
    /// # Errors
    /// Both those of [`SecretBackend::commit_signing_key_compared`].
    async fn commit_signing_key_of_its_own(&self) -> Result<CommitSigningKey, PolicyError> {
        let (key, own) = self.commit_signing_key_compared().await?;
        own.map(|()| key)
    }

    /// The policy of the key that [`SecretBackend::commit_signing_key_of_its_own`] gives, and
    /// who signs commits with it, both from one read of its item. The backend reads the private
    /// key to derive the public one, and drops it before this returns.
    ///
    /// # Errors
    /// As [`SecretBackend::commit_signing_key_of_its_own`]. The signer is
    /// [`PolicyError::CommitSigningKey`], naming the field, if the item does not say who
    /// signs, or not in a form that can be used. No reason quotes a field.
    async fn commit_signer_with_policy(
        &self,
    ) -> Result<(CommitSigningPolicy, Result<CommitSigner, PolicyError>), PolicyError>;

    /// The signer of [`SecretBackend::commit_signer_with_policy`].
    ///
    /// # Errors
    /// Both of those of that.
    async fn commit_signer(&self) -> Result<CommitSigner, PolicyError> {
        self.commit_signer_with_policy().await?.1
    }

    /// Load the release App selected by the repository owner. Only the
    /// 1Password backend can hold release Apps.
    ///
    /// # Errors
    /// [`PolicyError::NoReleaseApp`] if none is configured,
    /// [`PolicyError::ReleaseApp`] or [`PolicyError::Unavailable`].
    async fn release_app(&self, repository: &RepoName) -> Result<ReleaseAppKey, PolicyError>;

    /// Look up an API secret's policy by name. The whole item is validated,
    /// the credential included, but its value is not returned.
    ///
    /// # Errors
    /// [`PolicyError::UnknownSecret`], [`PolicyError::Invalid`] or
    /// [`PolicyError::Unavailable`].
    async fn api_secret(&self, name: &SecretName) -> Result<ApiSecretPolicy, PolicyError>;

    /// Resolve the policy and the transport atomically for an agent request.
    ///
    /// # Errors
    /// As for [`Self::api_secret`].
    async fn api_transport(
        &self,
        name: &SecretName,
    ) -> Result<(ApiSecretPolicy, ApiTransport), PolicyError> {
        self.api_secret_with_value(name)
            .await
            .map(|(policy, value)| (policy, ApiTransport::Header(value)))
    }

    /// Look up an API secret's policy and value in one read of its item,
    /// only when a call is about to be made, so the value always belongs to
    /// the policy it is checked against. The item is validated exactly as
    /// by [`SecretBackend::api_secret`].
    ///
    /// # Errors
    /// As [`SecretBackend::api_secret`].
    async fn api_secret_with_value(
        &self,
        name: &SecretName,
    ) -> Result<(ApiSecretPolicy, SecretValue), PolicyError>;

    /// Every valid SSH target, in name order. Items that fail validation, have
    /// an invalid title or share a title are skipped (logged by name only).
    ///
    /// # Errors
    /// [`PolicyError::Unavailable`] when the backend cannot be read.
    async fn list_ssh_targets(&self) -> Result<Vec<SshTarget>, PolicyError>;

    /// As [`SecretBackend::list_ssh_targets`], for API secrets. The values are
    /// read and dropped as by [`SecretBackend::api_secret`].
    ///
    /// # Errors
    /// [`PolicyError::Unavailable`] when the backend cannot be read.
    async fn list_api_secrets(&self) -> Result<Vec<ApiSecretPolicy>, PolicyError>;

    /// Whether at least one release signing item exists, from item summaries;
    /// reads no key.
    ///
    /// # Errors
    /// [`PolicyError::Unavailable`].
    async fn has_release_signing(&self) -> Result<bool, PolicyError>;

    /// Whether a release App item exists, from item summaries; reads no key.
    ///
    /// # Errors
    /// [`PolicyError::Unavailable`].
    async fn has_release_app(&self) -> Result<bool, PolicyError>;
}

#[cfg(test)]
mod tests;
