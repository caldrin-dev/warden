//! Reading a policy once for several requests that are checked or shown together. A set of
//! many permissions often names the same SSH target, API secret or GitHub App again and
//! again, and each read goes to the secret backend, which everyone shares.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex, PoisonError};

use warden_broker_proto::{SecretName, TargetName};

use super::Requests;
use crate::policy::{
    ApiSecretPolicy, AwsTarget, GithubAppKey, GithubPermissionPolicy, PolicyError, SshTarget,
};

/// What was read so far. It is dropped with the [`Requests`] of [`Requests::reading_once`],
/// and the key of a GitHub App with it.
#[derive(Default)]
pub(super) struct Seen {
    ssh_targets: Kept<TargetName, SshTarget>,
    api_secrets: Kept<SecretName, ApiSecretPolicy>,
    aws_targets: Kept<TargetName, AwsTarget>,
    /// By owner.
    github_apps: Kept<String, GithubAppKey>,
    /// By owner.
    github_permissions: Kept<String, GithubPermissionPolicy>,
}

struct Kept<K, V>(Mutex<HashMap<K, V>>);

impl<K, V> Default for Kept<K, V> {
    fn default() -> Self {
        Self(Mutex::default())
    }
}

impl<K: Eq + Hash + Clone, V: Clone> Kept<K, V> {
    /// What was read of `key` before, else what `read` gives now. A failure is not kept.
    async fn or_read(
        &self,
        key: &K,
        read: impl Future<Output = Result<V, PolicyError>>,
    ) -> Result<V, PolicyError> {
        let known = {
            let kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            kept.get(key).cloned()
        };
        if let Some(value) = known {
            return Ok(value);
        }
        let value = read.await?;
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.clone(), value.clone());
        Ok(value)
    }
}

impl Requests {
    /// These requests, reading each policy at most once. Only for one answer to the agent or
    /// to the owner: what it read does not change any more.
    pub(crate) fn reading_once(&self) -> Self {
        Self {
            seen: Some(Arc::default()),
            ..self.clone()
        }
    }

    pub(super) async fn ssh_policy(&self, target: &TargetName) -> Result<SshTarget, PolicyError> {
        let read = self.backend.ssh_target(target);
        match &self.seen {
            Some(seen) => seen.ssh_targets.or_read(target, read).await,
            None => read.await,
        }
    }

    pub(super) async fn api_policy(
        &self,
        secret: &SecretName,
    ) -> Result<ApiSecretPolicy, PolicyError> {
        let read = self.backend.api_secret(secret);
        match &self.seen {
            Some(seen) => seen.api_secrets.or_read(secret, read).await,
            None => read.await,
        }
    }

    /// For a permission that is asked for ahead and for a rule. A call that is made reads its
    /// target by [`Self::aws_target_for_call`].
    pub(super) async fn aws_policy(&self, target: &TargetName) -> Result<AwsTarget, PolicyError> {
        let read = self.backend.aws_target(target);
        match &self.seen {
            Some(seen) => seen.aws_targets.or_read(target, read).await,
            None => read.await,
        }
    }

    /// The agents' App for the repositories of `owner`.
    pub(super) async fn github_app_of(&self, owner: &str) -> Result<GithubAppKey, PolicyError> {
        let read = self.backend.github_app(owner);
        match &self.seen {
            Some(seen) => seen.github_apps.or_read(&owner.to_owned(), read).await,
            None => read.await,
        }
    }

    /// The permissions that the owner of warden allows for the repositories of `owner`.
    pub(super) async fn github_policy_of(
        &self,
        owner: &str,
    ) -> Result<GithubPermissionPolicy, PolicyError> {
        let read = self.backend.github_permissions(Some(owner));
        match &self.seen {
            Some(seen) => {
                let owner = owner.to_owned();
                seen.github_permissions.or_read(&owner, read).await
            }
            None => read.await,
        }
    }
}
