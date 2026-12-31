//! [`FakeBackend`] as the broker reads it: its [`SecretBackend`] implementation.

use async_trait::async_trait;
use ssh_key::PublicKey;
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{SecretName, TargetName};

use super::{CaState, FakeBackend};
use crate::policy::{
    ApiSecretPolicy, AwsTarget, CaKey, CommitSigner, CommitSigningKey, CommitSigningPolicy,
    GithubAppKey, GithubPermissionPolicy, PolicyError, RelayCredential, ReleaseAppKey,
    ReleaseSigningKey, SecretBackend, SecretValue, SshMode, SshTarget, TailscaleTarget,
    check_distinct, not_a_relay_target,
};

#[async_trait]
impl SecretBackend for FakeBackend {
    fn cloudflare_binding(
        &self,
        name: &TargetName,
    ) -> Result<crate::policy::cloudflare::Binding, PolicyError> {
        self.cloudflare
            .lock()
            .unwrap()
            .get(name.as_str())
            .map(|target| target.binding.clone())
            .ok_or_else(|| PolicyError::NotFound(name.to_string()))
    }

    async fn cloudflare(
        &self,
        name: &TargetName,
    ) -> Result<crate::policy::cloudflare::Target, PolicyError> {
        self.cloudflare
            .lock()
            .unwrap()
            .get(name.as_str())
            .cloned()
            .ok_or_else(|| PolicyError::NotFound(name.to_string()))
    }
    async fn aws_target(&self, name: &TargetName) -> Result<AwsTarget, PolicyError> {
        let targets = self.aws.lock().unwrap();
        let found = targets.get(name.as_str()).cloned();
        found.ok_or_else(|| PolicyError::NotFound(name.to_string()))
    }

    async fn list_aws(&self) -> Result<Vec<(TargetName, AwsTarget)>, PolicyError> {
        if let Some(fault) = self.aws_fault.lock().unwrap().clone() {
            return Err(fault);
        }
        let targets = self.aws.lock().unwrap();
        let named = |(name, target): (&String, &AwsTarget)| (name.parse().unwrap(), target.clone());
        Ok(targets.iter().map(named).collect())
    }

    async fn issuer(&self) -> Result<crate::issuer::Issuer, PolicyError> {
        if self.has_issuer.load(std::sync::atomic::Ordering::SeqCst) {
            Ok(crate::testkit::tailscale::issuer())
        } else {
            Err(PolicyError::NotFound("warden:issuer".to_owned()))
        }
    }

    async fn tailscale(&self, name: &TargetName) -> Result<TailscaleTarget, PolicyError> {
        if let Some(left) = self.tailscale_reads_left.lock().unwrap().as_mut() {
            *left = left
                .checked_sub(1)
                .ok_or_else(|| PolicyError::Unavailable("connect down".to_owned()))?;
        }
        let targets = self.list_tailscale().await?;
        let found = targets.into_iter().find(|(target, _)| target == name);
        found
            .map(|(_, target)| target)
            .ok_or_else(|| PolicyError::NotFound(name.to_string()))
    }

    fn is_tailscale(&self, origin: &str) -> bool {
        self.tailscale_origin.lock().unwrap().as_deref() == Some(origin)
    }

    async fn list_tailscale(&self) -> Result<Vec<(TargetName, TailscaleTarget)>, PolicyError> {
        Self::outage(&self.tailscale_outage)?;
        let targets = self.tailscale.lock().unwrap();
        let named =
            |(name, target): (&String, &TailscaleTarget)| (name.parse().unwrap(), target.clone());
        Ok(targets.iter().map(named).collect())
    }

    async fn nomad_management(
        &self,
        name: &TargetName,
    ) -> Result<crate::policy::NomadManagement, PolicyError> {
        let missing = || PolicyError::NotFound(name.to_string());
        let fields = self.nomad.lock().map_err(|_| missing())?;
        if name.as_str() != "cluster" || fields.is_empty() {
            return Err(missing());
        }
        crate::policy::NomadTarget::parse(name, "fixture", None, false, |label| {
            fields.get(label).cloned().ok_or_else(missing)
        })
        .map(crate::policy::NomadManagement)
    }

    async fn ssh_target(&self, name: &TargetName) -> Result<SshTarget, PolicyError> {
        self.policy_read(name.as_str()).await?;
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
        self.while_held().await;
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

    async fn commit_signer_with_policy(
        &self,
    ) -> Result<(CommitSigningPolicy, Result<CommitSigner, PolicyError>), PolicyError> {
        let policy = self.commit_signing_key_of_its_own().await?.policy()?;
        let tagger = self
            .commit_tagger
            .lock()
            .map_err(|_| PolicyError::Unavailable("fake backend lock poisoned".to_owned()))?
            .clone();
        let missing = "item \"commit-signing\": field \"tagger_name\" is missing or empty";
        let signer = CommitSigner::new(policy.clone(), tagger.ok_or_else(|| missing.to_owned()));
        Ok((policy, signer))
    }

    async fn api_secret(&self, name: &SecretName) -> Result<ApiSecretPolicy, PolicyError> {
        self.policy_read(name.as_str()).await?;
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
