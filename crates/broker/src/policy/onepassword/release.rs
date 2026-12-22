//! Release signing items and the release App items, read from 1Password Connect.

use ssh_key::PublicKey;
use warden_broker_proto::release::RepoName;

use super::{
    KeyItem, OnePasswordConnect, RELEASE_APP_TAG, RELEASE_SIGNING_TAG, SecretField, app_owner,
    check_id,
};
use crate::policy::release_app::parse_item as parse_release_app;
use crate::policy::release_signing::{
    parse_item as parse_release_signing, parse_key as parse_release_key,
};
use crate::policy::{PolicyError, ReleaseAppKey, ReleaseSigningKey, SecretBackend, check_distinct};

impl OnePasswordConnect {
    /// Every release signing item, each parsed, and all of them checked to be kept
    /// apart from one another, from the commit signing key and from the SSH CA key.
    /// One unusable item fails the lot: which repository it was meant for cannot be
    /// trusted.
    ///
    /// # Errors
    /// [`PolicyError::ReleaseKey`] naming the item or repositories at fault, or
    /// [`PolicyError::Unavailable`].
    pub async fn release_signing_keys(&self) -> Result<Vec<ReleaseSigningKey>, PolicyError> {
        let keys = self
            .each_release_signing_item(parse_release_signing)
            .await?;
        // No release key, nothing that could collide with another key: the commit
        // signing key and the CA have their own checks.
        if keys.is_empty() {
            return Ok(keys);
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
            ca.as_ref().map(crate::policy::CaKey::public_key),
        )
        .map_err(PolicyError::ReleaseKey)?;
        Ok(keys)
    }

    /// The public half of every release signing item's key.
    pub(super) async fn release_public_keys(&self) -> Result<Vec<PublicKey>, PolicyError> {
        self.each_release_signing_item(|title, fields| {
            parse_release_key(title, fields).map(|key| key.public_key().clone())
        })
        .await
    }

    /// What `parse` makes of the title and fields of every release signing item. One
    /// it refuses fails the lot.
    async fn each_release_signing_item<T>(
        &self,
        parse: impl Fn(&str, &[SecretField]) -> Result<T, String>,
    ) -> Result<Vec<T>, PolicyError> {
        let mut parsed = Vec::new();
        for summary in self.tagged(RELEASE_SIGNING_TAG).await? {
            check_id(&summary.id)?;
            let body = self.vault_bytes(&["items", &summary.id]).await?;
            // Never interpolate the serde error: it can quote a field value.
            let item: KeyItem = serde_json::from_slice(&body).map_err(|_| {
                PolicyError::ReleaseKey(format!(
                    "item \"{}\": unreadable release signing item",
                    summary.title
                ))
            })?;
            drop(body);
            parsed.push(parse(&summary.title, &item.fields).map_err(PolicyError::ReleaseKey)?);
        }
        Ok(parsed)
    }

    /// The release signing key of `repository`, once every item has been checked.
    pub(super) async fn release_signing_for(
        &self,
        repository: &RepoName,
    ) -> Result<ReleaseSigningKey, PolicyError> {
        self.release_signing_keys()
            .await?
            .into_iter()
            .find(|key| key.repository().matches(repository))
            .ok_or(PolicyError::NoReleaseKey)
    }

    /// Check every mapping before selecting one. No order-dependent fallback.
    pub(super) async fn release_apps(
        &self,
    ) -> Result<Vec<(Option<String>, ReleaseAppKey)>, PolicyError> {
        let summaries = self.tagged(RELEASE_APP_TAG).await?;
        if summaries.is_empty() {
            return Err(PolicyError::NoReleaseApp);
        }
        let multiple = summaries.len() > 1;
        let mut apps = Vec::new();
        let mut owners = std::collections::HashSet::new();
        for summary in summaries {
            check_id(&summary.id)?;
            let body = self.vault_bytes(&["items", &summary.id]).await?;
            let item: KeyItem = serde_json::from_slice(&body).map_err(|_| {
                PolicyError::ReleaseApp(format!(
                    "item {}: unreadable release GitHub App item",
                    summary.title
                ))
            })?;
            drop(body);
            let owner = app_owner(&item.fields, multiple).map_err(PolicyError::ReleaseApp)?;
            if let Some(name) = &owner
                && !owners.insert(name.clone())
            {
                return Err(PolicyError::ReleaseApp(
                    "duplicate release App owner".into(),
                ));
            }
            let app =
                parse_release_app(&summary.title, &item.fields).map_err(PolicyError::ReleaseApp)?;
            apps.push((owner, app));
        }
        Ok(apps)
    }
}
