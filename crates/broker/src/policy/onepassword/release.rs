//! Release signing items and the release App items, read from 1Password Connect.

use std::time::Duration;

use futures_util::{StreamExt as _, TryStreamExt as _};
use ssh_key::PublicKey;
use warden_broker_proto::release::RepoName;

use super::{
    CA_TAG, GITHUB_APP_TAG, ItemSummary, KeyItem, OnePasswordConnect, RELEASE_APP_TAG,
    RELEASE_SIGNING_TAG, SecretField, app_owner, check_id, with_tag,
};
use crate::policy::release_app::parse_item as parse_release_app;
use crate::policy::release_signing::{
    parse_item as parse_release_signing, parse_key as parse_release_key,
};
use crate::policy::{
    CaKey, CommitSigningKey, PolicyError, ReleaseAppKey, ReleaseSigningKey, check_distinct,
};

/// The most release signing items read from Connect at once.
const ITEMS_AT_ONCE: usize = 4;

/// The longest the reads for one commit signature may take together. Each request has
/// its own timeout, but a slow Connect could answer each just within it: the agent's
/// client gives up after 50 seconds, and must hear the refusal before. The reads for
/// the approval of a commit signing request and a native controller's have it too, each
/// of its own.
const COMMIT_READ_LIMIT: Duration = Duration::from_secs(20);

/// What one item list gave for a commit signature.
pub(super) struct CommitKeys {
    /// The commit signing key.
    pub(super) key: CommitSigningKey,
    /// The SSH CA key: `None` if it was not asked for or there is none.
    pub(super) ca: Option<Result<CaKey, PolicyError>>,
    /// The public half of every release signing key.
    pub(super) release: Result<Vec<PublicKey>, PolicyError>,
}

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
        let items = self.summaries().await?;
        let keys = self
            .each_release_signing_item(&items, parse_release_signing)
            .await?;
        // No release key, nothing that could collide with another key: the commit
        // signing key and the CA have their own checks.
        if keys.is_empty() {
            return Ok(keys);
        }
        let commit_signing = match self.commit_signing_key_among(&items).await {
            Ok(key) => Some(key),
            Err(PolicyError::NoCommitSigningKey) => None,
            Err(PolicyError::CommitSigningKey(_)) => {
                return Err(PolicyError::ReleaseKey(
                    "the commit signing key cannot be read, so nothing says the release keys are different keys; fix it first".to_owned(),
                ));
            }
            Err(e) => return Err(e),
        };
        let ca = if with_tag(&items, CA_TAG)?.is_empty() {
            None
        } else {
            match self.ssh_ca_among(&items).await {
                Ok(ca) => Some(ca),
                Err(PolicyError::Ca(_)) => {
                    return Err(PolicyError::ReleaseKey(
                        "the SSH CA cannot be read, so nothing says the release keys are different keys; fix the CA first".to_owned(),
                    ));
                }
                Err(e) => return Err(e),
            }
        };
        check_distinct(
            &keys,
            commit_signing.as_ref(),
            ca.as_ref().map(CaKey::public_key),
        )
        .map_err(PolicyError::ReleaseKey)?;
        Ok(keys)
    }

    /// The commit signing key and the keys to compare it with, the SSH CA key only if
    /// `with_ca`, all from one item list. Gives up after [`COMMIT_READ_LIMIT`].
    pub(super) async fn keys_for_a_commit(&self, with_ca: bool) -> Result<CommitKeys, PolicyError> {
        let read = async {
            let items = self.summaries().await?;
            let ca = async {
                match with_ca.then(|| with_tag(&items, CA_TAG)) {
                    None => None,
                    Some(Ok(tagged)) if tagged.is_empty() => None,
                    Some(Ok(_)) => Some(self.ssh_ca_among(&items).await),
                    Some(Err(e)) => Some(Err(e)),
                }
            };
            // A commit signing key that cannot be read ends this without waiting for
            // the other keys.
            let (key, (ca, release)) =
                tokio::try_join!(self.commit_signing_key_among(&items), async {
                    Ok(tokio::join!(ca, self.release_public_keys_among(&items)))
                })?;
            Ok(CommitKeys { key, ca, release })
        };
        tokio::time::timeout(COMMIT_READ_LIMIT, read)
            .await
            .unwrap_or_else(|_| {
                Err(PolicyError::Unavailable(format!(
                    "1Password Connect took more than {} s to give the signing keys",
                    COMMIT_READ_LIMIT.as_secs()
                )))
            })
    }

    /// The public half of the key of every release signing item among `items`.
    pub(super) async fn release_public_keys_among(
        &self,
        items: &[ItemSummary],
    ) -> Result<Vec<PublicKey>, PolicyError> {
        self.each_release_signing_item(items, |title, fields| {
            parse_release_key(title, fields).map(|key| key.public_key().clone())
        })
        .await
    }

    /// What `parse` makes of the title and fields of every release signing item among
    /// `items`, in their order. One it refuses fails the lot.
    async fn each_release_signing_item<T: Send>(
        &self,
        items: &[ItemSummary],
        parse: impl Fn(&str, &[SecretField]) -> Result<T, String> + Sync,
    ) -> Result<Vec<T>, PolicyError> {
        let summaries = with_tag(items, RELEASE_SIGNING_TAG)?;
        let reads: Vec<_> = summaries
            .iter()
            .map(|summary| self.release_signing_item(summary, &parse))
            .collect();
        futures_util::stream::iter(reads)
            .buffered(ITEMS_AT_ONCE)
            .try_collect()
            .await
    }

    /// What `parse` makes of one release signing item.
    async fn release_signing_item<T>(
        &self,
        summary: &ItemSummary,
        parse: &(impl Fn(&str, &[SecretField]) -> Result<T, String> + Sync),
    ) -> Result<T, PolicyError> {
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
        parse(&summary.title, &item.fields).map_err(PolicyError::ReleaseKey)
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

    /// The id and key of every agents' App among `items`, to tell a release App or the
    /// issuer's key from them. Nothing else of their items is read, so nothing else in one
    /// refuses a release.
    pub(super) async fn agent_app_keys_among(
        &self,
        items: &[ItemSummary],
    ) -> Result<Vec<ReleaseAppKey>, PolicyError> {
        let unreadable = || {
            PolicyError::ReleaseApp(
                "the agents' GitHub App cannot be read, so nothing says the release App is another App; fix it first".to_owned(),
            )
        };
        let mut apps = Vec::new();
        for summary in with_tag(items, GITHUB_APP_TAG)? {
            check_id(&summary.id)?;
            let body = self.vault_bytes(&["items", &summary.id]).await?;
            let item: KeyItem = serde_json::from_slice(&body).map_err(|_| unreadable())?;
            drop(body);
            // An App is an id and a key in both kinds of item.
            apps.push(parse_release_app(&summary.title, &item.fields).map_err(|_| unreadable())?);
        }
        Ok(apps)
    }

    /// Check every mapping before selecting one. No order-dependent fallback. An App
    /// that is also an agents' App fails them all: agents' tokens would come from the
    /// App that may bypass a tag ruleset.
    pub(crate) async fn release_apps(
        &self,
    ) -> Result<Vec<(Option<String>, ReleaseAppKey)>, PolicyError> {
        let items = self.summaries().await?;
        if with_tag(&items, RELEASE_APP_TAG)?.is_empty() {
            return Err(PolicyError::NoReleaseApp);
        }
        let agent_apps = self.agent_app_keys_among(&items).await?;
        self.release_apps_among(&items, &agent_apps).await
    }

    /// The release Apps among `items`, none of which may be one of `agent_apps`.
    pub(super) async fn release_apps_among(
        &self,
        items: &[ItemSummary],
        agent_apps: &[ReleaseAppKey],
    ) -> Result<Vec<(Option<String>, ReleaseAppKey)>, PolicyError> {
        let summaries = with_tag(items, RELEASE_APP_TAG)?;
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
            if agent_apps.iter().any(|agent| app.is_agents_app(agent)) {
                return Err(PolicyError::ReleaseApp(format!(
                    "item \"{}\": this is also the agents' GitHub App (the same App id or private key); releases need a second App",
                    summary.title
                )));
            }
            apps.push((owner, app));
        }
        Ok(apps)
    }
}
