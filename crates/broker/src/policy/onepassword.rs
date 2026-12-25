//! [`SecretBackend`] backed by a 1Password Connect server.

use std::time::Duration;

use async_trait::async_trait;
use http::StatusCode;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use ssh_key::PrivateKey;
use url::Url;
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{SecretName, TargetName};
use zeroize::Zeroizing;

use super::commit_signing_key::{compare_with_ca, compare_with_release_keys};
use super::{
    ApiSecretPolicy, CaKey, CommitSigningKey, GithubAppKey, GithubPermissionPolicy, LoginSecret,
    PolicyError, RelayCredential, ReleaseAppKey, ReleaseSigningKey, SecretBackend, SecretValue,
    SshTarget, not_a_relay_target,
};

const TARGET_TAG: &str = "warden:ssh-target";
const CA_TAG: &str = "warden:ssh-ca";

/// Tag of the item holding the commit signing key. Its own item, because a tag
/// signing key would be another one: see `crate::commit_signing`.
const COMMIT_SIGNING_TAG: &str = "warden:commit-signing";
/// Tag of the item holding the GitHub App: its `app_id`, `installation_id` and
/// `private_key` fields, by label.
const GITHUB_APP_TAG: &str = "warden:github-app";
/// Tag of the items holding release signing keys: one per releasing repository.
const RELEASE_SIGNING_TAG: &str = "warden:release-signing";
/// Tag of the item holding the release GitHub App.
const RELEASE_APP_TAG: &str = "warden:github-release-app";
const API_TAG: &str = "warden:api-secret";
const MIN_CREDENTIAL_CHARS: usize = 12;
const CA_FIELD_ID: &str = "private_key";
const TIMEOUT: Duration = Duration::from_secs(5);

mod aws;
mod catalog;
mod item_probe;
mod items;
mod listing;
mod nomad;
mod one_list;
mod probe;
mod provider;
mod release;
mod vault;

use super::github_app::{parse_item as parse_github_app, parse_permission_fields};
pub use aws::{AwsKey, AwsTarget};
pub use item_probe::ItemsProbe;
use items::invalid;
pub(crate) use items::parse_host_port;
pub(super) use items::{
    ApiItem, ItemUrl, SecretField, TargetItem, parse_api_secret, parse_private_key, parse_target,
    required_field, values_by_label,
};
pub use probe::{CaProbe, VaultProbe};
use release::CommitKeys;
use vault::VaultId;

#[derive(Clone, Deserialize)]
struct ItemSummary {
    id: String,
    title: String,
    #[serde(default)]
    tags: Vec<String>,
    /// `ARCHIVED` or `DELETED`; an item in use has none.
    state: Option<String>,
}

impl ItemSummary {
    /// Whether the owner archived or deleted the item. `None` for a state Connect does
    /// not document: nothing says whether such an item is in use.
    fn withdrawn(&self) -> Option<bool> {
        match self.state.as_deref() {
            None | Some("") => Some(false),
            Some("ARCHIVED" | "DELETED") => Some(true),
            Some(_) => None,
        }
    }
}

/// The items of `items` carrying `tag`. An item the owner archived or deleted was
/// withdrawn, so it counts as absent.
///
/// # Errors
/// [`PolicyError::Unavailable`] naming an item whose state is unknown: leaving it out
/// could hide every item without a word.
fn with_tag(items: &[ItemSummary], tag: &str) -> Result<Vec<ItemSummary>, PolicyError> {
    let mut tagged = Vec::new();
    for item in items.iter().filter(|i| i.tags.iter().any(|t| t == tag)) {
        match item.withdrawn() {
            Some(true) => {}
            Some(false) => tagged.push(item.clone()),
            None => {
                return Err(PolicyError::Unavailable(format!(
                    "1Password Connect reports an unknown state for item \"{}\"",
                    item.title.escape_debug()
                )));
            }
        }
    }
    Ok(tagged)
}

/// A GET that Connect did not answer with a body or a 404.
enum FetchError {
    /// No answer, a cut one or a server error: it says nothing about what was asked.
    Outage(String),
    /// Connect refused, as it does a bad token, or could not be asked.
    Refused(PolicyError),
}

impl From<FetchError> for PolicyError {
    fn from(error: FetchError) -> Self {
        match error {
            FetchError::Outage(detail) => Self::Unavailable(detail),
            FetchError::Refused(error) => error,
        }
    }
}

/// Why [`OnePasswordConnect::tagged_key`] found no key.
enum KeyItemError {
    /// No item has the tag.
    Absent,
    /// The item cannot be used. Never quotes it.
    Unusable(String),
    /// Connect could not answer.
    Backend(PolicyError),
}

/// A key item (the CA, the commit signing key, the GitHub App), decoded so that no
/// private-key text lives in a plain `String`.
#[derive(Deserialize)]
struct KeyItem {
    #[serde(default)]
    fields: Vec<SecretField>,
}

/// Agent and release Apps use separate routing tables with identical login rules.
fn app_owner(fields: &[SecretField], multiple: bool) -> Result<Option<String>, String> {
    let fields = values_by_label(fields, &["owner"])
        .map_err(|_| String::from("repeated GitHub App owner field"))?;
    let owner = fields.get("owner").map(|value| value.to_ascii_lowercase());
    if let Some(name) = &owner {
        if RepoName::try_from(format!("{name}/repo")).is_err()
            || name.ends_with('-')
            || name.contains("--")
        {
            return Err(String::from("invalid GitHub App owner"));
        }
    } else if multiple {
        return Err(String::from(
            "each GitHub App needs exactly one owner when several are configured",
        ));
    }
    Ok(owner)
}

/// A GitHub App item as read: its account, its title and its body.
type AppItem = (Option<String>, String, KeyItem);

/// Every App of `items`, each parsed. One that cannot be used fails the lot.
fn apps_among(items: Vec<AppItem>) -> Result<Vec<GithubAppKey>, PolicyError> {
    items
        .into_iter()
        .map(|(account, title, item)| {
            let mut app = parse_github_app(&title, &item.fields)?;
            app.owner = account;
            Ok(app)
        })
        .collect()
}

/// The App of `apps` for `owner`.
fn select_app(apps: Vec<GithubAppKey>, owner: Option<&str>) -> Result<GithubAppKey, PolicyError> {
    apps.into_iter()
        .find(|app| {
            app.owner
                .as_ref()
                .is_none_or(|name| owner.is_some_and(|o| name.eq_ignore_ascii_case(o)))
        })
        .ok_or(PolicyError::NoGithubApp)
}

/// The permissions the item for `owner` configures, once those of every item parse.
/// Does not look at the Apps' keys.
fn permissions_among(
    items: &[AppItem],
    owner: Option<&str>,
) -> Result<GithubPermissionPolicy, PolicyError> {
    let mut selected = None;
    for (account, title, item) in items {
        let permissions = parse_permission_fields(title, &item.fields)?;
        if account
            .as_ref()
            .is_none_or(|name| owner.is_some_and(|o| name.eq_ignore_ascii_case(o)))
        {
            selected = Some(permissions);
        }
    }
    selected.ok_or(PolicyError::NoGithubApp)
}

/// The one item of `items` tagged `tag` and titled `title`; `Ok(None)` if there is
/// none, [`PolicyError::Invalid`] if there are several.
fn titled_among(
    items: &[ItemSummary],
    tag: &str,
    title: &str,
    what: &str,
) -> Result<Option<ItemSummary>, PolicyError> {
    let mut matches: Vec<ItemSummary> = with_tag(items, tag)?
        .into_iter()
        .filter(|i| i.title == title)
        .collect();
    match matches.len() {
        0 => Ok(None),
        1 => Ok(Some(matches.remove(0))),
        _ => Err(invalid(
            title,
            "title",
            &format!("more than one item is tagged as {what} with this title"),
        )),
    }
}

#[derive(Default)]
struct Upstreams {
    request_all: Option<crate::github_app::GithubApi>,
    #[cfg(feature = "testkit")]
    aws_fixture: Option<(String, String)>,
}

/// Reads policy from a 1Password Connect server. Items are fetched on every
/// call; only the vault id is cached, for a minute (five while Connect cannot look it
/// up), and it is resolved again sooner when Connect stops knowing it (the vault was
/// recreated).
pub struct OnePasswordConnect {
    catalog: Option<Box<catalog::Catalog>>,
    upstreams: Box<Upstreams>,
    client: reqwest::Client,
    base: Url,
    token: SecretString,
    vault: String,
    vault_id: Box<VaultId>,
}

impl OnePasswordConnect {
    /// Pin STS and service calls to one local HTTPS fixture.
    #[cfg(feature = "testkit")]
    #[must_use]
    pub fn with_aws_fixture(mut self, server: &crate::testkit::HttpsUpstream) -> Self {
        self.upstreams.aws_fixture = Some((server.origin(), server.ca_pem().to_owned()));
        self
    }
    /// Create a client for `vault` on the Connect server at `url`.
    ///
    /// # Errors
    /// If the TLS backend cannot be initialised, which only happens on a
    /// broken platform configuration.
    pub fn new(url: Url, token: SecretString, vault: String) -> reqwest::Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(TIMEOUT)
            // The token and the secrets it returns go to the configured Connect
            // server only, never to a proxy named in the environment.
            .no_proxy()
            // The bearer token must never follow a redirect to another host.
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            catalog: None,
            upstreams: Box::default(),
            client,
            base: url,
            token,
            vault,
            vault_id: Box::default(),
        })
    }

    /// The URL of an API path on the Connect server.
    fn url(&self, segments: &[&str], query: &[(&str, &str)]) -> Result<Url, PolicyError> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|()| PolicyError::Unavailable("Connect URL cannot be a base".into()))?
            .pop_if_empty()
            .extend(segments);
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        Ok(url)
    }

    /// GET and return the raw body in memory that is wiped on drop, or `Ok(None)` for
    /// a 404, so that callers can tell "not found" from a failure.
    async fn get_found(
        &self,
        segments: &[&str],
        query: &[(&str, &str)],
    ) -> Result<Option<Zeroizing<Vec<u8>>>, FetchError> {
        let url = self.url(segments, query).map_err(FetchError::Refused)?;
        let mut response = self
            .client
            .get(url)
            .bearer_auth(self.token.expose_secret())
            .send()
            .await
            // Strip the URL; the error text is the only thing we surface.
            .map_err(|e| {
                FetchError::Outage(format!(
                    "1Password Connect request failed: {}",
                    e.without_url()
                ))
            })?;
        let status = response.status();
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            let detail = format!("1Password Connect returned HTTP {status}");
            return Err(if status.is_server_error() {
                FetchError::Outage(detail)
            } else {
                FetchError::Refused(PolicyError::Unavailable(detail))
            });
        }
        let mut body = Zeroizing::new(Vec::new());
        while let Some(chunk) = response.chunk().await.map_err(|e| {
            FetchError::Outage(format!(
                "1Password Connect response was cut short: {}",
                e.without_url()
            ))
        })? {
            body.extend_from_slice(&chunk);
        }
        Ok(Some(body))
    }

    /// GET `/v1/vaults/{vault}/{tail…}`. On a 404 the vault id is resolved
    /// again; if the vault has a new id the request is repeated once with it.
    /// Otherwise (same id, or a second 404) the 404 is reported as it is, so
    /// a vault that is truly gone fails closed without a retry loop.
    async fn vault_bytes(&self, tail: &[&str]) -> Result<Zeroizing<Vec<u8>>, PolicyError> {
        if let Some(catalog) = &self.catalog {
            return catalog.read(self, tail).await;
        }
        let mut vault_id = self.vault_id().await?;
        for retry in [true, false] {
            let mut segments = vec!["v1", "vaults", vault_id.as_str()];
            segments.extend_from_slice(tail);
            if let Some(body) = self.get_found(&segments, &[]).await? {
                return Ok(body);
            }
            if !retry {
                break;
            }
            let current = self.refresh_vault_id(&vault_id).await?;
            if current == vault_id {
                break;
            }
            vault_id = current;
        }
        Err(PolicyError::Unavailable(format!(
            "1Password Connect returned HTTP {}",
            StatusCode::NOT_FOUND
        )))
    }

    /// [`Self::vault_bytes`], decoded. Never interpolates the serde error: it
    /// can quote a field value.
    async fn vault_get<T: DeserializeOwned>(&self, tail: &[&str]) -> Result<T, PolicyError> {
        let body = self.vault_bytes(tail).await?;
        serde_json::from_slice(&body).map_err(|e| unreadable(&e))
    }

    /// Validate the complete routing table before selecting an account. A missing
    /// owner is compatible only with the original single-item configuration.
    async fn github_items(&self) -> Result<Vec<AppItem>, PolicyError> {
        let summaries = self.tagged(GITHUB_APP_TAG).await?;
        if summaries.is_empty() {
            return Err(PolicyError::NoGithubApp);
        }
        let mut owners = std::collections::HashSet::new();
        let mut installations = std::collections::HashSet::new();
        let mut items = Vec::new();
        let multiple = summaries.len() > 1;
        for summary in summaries {
            check_id(&summary.id)?;
            let body = self.vault_bytes(&["items", &summary.id]).await?;
            let item: KeyItem = serde_json::from_slice(&body).map_err(|_| {
                PolicyError::GithubApp(format!(
                    "item {}: unreadable GitHub App item",
                    summary.title
                ))
            })?;
            let owner = app_owner(&item.fields, multiple).map_err(PolicyError::GithubApp)?;
            if let Some(name) = &owner
                && !owners.insert(name.clone())
            {
                return Err(PolicyError::GithubApp("duplicate GitHub App owner".into()));
            }
            if multiple {
                let installation = values_by_label(&item.fields, &["installation_id"])
                    .ok()
                    .and_then(|values| values.get("installation_id")?.trim().parse::<u64>().ok())
                    .filter(|id| *id > 0)
                    .ok_or_else(|| {
                        PolicyError::GithubApp("invalid GitHub App installation_id".into())
                    })?;
                if !installations.insert(installation) {
                    return Err(PolicyError::GithubApp(
                        "duplicate GitHub App installation".into(),
                    ));
                }
            }
            items.push((owner, summary.title, item));
        }
        Ok(items)
    }

    /// Opt in to installation-backed requests. Approval and issuance still
    /// check the current installation separately. Contact just the selected App.
    #[must_use]
    pub fn with_requestable_permissions(
        mut self,
        api: Option<crate::github_app::GithubApi>,
    ) -> Self {
        self.upstreams.request_all = api;
        self
    }

    /// Every agents' App, all of them checked.
    pub(crate) async fn github_apps(&self) -> Result<Vec<GithubAppKey>, PolicyError> {
        apps_among(self.github_items().await?)
    }

    async fn configured_permissions(
        &self,
        owner: Option<&str>,
    ) -> Result<GithubPermissionPolicy, PolicyError> {
        permissions_among(&self.github_items().await?, owner)
    }

    async fn selected_app(&self, owner: Option<&str>) -> Result<GithubAppKey, PolicyError> {
        let app = select_app(self.github_apps().await?, owner)?;
        let Some(api) = &self.upstreams.request_all else {
            return Ok(app);
        };
        let mut policy = app.permissions().clone();
        let now = crate::requests::Clock::now(&crate::requests::SystemClock);
        policy.allowed_extras = api
            .live_permissions(&app, app.owner.as_deref(), now)
            .await
            .and_then(|held| held.requestable(&policy.allowed_extras))
            .map_err(|_| {
                PolicyError::GithubApp("cannot verify the GitHub installation permissions".into())
            })?;
        Ok(app.with_permissions(policy))
    }

    /// The title and decoded body of the one item of `items` tagged `tag`; `what` names
    /// the item in messages, none of which quote it.
    async fn tagged_item(
        &self,
        items: &[ItemSummary],
        tag: &str,
        what: &str,
    ) -> Result<(String, KeyItem), KeyItemError> {
        let mut items = with_tag(items, tag).map_err(KeyItemError::Backend)?;
        let summary = match items.len() {
            0 => return Err(KeyItemError::Absent),
            1 => items.remove(0),
            n => {
                return Err(KeyItemError::Unusable(format!(
                    "{n} items are tagged \"{tag}\"; exactly one is required"
                )));
            }
        };
        check_id(&summary.id).map_err(KeyItemError::Backend)?;
        let body = self
            .vault_bytes(&["items", &summary.id])
            .await
            .map_err(KeyItemError::Backend)?;
        // Never interpolate the serde error: it can quote a field value.
        let item: KeyItem = serde_json::from_slice(&body).map_err(|_| {
            KeyItemError::Unusable(format!(
                "item \"{}\": unreadable {what} item",
                summary.title
            ))
        })?;
        drop(body);
        Ok((summary.title, item))
    }

    /// The title and private key of the one item of `items` tagged `tag`; `what` names
    /// the item in messages, none of which quote it.
    async fn tagged_key(
        &self,
        items: &[ItemSummary],
        tag: &str,
        what: &str,
    ) -> Result<(String, PrivateKey), KeyItemError> {
        let (title, item) = self.tagged_item(items, tag, what).await?;
        let unusable = |reason: &str| KeyItemError::Unusable(format!("item \"{title}\": {reason}"));
        let text = required_field(&item.fields, CA_FIELD_ID).ok_or_else(|| {
            unusable(&format!(
                "field with id \"{CA_FIELD_ID}\" is missing or empty"
            ))
        })?;
        let key = parse_private_key(text).ok_or_else(|| {
            unusable("the private key is not a readable OpenSSH or PKCS#8 Ed25519 key")
        })?;
        Ok((title, key))
    }

    /// The SSH CA key, from its item among `items`.
    async fn ssh_ca_among(&self, items: &[ItemSummary]) -> Result<CaKey, PolicyError> {
        let (title, key) = match self.tagged_key(items, CA_TAG, "CA").await {
            Ok(found) => found,
            Err(KeyItemError::Absent) => {
                return Err(PolicyError::Ca(format!("no item is tagged \"{CA_TAG}\"")));
            }
            Err(KeyItemError::Unusable(reason)) => return Err(PolicyError::Ca(reason)),
            Err(KeyItemError::Backend(e)) => return Err(e),
        };
        CaKey::new(key).map_err(|e| match e {
            PolicyError::Ca(reason) => PolicyError::Ca(format!("item \"{title}\": {reason}")),
            other => other,
        })
    }

    /// The commit signing key, from its item among `items`.
    async fn commit_signing_key_among(
        &self,
        items: &[ItemSummary],
    ) -> Result<CommitSigningKey, PolicyError> {
        let read = self
            .tagged_key(items, COMMIT_SIGNING_TAG, "commit signing")
            .await;
        let (title, key) = match read {
            Ok(found) => found,
            Err(KeyItemError::Absent) => return Err(PolicyError::NoCommitSigningKey),
            Err(KeyItemError::Unusable(reason)) => {
                return Err(PolicyError::CommitSigningKey(reason));
            }
            Err(KeyItemError::Backend(e)) => return Err(e),
        };
        CommitSigningKey::new(key).map_err(|e| match e {
            PolicyError::CommitSigningKey(reason) => {
                PolicyError::CommitSigningKey(format!("item \"{title}\": {reason}"))
            }
            other => other,
        })
    }

    /// Summaries of all items in the vault.
    async fn summaries(&self) -> Result<Vec<ItemSummary>, PolicyError> {
        self.vault_get(&["items"]).await
    }

    /// Summaries of all items in the vault carrying `tag`, as [`with_tag`] selects them.
    async fn tagged(&self, tag: &str) -> Result<Vec<ItemSummary>, PolicyError> {
        with_tag(&self.summaries().await?, tag)
    }

    /// Fetch and validate the API secret item `name`. The body and the
    /// credential stay in `Zeroizing` buffers throughout.
    async fn api_item(
        &self,
        name: &SecretName,
    ) -> Result<(ApiSecretPolicy, SecretValue), PolicyError> {
        let items = self.summaries().await?;
        let summary = titled_among(&items, API_TAG, name.as_str(), "an API secret")?
            .ok_or_else(|| PolicyError::UnknownSecret(name.as_str().to_owned()))?;
        self.read_api_item(name, &summary.id).await
    }

    /// Read the item with Connect id `id` and validate it as the API secret
    /// `name`. The body and the credential stay in `Zeroizing` buffers
    /// throughout.
    async fn read_api_item(
        &self,
        name: &SecretName,
        id: &str,
    ) -> Result<(ApiSecretPolicy, SecretValue), PolicyError> {
        check_id(id)?;
        let body = self.vault_bytes(&["items", id]).await?;
        // Never interpolate the serde error: it can quote the credential.
        let item: ApiItem = serde_json::from_slice(&body).map_err(|_| {
            PolicyError::Unavailable(format!(
                "1Password Connect sent an unreadable item for API secret \"{name}\""
            ))
        })?;
        drop(body);
        parse_api_secret(name, &item)
    }

    /// Fetch and validate the SSH target item `name`. The body and any
    /// relay credential stay in `Zeroizing` buffers throughout.
    async fn target_item(
        &self,
        name: &TargetName,
    ) -> Result<(SshTarget, Option<RelayCredential>), PolicyError> {
        self.target_item_among(&self.summaries().await?, name).await
    }

    /// Read the item with Connect id `id` and validate it as the SSH target
    /// `name`. The body and any relay credential stay in `Zeroizing` buffers
    /// throughout.
    async fn read_target_item(
        &self,
        name: &TargetName,
        id: &str,
    ) -> Result<(SshTarget, Option<RelayCredential>), PolicyError> {
        check_id(id)?;
        let body = self.vault_bytes(&["items", id]).await?;
        // Never interpolate the serde error: it can quote the credential.
        let item: TargetItem = serde_json::from_slice(&body).map_err(|_| {
            PolicyError::Unavailable(format!(
                "1Password Connect sent an unreadable item for target \"{name}\""
            ))
        })?;
        drop(body);
        parse_target(name, &item)
    }
}

/// The error for a response that is not the JSON we expect. Only the position
/// and class of the serde error are used: its text can quote a field value.
fn unreadable(e: &serde_json::Error) -> PolicyError {
    PolicyError::Unavailable(format!(
        "1Password Connect sent an unreadable response ({:?} error at line {}, column {})",
        e.classify(),
        e.line(),
        e.column()
    ))
}

/// Connect ids are 26 lowercase alphanumerics; refuse anything that could
/// alter the request path.
fn check_id(id: &str) -> Result<(), PolicyError> {
    if !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric()) {
        Ok(())
    } else {
        Err(PolicyError::Unavailable(
            "1Password Connect sent a malformed id".into(),
        ))
    }
}

#[async_trait]
impl SecretBackend for OnePasswordConnect {
    async fn aws_key(&self) -> Result<Option<AwsKey>, PolicyError> {
        self.read_aws_key(&self.summaries().await?).await
    }
    async fn aws_target(&self, name: &TargetName) -> Result<AwsTarget, PolicyError> {
        self.read_aws_target(name).await
    }
    async fn nomad_target(&self, name: &TargetName) -> Result<super::NomadTarget, PolicyError> {
        self.read_nomad(name).await
    }

    async fn ssh_target(&self, name: &TargetName) -> Result<SshTarget, PolicyError> {
        self.target_item(name)
            .await
            .map(|(target, _credential)| target)
    }

    async fn relay_target_with_credential(
        &self,
        name: &TargetName,
    ) -> Result<(SshTarget, RelayCredential), PolicyError> {
        match self.target_item(name).await? {
            (target, Some(credential)) => Ok((target, credential)),
            (_, None) => Err(not_a_relay_target(name.as_str())),
        }
    }

    async fn ssh_ca(&self) -> Result<CaKey, PolicyError> {
        self.ssh_ca_among(&self.summaries().await?).await
    }

    async fn has_ssh_ca(&self) -> Result<bool, PolicyError> {
        Ok(!self.tagged(CA_TAG).await?.is_empty())
    }

    async fn has_commit_signing_key(&self) -> Result<bool, PolicyError> {
        Ok(!self.tagged(COMMIT_SIGNING_TAG).await?.is_empty())
    }

    async fn commit_signing_key(&self) -> Result<CommitSigningKey, PolicyError> {
        self.commit_signing_key_among(&self.summaries().await?)
            .await
    }

    async fn github_app(&self, owner: &str) -> Result<GithubAppKey, PolicyError> {
        self.selected_app(Some(owner)).await
    }

    async fn github_permissions(
        &self,
        owner: Option<&str>,
    ) -> Result<GithubPermissionPolicy, PolicyError> {
        if self.upstreams.request_all.is_some() {
            return Ok(self.selected_app(owner).await?.permissions().clone());
        }
        self.configured_permissions(owner).await
    }

    async fn github_default(
        &self,
        owner: &str,
    ) -> Result<warden_broker_proto::github_permissions::PermissionSet, PolicyError> {
        Ok(self.configured_permissions(Some(owner)).await?.default)
    }

    async fn has_github_app(&self) -> Result<bool, PolicyError> {
        Ok(!self.tagged(GITHUB_APP_TAG).await?.is_empty())
    }

    async fn release_signing(
        &self,
        repository: &RepoName,
    ) -> Result<ReleaseSigningKey, PolicyError> {
        self.release_signing_for(repository).await
    }

    async fn release_signing_public_keys(&self) -> Result<Vec<ssh_key::PublicKey>, PolicyError> {
        self.release_public_keys_among(&self.summaries().await?)
            .await
    }

    async fn commit_signing_key_and_release_keys(
        &self,
    ) -> Result<
        (
            CommitSigningKey,
            Result<Vec<ssh_key::PublicKey>, PolicyError>,
        ),
        PolicyError,
    > {
        let keys = self.keys_for_a_commit(false).await?;
        Ok((keys.key, keys.release))
    }

    async fn commit_signing_key_compared(
        &self,
    ) -> Result<(CommitSigningKey, Result<(), PolicyError>), PolicyError> {
        let CommitKeys { key, ca, release } = self.keys_for_a_commit(true).await?;
        let own = ca
            .map_or(Ok(()), |ca| compare_with_ca(&key, ca))
            .and_then(|()| compare_with_release_keys(&key, release));
        Ok((key, own))
    }

    async fn ssh_target_for_login(
        &self,
        name: &TargetName,
        accept: &(dyn for<'t> Fn(&'t SshTarget) -> bool + Sync),
    ) -> Result<Option<(SshTarget, LoginSecret)>, PolicyError> {
        self.target_for_login(name, accept).await
    }

    async fn github_app_if(
        &self,
        owner: &str,
        accept: &(dyn for<'p> Fn(&'p GithubPermissionPolicy) -> bool + Sync),
    ) -> Result<Option<GithubAppKey>, PolicyError> {
        self.app_if(owner, accept).await
    }

    async fn release_app(&self, repository: &RepoName) -> Result<ReleaseAppKey, PolicyError> {
        self.release_apps()
            .await?
            .into_iter()
            .find_map(|(owner, app)| {
                owner
                    .is_none_or(|name| name.eq_ignore_ascii_case(repository.owner()))
                    .then_some(app)
            })
            .ok_or(PolicyError::NoReleaseApp)
    }

    async fn api_secret(&self, name: &SecretName) -> Result<ApiSecretPolicy, PolicyError> {
        self.api_item(name).await.map(|(policy, _value)| policy)
    }

    async fn api_secret_with_value(
        &self,
        name: &SecretName,
    ) -> Result<(ApiSecretPolicy, SecretValue), PolicyError> {
        self.api_item(name).await
    }

    async fn list_ssh_targets(&self) -> Result<Vec<SshTarget>, PolicyError> {
        self.listed_targets().await
    }

    async fn list_api_secrets(&self) -> Result<Vec<ApiSecretPolicy>, PolicyError> {
        self.listed_api_secrets().await
    }

    async fn has_release_signing(&self) -> Result<bool, PolicyError> {
        Ok(!self.tagged(RELEASE_SIGNING_TAG).await?.is_empty())
    }

    async fn has_release_app(&self) -> Result<bool, PolicyError> {
        Ok(!self.tagged(RELEASE_APP_TAG).await?.is_empty())
    }
}
