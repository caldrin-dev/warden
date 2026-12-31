//! Import only known policy fields. Connect values never enter SQL bindings.
use std::collections::BTreeMap;

use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use sqlx::postgres::PgPoolOptions;
use zeroize::Zeroizing;

mod edit;
mod extend;
mod remove;
#[cfg(test)]
mod tests;
pub use remove::Removal;

use super::{
    API_TAG, CA_TAG, COMMIT_SIGNING_TAG, GITHUB_APP_TAG, ItemSummary, ItemUrl, OnePasswordConnect,
    PolicyError, RELEASE_APP_TAG, RELEASE_SIGNING_TAG, TARGET_TAG, check_id, issuer, nomad,
    tailscale,
};

#[derive(Deserialize)]
struct Field {
    id: String,
    label: Option<String>,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default, deserialize_with = "super::items::secret_string")]
    value: Option<Zeroizing<String>>,
}

#[derive(Deserialize)]
struct Item {
    #[serde(rename = "updatedAt")]
    updated: Option<String>,
    id: String,
    vault: Vault,
    state: Option<String>,
    #[serde(default)]
    fields: Vec<Field>,
}

#[derive(Deserialize)]
struct Vault {
    id: String,
}

#[derive(Deserialize)]
struct Legacy {
    title: String,
    tags: Vec<String>,
    version: i64,
    #[serde(default)]
    urls: Vec<ItemUrl>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    vault: String,
    name: String,
    kind: String,
    #[serde(deserialize_with = "edit::unique")]
    policy: BTreeMap<String, String>,
    #[serde(deserialize_with = "edit::unique")]
    slots: BTreeMap<String, (String, String)>,
}

#[derive(Default, PartialEq, Eq)]
pub(super) struct Catalog(BTreeMap<String, Entry>);

fn public_fields(tag: &str) -> Result<&'static [&'static str]> {
    Ok(match tag {
        TARGET_TAG => &[
            "mode",
            "users",
            "address",
            "host_keys",
            "max_window",
            "list",
        ],
        API_TAG => &[
            "header",
            "format",
            "methods",
            "path_prefix",
            "ca_pem",
            "max_window",
            "list",
        ],
        issuer::TAG => issuer::POLICY_FIELDS,
        nomad::TAG => nomad::POLICY_FIELDS,
        tailscale::TAG => tailscale::POLICY_FIELDS,
        super::cloudflare::TAG => &["account", "zones", "permissions"],
        super::aws::KEY => &["region"],
        super::aws::TARGET => super::aws::POLICY_FIELDS,
        GITHUB_APP_TAG => &[
            "owner",
            "app_id",
            "installation_id",
            "default_permissions",
            "extra_permissions",
        ],
        RELEASE_APP_TAG => &["owner", "app_id"],
        RELEASE_SIGNING_TAG => &[
            "repository",
            "tagger_name",
            "tagger_email",
            "manifest",
            "manifest_namespace",
            "publish",
        ],
        COMMIT_SIGNING_TAG => &["tagger_name", "tagger_email"],
        CA_TAG => &[],
        _ => anyhow::bail!("unrecognized Warden tag"),
    })
}

fn is_slot(tag: &str, label: &str) -> bool {
    match tag {
        TARGET_TAG => matches!(label, "private_key" | "password"),
        API_TAG | super::cloudflare::TAG => label == "credential",
        issuer::TAG => label == issuer::CREDENTIAL,
        nomad::TAG => nomad::CREDENTIALS.contains(&label),
        super::aws::KEY => matches!(label, "access_key_id" | "secret_access_key"),
        super::aws::TARGET | tailscale::TAG => false,
        _ => label == "private_key",
    }
}

/// How many credentials an entry of `kind` with `policy` binds.
fn credential_count(kind: &str, policy: &BTreeMap<String, String>) -> usize {
    match kind {
        TARGET_TAG if policy.get("mode").is_some_and(|v| v.trim() == "cert") => 0,
        nomad::TAG => nomad::CREDENTIALS.len(),
        super::aws::KEY => 2,
        super::aws::TARGET | tailscale::TAG => 0,
        _ => 1,
    }
}

fn refused() -> PolicyError {
    PolicyError::Unavailable("invalid or missing catalog binding".into())
}

impl Item {
    fn decode(bytes: &[u8], vault: &str, id: &str) -> Result<Self, PolicyError> {
        let item: Self = serde_json::from_slice(bytes).map_err(|_| refused())?;
        if item.id != id
            || item.vault.id != vault
            || item.state.as_deref().is_some_and(|v| !v.is_empty())
        {
            return Err(refused());
        }
        Ok(item)
    }
}

impl Entry {
    fn extract(item: Item, legacy: Legacy, kind: &str) -> Result<Self> {
        let names = public_fields(kind)?;
        let mut policy = BTreeMap::new();
        let mut slots = BTreeMap::new();
        if kind == API_TAG {
            let origin = legacy
                .urls
                .iter()
                .find(|u| u.primary)
                .or_else(|| legacy.urls.first())
                .and_then(|u| u.href.as_ref())
                .ok_or_else(|| anyhow!("missing API origin"))?;
            policy.insert("origin".into(), origin.clone());
        }
        for field in item.fields {
            let native_key = field.id == "private_key"
                && matches!(kind, CA_TAG | COMMIT_SIGNING_TAG | RELEASE_SIGNING_TAG);
            let label = if native_key {
                "private_key"
            } else {
                field.label.as_deref().unwrap_or_default()
            };
            if is_slot(kind, label) {
                ensure!(
                    !matches!(kind, CA_TAG | COMMIT_SIGNING_TAG) || native_key,
                    "missing native key"
                );
                if field.value.as_deref().is_none_or(String::is_empty) {
                    continue;
                }
                ensure!(
                    field.kind == "CONCEALED" || (native_key && field.kind == "SSHKEY"),
                    "unexpected credential type"
                );
                ensure!(
                    slots
                        .insert(label.to_owned(), (field.id, field.kind))
                        .is_none(),
                    "duplicate credential slot"
                );
            } else if names.contains(&label) {
                ensure!(
                    matches!(field.kind.as_str(), "STRING" | "URL" | "MENU")
                        && field.id != "notesPlain"
                        && !matches!(
                            field.id.as_str(),
                            "credential"
                                | "password"
                                | "private_key"
                                | "token"
                                | "identity_pem"
                                | "jwt_key"
                        ),
                    "unexpected policy field type"
                );
                let value = field.value.ok_or_else(|| anyhow!("missing policy value"))?;
                ensure!(
                    !value.contains("PRIVATE KEY")
                        && policy.insert(label.to_owned(), value.to_string()).is_none(),
                    "invalid policy field"
                );
            }
        }
        ensure!(
            slots.len() == credential_count(kind, &policy),
            "wrong credential count"
        );
        Ok(Self {
            vault: item.vault.id,
            name: legacy.title,
            kind: kind.to_owned(),
            policy,
            slots,
        })
    }
}

#[derive(Serialize)]
struct ViewField<'a> {
    id: &'a str,
    label: &'a str,
    value: &'a str,
}

#[derive(Serialize)]
struct View<'a> {
    #[serde(rename = "updatedAt")]
    updated: Option<&'a str>,
    id: &'a str,
    title: &'a str,
    tags: [&'a str; 1],
    urls: Vec<BTreeMap<&'a str, &'a str>>,
    fields: Vec<ViewField<'a>>,
}

impl Catalog {
    /// Whether the item `id` is an entry of `kind`.
    pub(super) fn has_kind(&self, id: &str, kind: &str) -> bool {
        self.0.get(id).is_some_and(|entry| entry.kind == kind)
    }

    pub(super) fn cloudflare_binding(
        &self,
        name: &super::TargetName,
    ) -> Result<crate::policy::cloudflare::Binding, PolicyError> {
        let mut matches = self
            .0
            .iter()
            .filter(|(_, e)| e.kind == super::cloudflare::TAG && e.name == name.as_str());
        let (id, entry) = matches
            .next()
            .ok_or_else(|| PolicyError::NotFound(name.to_string()))?;
        let field = |key: &str| entry.policy.get(key).map_or("", String::as_str);
        let account = field("account");
        if matches.next().is_some() || !self.unique_cloudflare(account) {
            return Err(super::invalid(
                &entry.name,
                "account",
                "ambiguous Cloudflare catalog binding",
            ));
        }
        crate::policy::cloudflare::Binding::new(
            &entry.name,
            id,
            account,
            field("zones"),
            field("permissions"),
        )
    }

    pub(super) fn cloudflare_offers(
        &self,
    ) -> Result<Vec<warden_broker_proto::offers::CloudflareOffer>, PolicyError> {
        let mut offers = Vec::new();
        for entry in self.0.values().filter(|e| e.kind == super::cloudflare::TAG) {
            let invalid =
                || super::invalid(&entry.name, "account", "invalid Cloudflare catalog binding");
            let account = entry
                .policy
                .get("account")
                .filter(|id| crate::policy::cloudflare::valid_id(id) && self.unique_cloudflare(id))
                .ok_or_else(invalid)?;
            let name = super::TargetName::try_from(entry.name.clone()).map_err(|_| invalid())?;
            offers.push(warden_broker_proto::offers::CloudflareOffer {
                name,
                account: account.clone(),
            });
        }
        Ok(offers)
    }

    pub(super) fn unique_cloudflare(&self, account: &str) -> bool {
        self.0
            .values()
            .filter(|entry| {
                entry.kind == super::cloudflare::TAG
                    && entry.policy.get("account").is_some_and(|id| id == account)
            })
            .count()
            == 1
    }

    fn digest(&self) -> Result<String> {
        use sha2::{Digest as _, Sha256};
        Ok(hex::encode(Sha256::digest(serde_json::to_vec(&self.0)?)))
    }

    async fn load(db: &mut PgConnection) -> Result<Self> {
        use sqlx::types::Json;
        let mut entries = BTreeMap::new();
        let records = sqlx::query_as::<
            _,
            (
                String,
                String,
                String,
                String,
                Json<BTreeMap<String, String>>,
            ),
        >(
            "SELECT item_id, vault_id, kind, name, policy FROM warden_catalog.entries"
        )
        .fetch_all(&mut *db)
        .await?;
        for (id, vault, kind, name, Json(policy)) in records {
            check_id(&id)?;
            check_id(&vault)?;
            let labels = public_fields(&kind)?;
            ensure!(
                policy
                    .keys()
                    .all(|k| labels.contains(&k.as_str()) || (kind == API_TAG && k == "origin")),
                "unexpected catalog field"
            );
            let entry = Entry {
                vault,
                kind,
                name,
                policy,
                slots: BTreeMap::new(),
            };
            ensure!(
                entries.insert(id, entry).is_none(),
                "duplicate catalog item"
            );
        }
        ensure!(!entries.is_empty(), "empty catalog");
        let slots = sqlx::query_as::<_, (String, String, String, String)>(
            "SELECT item_id, slot, field_id, field_type FROM warden_catalog.bindings",
        )
        .fetch_all(db)
        .await?;
        for (id, label, field, kind) in slots {
            let entry = entries.get_mut(&id).ok_or_else(refused)?;
            ensure!(
                is_slot(&entry.kind, &label) && entry.slots.insert(label, (field, kind)).is_none(),
                "invalid catalog slot"
            );
        }
        Ok(Self(entries))
    }

    pub(super) async fn read(
        &self,
        client: &OnePasswordConnect,
        tail: &[&str],
    ) -> Result<Zeroizing<Vec<u8>>, PolicyError> {
        if tail == ["items"] {
            let list: Vec<_> = self
                .0
                .iter()
                .map(|(id, e)| serde_json::json!({"id":id,"title":e.name,"tags":[e.kind]}))
                .collect();
            return serde_json::to_vec(&list)
                .map(Zeroizing::new)
                .map_err(|_| refused());
        }
        let ["items", id] = tail else {
            return Err(refused());
        };
        let entry = self.0.get(*id).ok_or_else(refused)?;
        let mut view = View {
            updated: None,
            id,
            title: &entry.name,
            tags: [&entry.kind],
            urls: vec![],
            fields: vec![],
        };
        for (label, value) in &entry.policy {
            if entry.kind == API_TAG && label == "origin" {
                view.urls.push(BTreeMap::from([("href", value.as_str())]));
            } else {
                view.fields.push(ViewField {
                    id: "",
                    label,
                    value,
                });
            }
        }
        let item;
        if !entry.slots.is_empty() {
            check_id(id)?;
            check_id(&entry.vault)?;
            let bytes = client
                .get_found(&["v1", "vaults", &entry.vault, "items", id], &[])
                .await?
                .ok_or_else(|| {
                    if entry.kind == CA_TAG {
                        PolicyError::Ca("bound CA item missing".into())
                    } else {
                        refused()
                    }
                })?;
            item = Item::decode(&bytes, &entry.vault, id)?;
            view.updated = item.updated.as_deref();
            for (label, (field_id, kind)) in &entry.slots {
                let mut matches = item.fields.iter().filter(|f| f.id == *field_id);
                let field = matches.next().ok_or_else(refused)?;
                if matches.next().is_some() || field.kind != *kind || !is_slot(&entry.kind, label) {
                    return Err(refused());
                }
                let value = field.value.as_deref().ok_or_else(refused)?;
                view.fields.push(ViewField {
                    id: label,
                    label,
                    value,
                });
            }
        }
        let mut bytes = Zeroizing::new(Vec::new());
        serde_json::to_writer(&mut *bytes, &view).map_err(|_| refused())?;
        Ok(bytes)
    }

    async fn insert(&self, db: &mut PgConnection) -> Result<(), sqlx::Error> {
        for migration in crate::store::CATALOG {
            sqlx::raw_sql(migration).execute(&mut *db).await?;
        }
        self.write_rows(db).await
    }

    async fn write_rows(&self, db: &mut PgConnection) -> Result<(), sqlx::Error> {
        for (id, e) in &self.0 {
            sqlx::query("INSERT INTO warden_catalog.entries(item_id,vault_id,kind,name,policy) VALUES($1,$2,$3,$4,$5::jsonb)")
                .bind(id).bind(&e.vault).bind(&e.kind).bind(&e.name).bind(sqlx::types::Json(&e.policy))
                .execute(&mut *db).await?;
            for (slot, (field, kind)) in &e.slots {
                sqlx::query("INSERT INTO warden_catalog.bindings(item_id,slot,field_id,field_type) VALUES($1,$2,$3,$4)")
                    .bind(id).bind(slot).bind(field).bind(kind).execute(&mut *db).await?;
            }
        }
        Ok(())
    }
}

impl OnePasswordConnect {
    /// Load the independently approved catalog at startup. Discovery is for migration only.
    ///
    /// # Errors
    /// The revision must identify a complete and usable catalog.
    pub async fn configured(settings: &crate::config::ConnectSettings) -> Result<Self> {
        let client = Self::for_diagnostics(settings).await?;
        client.check_usable().await?;
        Ok(client)
    }

    /// Doctor probes credentials individually after verifying the same pinned policy as serve.
    pub(crate) async fn for_diagnostics(settings: &crate::config::ConnectSettings) -> Result<Self> {
        let client = Self::new(
            settings.url.clone(),
            settings.token.clone(),
            settings.vault.clone(),
        )?;
        let expected = settings
            .revision
            .as_ref()
            .ok_or_else(|| anyhow!("missing WARDEN_CATALOG_REVISION"))?;
        client.load_pinned(expected).await
    }

    async fn inventory(&self) -> Result<(Catalog, BTreeMap<String, i64>)> {
        let vault = self.vault_id().await?;
        check_id(&vault)?;
        let mut entries = BTreeMap::new();
        let mut versions = BTreeMap::new();
        for summary in self.summaries().await? {
            let tags: Vec<_> = summary
                .tags
                .iter()
                .filter(|t| t.starts_with("warden:"))
                .collect();
            if tags.is_empty() || summary.withdrawn() == Some(true) {
                continue;
            }
            let [tag] = tags.as_slice() else {
                anyhow::bail!("ambiguous item")
            };
            let id = summary.id;
            check_id(&id)?;
            ensure!(
                summary.state.as_deref().unwrap_or_default().is_empty(),
                "unknown item state"
            );
            let bytes = self
                .get_found(&["v1", "vaults", &vault, "items", &id], &[])
                .await
                .map_err(PolicyError::from)?
                .ok_or_else(refused)?;
            let legacy: Legacy = serde_json::from_slice(&bytes).map_err(|_| refused())?;
            ensure!(
                legacy.title == summary.title && legacy.tags == summary.tags,
                "inventory changed"
            );
            ensure!(
                versions.insert(id.clone(), legacy.version).is_none(),
                "duplicate item"
            );
            entries.insert(
                id.clone(),
                Entry::extract(Item::decode(&bytes, &vault, &id)?, legacy, tag)?,
            );
        }
        ensure!(!entries.is_empty(), "empty catalog");
        Ok((Catalog(entries), versions))
    }

    /// [`Self::validate_catalog`], in words for the operator.
    async fn check_usable(&self) -> Result<()> {
        self.validate_catalog()
            .await
            .map_err(|e| anyhow!("the catalog cannot be used: {e}"))
    }

    /// Whether every entry can be used. An error says which item and field cannot, and holds no
    /// credential.
    async fn validate_catalog(&self) -> Result<()> {
        use crate::policy::CommitSigningProbe;
        let probe = self.probe_items().await;
        // Neither holds a field's value.
        let wrong = [probe.problems, probe.unread].concat();
        ensure!(wrong.is_empty(), "{}", wrong.join("; "));
        let summaries: Vec<ItemSummary> = self.summaries().await?;
        // A reason names the item and the field where it has them, and never a value.
        match self.probe_ca().await {
            super::CaProbe::Loaded { .. } | super::CaProbe::NotNeeded => {}
            super::CaProbe::Missing { .. } => anyhow::bail!("invalid SSH CA: no item holds it"),
            super::CaProbe::Invalid(reason) | super::CaProbe::Unknown(reason) => {
                anyhow::bail!("invalid SSH CA: {reason}")
            }
        }
        match self.probe_commit_signing().await {
            CommitSigningProbe::Loaded { .. } | CommitSigningProbe::NotConfigured => {}
            CommitSigningProbe::Invalid(reason) | CommitSigningProbe::Unknown(reason) => {
                anyhow::bail!("invalid signing key: {reason}")
            }
        }
        if !super::with_tag(&summaries, GITHUB_APP_TAG)?.is_empty() {
            self.github_apps().await?;
        }
        if !super::with_tag(&summaries, RELEASE_APP_TAG)?.is_empty() {
            self.release_apps().await?;
        }
        for key in self.release_signing_keys().await? {
            super::SecretBackend::release_app(self, key.repository()).await?;
        }
        Ok(())
    }

    /// Stage the catalog in PostgreSQL without activating it.
    ///
    /// # Errors
    /// Refuses changed inventories, invalid bindings or an existing catalog.
    pub async fn stage_catalog(mut self, commit: bool) -> Result<(usize, String)> {
        self.validate_catalog()
            .await
            .map_err(|_| anyhow!("source policy validation failed"))?;
        let (catalog, versions) = self
            .inventory()
            .await
            .map_err(|_| anyhow!("catalog discovery failed"))?;
        let count = catalog.0.len();
        self.catalog = Some(Box::new(catalog));
        self.validate_catalog()
            .await
            .map_err(|_| anyhow!("catalog validation failed"))?;
        let catalog = self.catalog.take().ok_or_else(refused)?;
        let (again, current) = self
            .inventory()
            .await
            .map_err(|_| anyhow!("catalog recheck failed"))?;
        ensure!(
            again == *catalog && versions == current,
            "Connect inventory changed"
        );
        let pool = Self::catalog_pool().await?;
        let err =
            |_| anyhow!("catalog database operation failed, check destination before retrying");
        let mut tx = pool.begin().await.map_err(err)?;
        catalog.insert(&mut tx).await.map_err(err)?;
        let loaded = Catalog::load(&mut tx)
            .await
            .map_err(|_| anyhow!("catalog readback failed"))?;
        ensure!(loaded == *catalog, "catalog readback mismatch");
        let digest = loaded.digest()?;
        sqlx::query("INSERT INTO warden_catalog.changes(revision,changed) VALUES($1,$2)")
            .bind(&digest)
            .bind(catalog.0.keys().cloned().collect::<Vec<_>>())
            .execute(&mut *tx)
            .await
            .map_err(err)?;
        if commit {
            tx.commit().await.map_err(err)?;
        } else {
            tx.rollback().await.map_err(err)?;
        }
        Ok((count, digest))
    }

    /// Resolve a pinned PostgreSQL catalog using only exact Connect item and field IDs.
    ///
    /// # Errors
    /// Refuses an unrecognized policy revision or an unusable credential.
    pub async fn with_catalog(self, expected: &str) -> Result<Self> {
        let client = self.load_pinned(expected).await?;
        client
            .validate_catalog()
            .await
            .map_err(|_| anyhow!("catalog credentials unavailable"))?;
        Ok(client)
    }

    async fn load_pinned(mut self, expected: &str) -> Result<Self> {
        let pool = Self::catalog_pool().await?;
        let read = async {
            let mut tx = pool.begin().await?;
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                .execute(&mut *tx)
                .await?;
            let catalog = Catalog::load(&mut tx).await?;
            tx.commit().await?;
            Ok::<_, anyhow::Error>(catalog)
        }
        .await;
        let catalog = read.map_err(|_| anyhow!("cannot read policy catalog"))?;
        ensure!(catalog.digest()? == expected, "unapproved policy revision");
        self.catalog = Some(Box::new(catalog));
        Ok(self)
    }

    async fn catalog_pool() -> Result<sqlx::PgPool> {
        let options = crate::store::connection_options().await?;
        let err =
            |_| anyhow!("catalog database operation failed, check destination before retrying");
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .map_err(err)?;
        let mut conn = pool.acquire().await.map_err(err)?;
        let is_standalone = crate::store::standalone::is_standalone(&mut conn)
            .await
            .map_err(err)?;
        drop(conn);
        ensure!(!is_standalone, "{}", crate::store::STANDALONE_DATABASE);
        Ok(pool)
    }
}
