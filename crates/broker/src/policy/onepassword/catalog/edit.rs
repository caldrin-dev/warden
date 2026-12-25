//! Offline operator edits. Serving never needs write access to these tables.
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::PathBuf;

use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use zeroize::Zeroizing;

use super::{
    API_TAG, CA_TAG, COMMIT_SIGNING_TAG, Catalog, Entry, OnePasswordConnect, RELEASE_SIGNING_TAG,
    TARGET_TAG, check_id, is_slot, nomad, public_fields,
};

const MAX_DOCUMENT: u64 = 16 * 1024 * 1024;

#[derive(Serialize)]
struct Document<'a> {
    version: u8,
    entries: &'a BTreeMap<String, Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    version: u8,
    #[serde(deserialize_with = "unique")]
    entries: BTreeMap<String, Entry>,
}

pub(super) fn unique<'de, D, V>(input: D) -> Result<BTreeMap<String, V>, D::Error>
where
    D: serde::Deserializer<'de>,
    V: Deserialize<'de>,
{
    struct Unique<V>(std::marker::PhantomData<V>);
    impl<'de, V: Deserialize<'de>> serde::de::Visitor<'de> for Unique<V> {
        type Value = BTreeMap<String, V>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a catalog object with distinct keys")
        }

        fn visit_map<M: serde::de::MapAccess<'de>>(
            self,
            mut map: M,
        ) -> Result<Self::Value, M::Error> {
            let mut values = BTreeMap::new();
            while let Some((k, v)) = map.next_entry()? {
                if values.insert(k, v).is_some() {
                    return Err(serde::de::Error::custom("duplicate catalog key"));
                }
            }
            Ok(values)
        }
    }
    input.deserialize_map(Unique(std::marker::PhantomData))
}

fn read(file: PathBuf) -> Result<Catalog> {
    let meta = std::fs::symlink_metadata(&file)?;
    ensure!(
        meta.is_file() && meta.len() <= MAX_DOCUMENT,
        "invalid catalog file"
    );
    let mut bytes = Zeroizing::new(Vec::new());
    std::fs::File::open(file)?
        .take(MAX_DOCUMENT + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= MAX_DOCUMENT, "catalog too large");
    let doc: Input =
        serde_json::from_slice(&bytes).map_err(|_| anyhow!("invalid catalog document"))?;
    ensure!(
        doc.version == 1 && !doc.entries.is_empty(),
        "invalid catalog version or empty catalog"
    );
    for (id, entry) in &doc.entries {
        check_id(id)?;
        check_id(&entry.vault)?;
        let labels = public_fields(&entry.kind)?;
        ensure!(
            !entry.name.is_empty() && !entry.name.chars().any(char::is_control),
            "invalid name"
        );
        for (name, value) in &entry.policy {
            ensure!(
                (labels.contains(&name.as_str()) || (entry.kind == API_TAG && name == "origin"))
                    && !value.contains("PRIVATE KEY"),
                "invalid policy field"
            );
        }
        let count = match entry.kind.as_str() {
            TARGET_TAG if entry.policy.get("mode").is_some_and(|v| v.trim() == "cert") => 0,
            nomad::TAG => nomad::CREDENTIALS.len(),
            super::super::aws::KEY => 2,
            super::super::aws::TARGET => 0,
            _ => 1,
        };
        ensure!(entry.slots.len() == count, "wrong credential count");
        for (role, (field, kind)) in &entry.slots {
            let native = field == "private_key"
                && matches!(
                    entry.kind.as_str(),
                    CA_TAG | COMMIT_SIGNING_TAG | RELEASE_SIGNING_TAG
                );
            ensure!(
                is_slot(&entry.kind, role)
                    && (!matches!(entry.kind.as_str(), CA_TAG | COMMIT_SIGNING_TAG) || native)
                    && (kind == "CONCEALED" || (native && kind == "SSHKEY")),
                "invalid credential binding"
            );
        }
    }
    Ok(Catalog(doc.entries))
}

async fn locked(db: &mut sqlx::PgConnection, pin: &str) -> Result<Catalog> {
    let stopped: bool = sqlx::query_scalar(
        "SELECT pg_try_advisory_xact_lock(hashtextextended(current_schema(),1))",
    )
    .fetch_one(&mut *db)
    .await?;
    ensure!(stopped, "stop the broker before editing policy");
    sqlx::raw_sql(
        "LOCK TABLE broker_identity, requests, grants, automatic_rules,
        native_requests, device_reads, agents, warden_catalog.entries,
        warden_catalog.bindings IN SHARE ROW EXCLUSIVE MODE",
    )
    .execute(&mut *db)
    .await?;
    let old = Catalog::load(db).await?;
    ensure!(old.digest()? == pin, "stale policy");
    Ok(old)
}

async fn replace(
    db: &mut sqlx::PgConnection,
    next: &Catalog,
    pin: &str,
    digest: &str,
) -> Result<()> {
    let old = locked(db, pin).await?;
    let active: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM grants WHERE revoked_at IS NULL AND not_after > extract(epoch FROM transaction_timestamp()))
        OR EXISTS (SELECT FROM requests WHERE status='pending')
        OR EXISTS (SELECT FROM automatic_rules WHERE state='enabled')
        OR EXISTS (SELECT FROM native_requests WHERE state IN ('pending','approved'))
        OR EXISTS (SELECT FROM device_reads d JOIN agents a ON a.name=d.agent WHERE a.revoked_at IS NULL)")
        .fetch_one(&mut *db).await?;
    ensure!(!active, "outstanding approvals");
    let changed = old
        .0
        .keys()
        .chain(next.0.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|id| old.0.get(*id) != next.0.get(*id))
        .cloned()
        .collect::<Vec<_>>();
    ensure!(!changed.is_empty(), "no policy changes");
    let updated =
        sqlx::query("UPDATE broker_identity SET catalog=$1 WHERE version=1 AND catalog=$2")
            .bind(digest)
            .bind(pin)
            .execute(&mut *db)
            .await?;
    ensure!(
        updated.rows_affected() == 1,
        "deployment is not bound to the approved revision"
    );
    sqlx::raw_sql("DELETE FROM warden_catalog.bindings; DELETE FROM warden_catalog.entries")
        .execute(&mut *db)
        .await?;
    next.write_rows(db).await?;
    record(db, pin, digest, changed).await
}

async fn record(
    db: &mut sqlx::PgConnection,
    pin: &str,
    digest: &str,
    changed: Vec<String>,
) -> Result<()> {
    sqlx::query("INSERT INTO warden_catalog.changes(previous,revision,changed) VALUES($1,$2,$3)")
        .bind(pin)
        .bind(digest)
        .bind(changed)
        .execute(db)
        .await?;
    Ok(())
}

fn addition<'a>(old: &Catalog, next: &'a Catalog) -> Result<(&'a String, &'a Entry)> {
    ensure!(
        next.0.len() == old.0.len() + 1 && old.0.iter().all(|(id, e)| next.0.get(id) == Some(e)),
        "not a single addition"
    );
    let (id, entry) = next
        .0
        .iter()
        .find(|(id, _)| !old.0.contains_key(*id))
        .ok_or_else(|| anyhow!("missing addition"))?;
    ensure!(
        entry.kind == nomad::TAG
            && entry
                .policy
                .get("mode")
                .is_some_and(|mode| mode == "management")
            && entry.policy.keys().map(String::as_str).eq([
                "audience",
                "auth_method",
                "ca_pem",
                "mode",
                "origin"
            ])
            && old
                .0
                .values()
                .all(|peer| peer.vault == entry.vault
                    && !peer.name.eq_ignore_ascii_case(&entry.name)),
        "expected a fresh management target in the pinned vault"
    );
    let mut fields = BTreeSet::new();
    for (field, _) in entry.slots.values() {
        check_id(field)?;
        ensure!(
            fields.insert(field)
                && old
                    .0
                    .values()
                    .all(|peer| peer.slots.values().all(|(prior, _)| prior != field)),
            "credential binding reused"
        );
    }
    Ok((id, entry))
}

impl OnePasswordConnect {
    // Connect item versions change on every edit. Bracket the full check,
    // including the cross-target comparison of both Nomad public keys.
    async fn nomad_versions(&self, catalog: &Catalog) -> Result<Vec<i64>> {
        #[derive(Deserialize)]
        struct Version {
            version: i64,
        }
        let mut versions = Vec::new();
        for (id, entry) in &catalog.0 {
            if entry.kind == nomad::TAG {
                let bytes = self
                    .get_found(&["v1", "vaults", &entry.vault, "items", id], &[])
                    .await
                    .map_err(|_| anyhow!("cannot check binding"))?
                    .ok_or_else(|| anyhow!("missing binding"))?;
                let item: Version = serde_json::from_slice(&bytes)?;
                ensure!(item.version > 0, "invalid item version");
                versions.push(item.version);
            }
        }
        Ok(versions)
    }

    /// Append exactly one isolated management target while the broker is stopped.
    ///
    /// # Errors
    /// Reject stale bindings, existing-entry edits and credential drift.
    pub async fn extend_catalog(
        mut self,
        file: PathBuf,
        pool: &PgPool,
        pin: &str,
        audience: &str,
        commit: bool,
    ) -> Result<(usize, String)> {
        let next = tokio::task::spawn_blocking(move || read(file)).await??;
        let digest = next.digest()?;
        let count = next.0.len();
        self.catalog = Some(Box::new(next));
        let next = self
            .catalog
            .as_deref()
            .ok_or_else(|| anyhow!("missing catalog"))?;
        let result: Result<()> = async {
            let mut tx = pool.begin().await?;
            let old = locked(&mut tx, pin).await?;
            let (id, entry) = addition(&old, next)?;
            let updated = sqlx::query(
                "UPDATE broker_identity SET catalog=$1
                 WHERE version=1 AND catalog=$2 AND audience=$3",
            )
            .bind(&digest)
            .bind(pin)
            .bind(audience)
            .execute(&mut *tx)
            .await?;
            ensure!(updated.rows_affected() == 1, "deployment binding mismatch");
            let versions = self.nomad_versions(next).await?;
            self.validate_catalog().await?;
            Catalog(BTreeMap::from([(id.clone(), entry.clone())]))
                .write_rows(&mut tx)
                .await?;
            ensure!(
                Catalog::load(&mut tx).await? == *next,
                "catalog readback mismatch"
            );
            record(&mut tx, pin, &digest, vec![id.clone()]).await?;
            ensure!(
                self.nomad_versions(next).await? == versions,
                "credential drift"
            );
            if commit {
                tx.commit().await?;
            } else {
                tx.rollback().await?;
            }
            Ok(())
        }
        .await;
        result.map_err(|_| {
            anyhow!("catalog extension refused or interrupted, verify deployment and revision")
        })?;
        Ok((count, digest))
    }

    /// Export pinned catalog metadata to a private, exclusively created document.
    ///
    /// # Errors
    /// Fails for unpinned clients or an unavailable destination.
    pub async fn export_catalog(&self, path: PathBuf) -> Result<()> {
        let entries = &self
            .catalog
            .as_ref()
            .ok_or_else(|| anyhow!("unbound catalog"))?
            .0;
        let data = serde_json::to_vec_pretty(&Document {
            version: 1,
            entries,
        })?;
        tokio::task::spawn_blocking(move || {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?;
            file.write_all(&data)?;
            file.sync_all()
        })
        .await??;
        Ok(())
    }

    /// Validate a complete policy file against live credential bindings before taking locks.
    ///
    /// # Errors
    /// Rejects invalid documents, active writers, stale revisions and surviving approvals.
    pub async fn import_catalog(
        mut self,
        file: PathBuf,
        previous: Option<(PgPool, String)>,
        commit: bool,
    ) -> Result<(usize, String)> {
        let catalog = tokio::task::spawn_blocking(move || read(file)).await??;
        let digest = catalog.digest()?;
        let count = catalog.0.len();
        self.catalog = Some(Box::new(catalog));
        self.validate_catalog()
            .await
            .map_err(|_| anyhow!("invalid policy or unavailable credential"))?;
        let catalog = self
            .catalog
            .take()
            .ok_or_else(|| anyhow!("missing catalog"))?;
        let (pool, previous) = if let Some((pool, pin)) = previous {
            (pool, Some(pin))
        } else {
            (Self::catalog_pool().await?, None)
        };
        let result: Result<()> = async {
            let mut tx = pool.begin().await?;
            if let Some(pin) = previous {
                replace(&mut tx, &catalog, &pin, &digest).await?;
            } else {
                catalog.insert(&mut tx).await?;
                sqlx::query("INSERT INTO warden_catalog.changes(revision,changed) VALUES($1,$2)")
                    .bind(&digest)
                    .bind(catalog.0.keys().cloned().collect::<Vec<_>>())
                    .execute(&mut *tx)
                    .await?;
            }
            ensure!(
                Catalog::load(&mut tx).await? == *catalog,
                "catalog readback mismatch"
            );
            if commit {
                tx.commit().await?;
            } else {
                tx.rollback().await?;
            }
            Ok(())
        }
        .await;
        result.map_err(|_| {
            anyhow!(
                "catalog change refused or interrupted, verify the deployment and previous revision"
            )
        })?;
        Ok((count, digest))
    }
}
