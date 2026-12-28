//! Offline operator edits. Serving never needs write access to these tables.
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::PathBuf;

use anyhow::{Context as _, Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use zeroize::Zeroizing;

use super::{
    API_TAG, CA_TAG, COMMIT_SIGNING_TAG, Catalog, Entry, OnePasswordConnect, RELEASE_SIGNING_TAG,
    check_id, credential_count, is_slot, public_fields,
};

const MAX_DOCUMENT: u64 = 16 * 1024 * 1024;

/// Why an edit is refused, in words for the operator. It never quotes a credential.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(super) struct Refused(pub(super) String);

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

pub(super) fn read(file: PathBuf) -> Result<Catalog> {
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
        check_entry(id, entry).with_context(|| {
            let name = entry.name.escape_debug();
            format!("the entry \"{name}\" (item {})", id.escape_debug())
        })?;
    }
    Ok(Catalog(doc.entries))
}

/// The shape of one entry of a document. An error names the field, and never quotes a value.
fn check_entry(id: &str, entry: &Entry) -> Result<()> {
    check_id(id).map_err(|_| anyhow!("malformed item ID"))?;
    check_id(&entry.vault).map_err(|_| anyhow!("malformed vault ID"))?;
    let labels = public_fields(&entry.kind)?;
    ensure!(
        !entry.name.is_empty() && !entry.name.chars().any(char::is_control),
        "invalid name"
    );
    for (label, value) in &entry.policy {
        let shown = label.escape_debug();
        ensure!(
            labels.contains(&label.as_str()) || (entry.kind == API_TAG && label == "origin"),
            "invalid policy field \"{shown}\": this kind has none of that name"
        );
        ensure!(
            !value.contains("PRIVATE KEY"),
            "invalid policy field \"{shown}\": it holds a private key"
        );
    }
    let needed = credential_count(&entry.kind, &entry.policy);
    let given = entry.slots.len();
    ensure!(
        given == needed,
        "wrong credential count: `slots` has {given}, and this entry needs {needed}"
    );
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
            "invalid credential binding \"{}\"",
            role.escape_debug()
        );
    }
    Ok(())
}

pub(super) async fn locked(db: &mut sqlx::PgConnection, pin: &str) -> Result<Catalog> {
    let stopped = crate::store::claim_stopped(&mut *db).await?;
    ensure!(
        stopped,
        Refused("a broker or another catalog command uses this deployment: stop it first".into())
    );
    sqlx::raw_sql(
        "LOCK TABLE broker_identity, requests, grants, automatic_rules,
        native_requests, device_reads, agents, warden_catalog.entries,
        warden_catalog.bindings IN SHARE ROW EXCLUSIVE MODE",
    )
    .execute(&mut *db)
    .await?;
    let old = Catalog::load(db).await?;
    ensure!(
        old.digest()? == pin,
        Refused("the catalog in the database has another revision than the one given".into())
    );
    // A change moves the deployment's pin, and the broker's first start is what sets it.
    let (is_pinned, is_imported): (bool, bool) = sqlx::query_as(
        "SELECT catalog IS NOT NULL, current_schema() = 'warden' FROM broker_identity",
    )
    .fetch_one(db)
    .await?;
    ensure!(
        is_pinned,
        Refused(
            if is_imported {
                "the imported database has no approved catalog, so there is none to change"
            } else {
                "the broker of this deployment has never started, so the deployment is not yet \
                 approved for a catalog: start it once with this WARDEN_CATALOG_REVISION, stop it, \
                 then run this again"
            }
            .into()
        )
    );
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
    let updated = sqlx::query("UPDATE broker_identity SET catalog=$1 WHERE catalog=$2")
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

pub(super) async fn record(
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

impl OnePasswordConnect {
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
        result.map_err(|e| {
            if e.is::<Refused>() {
                return e.context("catalog change refused, nothing was changed");
            }
            anyhow!(
                "catalog change refused or interrupted, verify the deployment and previous revision"
            )
        })?;
        Ok((count, digest))
    }
}
