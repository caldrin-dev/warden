//! Offline removal of API secrets from a pinned catalog.
//!
//! Every other entry, grant and rule stays. What names a removed secret ends with it, or
//! keeps it from being removed. The removed items are never fetched, so one that is archived
//! or deleted can be removed. docs/threat-model.md has the argument.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, anyhow, ensure};
use sqlx::PgPool;

use super::edit::{Refused, locked, record};
use super::extend::{policy_line, shown};
use super::{API_TAG, Catalog, Entry, OnePasswordConnect};
use crate::approval::pages::utc_parts;
use crate::audit::AuditError;
use crate::requests::removed_secret::{Ended, EndedWhat, end_access_to, what_names};
use crate::requests::{StoredEntries, lock_writes, store_ending};
use crate::store::missing_migration;

/// What every refusal starts with.
const REFUSED: &str = "catalog removal refused, nothing was changed";

/// Why the write lock could not be had in time.
const IN_USE: &str = "a broker or another command is writing to this database: stop it first";

fn refuse<T>(why: impl Into<String>) -> Result<T, Refused> {
    Err(Refused(why.into()))
}

/// What a removal did, or would do.
pub struct Removal {
    /// How many entries the catalog has then.
    pub count: usize,
    /// Its revision.
    pub digest: String,
    /// What is removed and what ends with it, in words.
    pub said: Vec<String>,
    /// The audit entries of what ended, which wait for the log. None after a preview.
    pub entries: StoredEntries,
}

/// The catalog without the entries `items`, and those entries.
///
/// # Errors
/// [`Refused`] if an item is not an API secret of `old`, is given twice or has the name of an
/// entry that stays, or if nothing would be left.
fn without(old: &Catalog, items: &[String]) -> Result<(Catalog, BTreeMap<String, Entry>), Refused> {
    let mut removed = BTreeMap::new();
    for id in items {
        let given = id.escape_debug();
        let Some(entry) = old.0.get(id) else {
            let secrets: Vec<_> = old
                .0
                .iter()
                .filter(|(_, entry)| entry.kind == API_TAG)
                .map(|(id, entry)| format!("\"{}\" ({id})", entry.name.escape_debug()))
                .collect();
            let there = if secrets.is_empty() {
                "This catalog has no API secret".to_owned()
            } else {
                format!(
                    "The API secrets of this catalog are: {}",
                    secrets.join(", ")
                )
            };
            return refuse(format!("no entry has the item ID \"{given}\". {there}"));
        };
        if removed.insert(id.clone(), entry.clone()).is_some() {
            return refuse(format!("the item ID \"{given}\" is given twice"));
        }
        if entry.kind != API_TAG {
            return refuse(format!(
                "--remove does not remove {}. It removes API secrets only: for any other entry, \
                 use --replace",
                shown(id, entry)
            ));
        }
    }
    let staying: BTreeMap<_, _> = old
        .0
        .iter()
        .filter(|(id, _)| !removed.contains_key(*id))
        .map(|(id, entry)| (id.clone(), entry.clone()))
        .collect();
    for (id, entry) in &removed {
        let namesake = staying
            .iter()
            .find(|(_, peer)| peer.name.eq_ignore_ascii_case(&entry.name));
        if let Some((other, peer)) = namesake {
            return refuse(format!(
                "{} has the name of {}, which stays. Without the first, what you approved for \
                 that name could lead to the second. Use --replace",
                shown(id, entry),
                shown(other, peer)
            ));
        }
    }
    if staying.is_empty() {
        return refuse("the catalog would be empty");
    }
    Ok((Catalog(staying), removed))
}

/// What the catalog records of the removed entry `id`, and what ends with it.
fn described(id: &str, entry: &Entry, ended: &[Ended]) -> String {
    let mut lines = vec![
        format!("removes the API secret \"{}\"", entry.name.escape_debug()),
        format!("1Password item: {id}, in vault {}", entry.vault),
    ];
    for (label, value) in &entry.policy {
        // A certificate that cannot be shown must not keep its entry in the catalog.
        let line = policy_line(label, value);
        lines.push(line.unwrap_or_else(|why| format!("{label}: cannot be shown, {why}")));
    }
    for (slot, (field, _)) in &entry.slots {
        lines.push(format!("{slot}: the value of field {field}"));
    }
    let mut ends = ended.iter().filter(|e| e.name == entry.name).peekable();
    if ends.peek().is_none() {
        lines.push("nothing that you approved names it".to_owned());
    }
    lines.extend(ends.map(|ended| match &ended.what {
        EndedWhat::Rule { id, agent, state } => {
            let state = if state == "needs_review" {
                "needs review"
            } else {
                state
            };
            format!(
                "ends the saved rule {id} of {} ({})",
                agent.escape_debug(),
                state.escape_debug()
            )
        }
        EndedWhat::Grant {
            id,
            agent,
            not_after,
        } => {
            let (date, time) = utc_parts(*not_after);
            format!(
                "ends the grant {} of {}, which lasts until {date} {time}",
                id.escape_debug(),
                agent.escape_debug()
            )
        }
    }));
    lines.join("\n  ")
}

impl OnePasswordConnect {
    /// Take the API secrets `items` out of the catalog while the broker is stopped, and end
    /// the rules and grants that name them.
    ///
    /// # Errors
    /// Reject stale bindings, other kinds, what still names a removed secret and cannot be
    /// ended, rows that cannot be read and a catalog that cannot be used without the entries.
    pub async fn remove_from_catalog(
        mut self,
        items: &[String],
        pool: &PgPool,
        pin: &str,
        commit: bool,
    ) -> Result<Removal> {
        let result: Result<Removal> = async {
            let mut tx = pool.begin().await?;
            // The tables that are read here need them all.
            if let Some(missing) = missing_migration(&mut *tx).await? {
                return Err(Refused(missing.to_string()).into());
            }
            // Every writer takes this lock before it takes one of a table.
            lock_writes(&mut tx)
                .await
                .map_err(|e| match AuditError::from(e) {
                    AuditError::LockTimeout => Refused(IN_USE.into()).into(),
                    other => anyhow!(other),
                })?;
            // The database's time, as for a replacement: that of this host decides nothing. It is
            // when the transaction began, so nothing that is still live counts as over.
            let now: i64 = sqlx::query_scalar(
                "SELECT floor(extract(epoch FROM transaction_timestamp()))::bigint",
            )
            .fetch_one(&mut *tx)
            .await?;
            let old = locked(&mut tx, pin).await?;
            sqlx::raw_sql(
                "LOCK TABLE automatic_rule_versions, proxy_launcher_policy, delegates,
                delegate_limits, trusted_apps, unwritten_audit IN SHARE ROW EXCLUSIVE MODE",
            )
            .execute(&mut *tx)
            .await?;
            let (next, removed) = without(&old, items)?;
            let names: BTreeSet<&str> = removed.values().map(|e| e.name.as_str()).collect();
            let to_end = what_names(&mut tx, &names, now).await?.map_err(|held| {
                let held: Vec<_> = held.iter().map(ToString::to_string).collect();
                Refused(held.join("\n"))
            })?;
            let (count, digest) = (next.0.len(), next.digest()?);
            self.catalog = Some(Box::new(next));
            self.validate_catalog().await.map_err(|e| {
                Refused(format!(
                    "the catalog without the removed entries cannot be used: {e}"
                ))
            })?;
            let (ended, events) = end_access_to(&mut tx, to_end, now).await?;
            let entries = store_ending(&mut tx, &events, now).await?;
            let updated = sqlx::query("UPDATE broker_identity SET catalog=$1 WHERE catalog=$2")
                .bind(&digest)
                .bind(pin)
                .execute(&mut *tx)
                .await?;
            ensure!(updated.rows_affected() == 1, "deployment binding mismatch");
            let ids: Vec<String> = removed.keys().cloned().collect();
            sqlx::query("DELETE FROM warden_catalog.bindings WHERE item_id = ANY($1)")
                .bind(&ids)
                .execute(&mut *tx)
                .await?;
            let deleted = sqlx::query("DELETE FROM warden_catalog.entries WHERE item_id = ANY($1)")
                .bind(&ids)
                .execute(&mut *tx)
                .await?;
            ensure!(
                deleted.rows_affected() == u64::try_from(ids.len())?,
                "catalog entry count mismatch"
            );
            let next = self
                .catalog
                .as_deref()
                .ok_or_else(|| anyhow!("missing catalog"))?;
            ensure!(
                Catalog::load(&mut tx).await? == *next,
                "catalog readback mismatch"
            );
            record(&mut tx, pin, &digest, ids).await?;
            let said = removed
                .iter()
                .map(|(id, entry)| described(id, entry, &ended))
                .collect();
            let entries = if commit {
                tx.commit().await?;
                entries
            } else {
                tx.rollback().await?;
                StoredEntries::default()
            };
            Ok(Removal {
                count,
                digest,
                said,
                entries,
            })
        }
        .await;
        result.map_err(|e| {
            if e.is::<Refused>() {
                return e.context(REFUSED);
            }
            anyhow!("catalog removal refused or interrupted, verify deployment and revision")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalog(entries: &[(&str, &str, &str)]) -> Catalog {
        let entry = |kind: &str, name: &str| Entry {
            vault: "vault1".to_owned(),
            name: name.to_owned(),
            kind: kind.to_owned(),
            policy: BTreeMap::new(),
            slots: BTreeMap::new(),
        };
        Catalog(
            entries
                .iter()
                .map(|(id, kind, name)| ((*id).to_owned(), entry(kind, name)))
                .collect(),
        )
    }

    /// The IDs that stay, or why it is refused.
    fn remove(old: &Catalog, items: &[&str]) -> Result<Vec<String>, String> {
        let items: Vec<_> = items.iter().map(|id| (*id).to_owned()).collect();
        without(old, &items)
            .map(|(next, _)| next.0.into_keys().collect())
            .map_err(|e| e.to_string())
    }

    #[test]
    fn only_api_secrets_that_are_there_and_leave_something_are_removed() {
        let other_kinds = [
            "warden:ssh-target",
            "warden:ssh-ca",
            "warden:nomad",
            "warden:tailscale",
            "warden:issuer",
            "warden:aws",
            "warden:aws-target",
            "warden:github-app",
            "warden:github-release-app",
            "warden:release-signing",
            "warden:commit-signing",
        ];
        let old = catalog(&[
            ("i1", API_TAG, "home-api"),
            ("i2", API_TAG, "lab-api"),
            ("i3", "warden:nomad", "manager"),
        ]);
        assert_eq!(remove(&old, &["i1"]), Ok(vec!["i2".into(), "i3".into()]));
        assert_eq!(remove(&old, &["i2", "i1"]), Ok(vec!["i3".into()]));
        for (items, why) in [
            (vec!["i9"], "\"home-api\" (i1), \"lab-api\" (i2)"),
            (vec!["i1", "i1"], "is given twice"),
            (vec!["i1", "i3"], "removes API secrets only"),
        ] {
            let refused = remove(&old, &items).unwrap_err();
            assert!(refused.contains(why), "{refused}");
        }
        for kind in other_kinds {
            let old = catalog(&[("i1", API_TAG, "home-api"), ("i2", kind, "other")]);
            let refused = remove(&old, &["i2"]).unwrap_err();
            assert!(refused.contains("removes API secrets only"), "{refused}");
        }
        let twins = catalog(&[
            ("i1", API_TAG, "home-api"),
            ("i2", "warden:nomad", "Home-API"),
        ]);
        let refused = remove(&twins, &["i1"]).unwrap_err();
        assert!(
            refused.contains("has the name of \"Home-API\""),
            "{refused}"
        );
        let none = catalog(&[("i1", "warden:nomad", "manager")]);
        let refused = remove(&none, &["i9"]).unwrap_err();
        assert!(refused.contains("has no API secret"), "{refused}");
        let last = catalog(&[("i1", API_TAG, "home-api")]);
        let refused = remove(&last, &["i1"]).unwrap_err();
        assert!(refused.contains("would be empty"), "{refused}");
    }
}
