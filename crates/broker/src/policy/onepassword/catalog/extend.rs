//! Offline additions to a pinned catalog.
//!
//! Every grant, rule and pending request stays valid, so only what cannot change the meaning
//! of one may be added. docs/threat-model.md has the argument for each kind.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use anyhow::{Result, anyhow, ensure};
use serde::Deserialize;
use sqlx::PgPool;

use super::edit::{locked, read, record};
use super::{
    Catalog, Entry, GITHUB_APP_TAG, OnePasswordConnect, RELEASE_APP_TAG, check_id, issuer, nomad,
    tailscale,
};
use crate::store::missing_migration;

/// Why an extension is refused, in words for the operator. It never quotes a credential.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct Refused(String);

fn refuse<T>(why: impl Into<String>) -> Result<T, Refused> {
    Err(Refused(why.into()))
}

/// The entry `id` in messages. A name can hold anything but control characters.
fn shown(id: &str, entry: &Entry) -> String {
    format!(
        "\"{}\" ({}, item {id})",
        entry.name.escape_debug(),
        entry.kind
    )
}

fn has(catalog: &Catalog, kind: &str) -> bool {
    catalog.0.values().any(|entry| entry.kind == kind)
}

/// What `next` adds to `old`.
///
/// # Errors
/// [`Refused`] if it does anything else, or adds what could change what the owner approved.
fn additions(old: &Catalog, next: &Catalog) -> Result<BTreeMap<String, Entry>, Refused> {
    for (id, entry) in &old.0 {
        let what = match next.0.get(id) {
            Some(same) if same == entry => continue,
            Some(_) => "changes",
            None => "leaves out",
        };
        return refuse(format!(
            "the document {what} the entry {}. --extend only adds entries: for any other change, \
             use --replace",
            shown(id, entry)
        ));
    }
    let added: BTreeMap<_, _> = next
        .0
        .iter()
        .filter(|(id, _)| !old.0.contains_key(*id))
        .map(|(id, entry)| (id.clone(), entry.clone()))
        .collect();
    if added.is_empty() {
        return refuse("the document adds nothing to the catalog");
    }
    for (id, entry) in &added {
        check_kind(id, entry)?;
        check_fresh(id, entry, next)?;
    }
    check_issuer(old, next, &added)?;
    Ok(added)
}

/// Only a management target, an issuer or a tailnet, each with its own fields.
fn check_kind(id: &str, entry: &Entry) -> Result<(), Refused> {
    let fields = || entry.policy.keys().map(String::as_str);
    let is_known = match entry.kind.as_str() {
        nomad::TAG => {
            entry
                .policy
                .get("mode")
                .is_some_and(|mode| mode == "management")
                && fields().eq(["audience", "auth_method", "ca_pem", "mode", "origin"])
        }
        issuer::TAG => fields().eq(issuer::POLICY_FIELDS.iter().copied()),
        tailscale::TAG => {
            ["parent", "tailnet"]
                .iter()
                .all(|field| entry.policy.contains_key(*field))
                && fields().all(|field| tailscale::POLICY_FIELDS.contains(&field))
        }
        _ => {
            return refuse(format!(
                "--extend does not add {}. It adds Nomad management targets, one issuer and \
                 Tailscale targets: for any other entry, use --replace",
                shown(id, entry)
            ));
        }
    };
    if is_known {
        return Ok(());
    }
    refuse(match entry.kind.as_str() {
        nomad::TAG => format!(
            "--extend adds a Nomad target only with `mode` set to `management` and the fields \
             origin, ca_pem, auth_method and audience, which {} is not",
            shown(id, entry)
        ),
        _ => format!(
            "{} lacks a field that it needs. See docs/1password-items.md",
            shown(id, entry)
        ),
    })
}

/// Nothing of `entry` is that of another entry of `next`: approvals name a target, and a
/// credential serves one purpose.
fn check_fresh(id: &str, entry: &Entry, next: &Catalog) -> Result<(), Refused> {
    let me = shown(id, entry);
    let mut fields = BTreeSet::new();
    for (field, _) in entry.slots.values() {
        if check_id(field).is_err() {
            return refuse(format!("{me} names a credential field with a malformed ID"));
        }
        if !fields.insert(field) {
            return refuse(format!("{me} uses one credential field twice"));
        }
    }
    for (other, peer) in next.0.iter().filter(|(other, _)| *other != id) {
        let them = shown(other, peer);
        if peer.vault != entry.vault {
            return refuse(format!("{me} is not in the same vault as {them}"));
        }
        if peer.name.eq_ignore_ascii_case(&entry.name) {
            return refuse(format!(
                "{me} has the name of {them}. An approval names its target, so choose another"
            ));
        }
        if peer.slots.values().any(|(field, _)| fields.contains(field)) {
            return refuse(format!("{me} uses a credential field ID of {them}"));
        }
    }
    Ok(())
}

/// One issuer at most, and never one that brings a tailnet of the pinned catalog to life.
fn check_issuer(
    old: &Catalog,
    next: &Catalog,
    added: &BTreeMap<String, Entry>,
) -> Result<(), Refused> {
    let adds = |kind: &str| added.values().filter(|entry| entry.kind == kind).count();
    match adds(issuer::TAG) {
        0 => {}
        _ if has(old, issuer::TAG) => {
            return refuse("the catalog has an issuer already, and only one may be in it");
        }
        1 if has(old, tailscale::TAG) => {
            return refuse(
                "the catalog has a Tailscale target and no issuer, so no call to that target could \
                 be sent until now. With an issuer, the rules and requests that exist for it would \
                 start to work. Use --replace, for which you end them first",
            );
        }
        1 => {}
        several => {
            return refuse(format!(
                "the document adds {several} issuers, and only one may be in the catalog"
            ));
        }
    }
    if adds(tailscale::TAG) > 0 && !has(next, issuer::TAG) {
        return refuse(
            "a Tailscale target needs an issuer, and the catalog has none. Add the issuer in the \
             same document: --extend does not add it later",
        );
    }
    Ok(())
}

/// What `entry` is and what it brings, for the operator to review.
fn described(entry: &Entry) -> String {
    let name = entry.name.escape_debug();
    let field = |label: &str| {
        let value = entry.policy.get(label).map_or("", String::as_str);
        value.escape_debug().to_string()
    };
    match entry.kind.as_str() {
        issuer::TAG => format!(
            "adds warden's own issuer \"{name}\", {}\n  \
             WARNING: its key signs as warden. Whoever can change the key, or the files published \
             under that URL, can pose as warden to every service that trusts it.",
            field("issuer")
        ),
        tailscale::TAG => format!(
            "adds the Tailscale target \"{name}\": tailnet {}, parent identity {}\n  \
             Calls to Tailscale's API can then be approved, with at most what the parent identity \
             holds. Every enrolled agent sees the target's name and that limit.",
            field("tailnet"),
            field("parent")
        ),
        _ => format!(
            "adds the Nomad management target \"{name}\" at {}\n  \
             Calls to that cluster can then be approved. warden holds management rights there.",
            field("origin")
        ),
    }
}

impl OnePasswordConnect {
    /// The versions of the items whose keys are compared with one another. Connect changes one
    /// on every edit, so the same versions before and after a check say that it was of one state.
    async fn key_versions(&self, catalog: &Catalog) -> Result<Vec<i64>> {
        #[derive(Deserialize)]
        struct Version {
            version: i64,
        }
        let mut versions = Vec::new();
        for (id, entry) in &catalog.0 {
            if matches!(
                entry.kind.as_str(),
                nomad::TAG | issuer::TAG | GITHUB_APP_TAG | RELEASE_APP_TAG
            ) {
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

    /// Add Nomad management targets, the issuer and Tailscale targets while the broker is
    /// stopped. Gives how many entries there are then, their digest and what is added, in words.
    ///
    /// # Errors
    /// Reject stale bindings, any other change and credential drift.
    pub async fn extend_catalog(
        mut self,
        file: PathBuf,
        pool: &PgPool,
        pin: &str,
        commit: bool,
    ) -> Result<(usize, String, Vec<String>)> {
        let next = tokio::task::spawn_blocking(move || read(file)).await??;
        let digest = next.digest()?;
        let count = next.0.len();
        self.catalog = Some(Box::new(next));
        let next = self
            .catalog
            .as_deref()
            .ok_or_else(|| anyhow!("missing catalog"))?;
        let result: Result<Vec<String>> = async {
            if has(next, issuer::TAG) || has(next, tailscale::TAG) {
                // Before 0013 the catalog cannot hold them.
                if let Some(missing) = missing_migration(pool).await? {
                    return Err(Refused(missing.to_string()).into());
                }
            }
            let mut tx = pool.begin().await?;
            let old = locked(&mut tx, pin).await?;
            let added = additions(&old, next)?;
            let updated = sqlx::query("UPDATE broker_identity SET catalog=$1 WHERE catalog=$2")
                .bind(&digest)
                .bind(pin)
                .execute(&mut *tx)
                .await?;
            ensure!(updated.rows_affected() == 1, "deployment binding mismatch");
            let versions = self.key_versions(next).await?;
            self.validate_catalog().await.map_err(|e| {
                Refused(format!(
                    "the catalog with the additions cannot be used: {e}"
                ))
            })?;
            let (ids, said) = added
                .iter()
                .map(|(id, entry)| (id.clone(), described(entry)))
                .unzip();
            Catalog(added).write_rows(&mut tx).await?;
            ensure!(
                Catalog::load(&mut tx).await? == *next,
                "catalog readback mismatch"
            );
            record(&mut tx, pin, &digest, ids).await?;
            ensure!(
                self.key_versions(next).await? == versions,
                "credential drift"
            );
            if commit {
                tx.commit().await?;
            } else {
                tx.rollback().await?;
            }
            Ok(said)
        }
        .await;
        let added = result.map_err(|e| {
            if e.is::<Refused>() {
                return e.context("catalog extension refused, nothing was changed");
            }
            anyhow!("catalog extension refused or interrupted, verify deployment and revision")
        })?;
        Ok((count, digest, added))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(kind: &str, name: &str, policy: &[(&str, &str)], slots: &[(&str, &str)]) -> Entry {
        let text = |(label, value): &(&str, &str)| ((*label).to_owned(), (*value).to_owned());
        Entry {
            vault: "vault1".to_owned(),
            name: name.to_owned(),
            kind: kind.to_owned(),
            policy: policy.iter().map(text).collect(),
            slots: slots
                .iter()
                .map(text)
                .map(|(slot, field)| (slot, (field, "CONCEALED".to_owned())))
                .collect(),
        }
    }

    fn api() -> Entry {
        let policy = [("origin", "https://api.example.com"), ("methods", "GET")];
        entry(
            super::super::API_TAG,
            "home-api",
            &policy,
            &[("credential", "f1")],
        )
    }

    fn issuer_item(field: &str) -> Entry {
        let url = [("issuer", "https://issuer.example.org")];
        entry(issuer::TAG, "issuer", &url, &[("jwt_key", field)])
    }

    fn tailnet(name: &str) -> Entry {
        let policy = [("tailnet", "example.ts.net"), ("parent", "k1CNTRL")];
        entry(tailscale::TAG, name, &policy, &[])
    }

    fn manager(mode: &str) -> Entry {
        let policy = [
            ("origin", "https://cluster.example:4646"),
            ("ca_pem", "ca"),
            ("auth_method", "manager"),
            ("audience", "management"),
            ("mode", mode),
        ];
        let slots = [("identity_pem", "tls3"), ("jwt_key", "jwt3")];
        entry(nomad::TAG, "manager", &policy, &slots)
    }

    fn catalog(entries: &[(&str, Entry)]) -> Catalog {
        let entries = entries.iter();
        Catalog(
            entries
                .map(|(id, entry)| ((*id).to_owned(), entry.clone()))
                .collect(),
        )
    }

    /// The IDs that `added` adds to a catalog of `old`, or why it is refused.
    fn extend(old: &[(&str, Entry)], added: &[(&str, Entry)]) -> Result<Vec<String>, String> {
        let next = catalog(&[old, added].concat());
        additions(&catalog(old), &next)
            .map(|added| added.into_keys().collect())
            .map_err(|e| e.to_string())
    }

    #[track_caller]
    fn assert_refused(old: &[(&str, Entry)], added: &[(&str, Entry)], why: &str) {
        let refused = extend(old, added).unwrap_err();
        assert!(refused.contains(why), "{refused}");
    }

    #[test]
    fn each_kind_is_added_alone_and_with_the_others() {
        let old = [("i1", api())];
        let with_issuer = [("i1", api()), ("i2", issuer_item("jwt2"))];
        let ids = |ids: &[&str]| Ok(ids.iter().map(|id| (*id).to_owned()).collect());
        assert_eq!(extend(&old, &[("i3", manager("management"))]), ids(&["i3"]));
        assert_eq!(extend(&old, &[("i2", issuer_item("jwt2"))]), ids(&["i2"]));
        assert_eq!(
            extend(
                &with_issuer,
                &[("i4", tailnet("t1")), ("i5", tailnet("t2"))]
            ),
            ids(&["i4", "i5"])
        );
        let mut described = tailnet("t1");
        described
            .policy
            .insert("description".to_owned(), "the lab".to_owned());
        let all = [
            ("i2", issuer_item("jwt2")),
            ("i3", manager("management")),
            ("i4", described),
        ];
        assert_eq!(extend(&old, &all), ids(&["i2", "i3", "i4"]));
    }

    #[test]
    fn an_existing_entry_is_neither_changed_nor_removed() {
        let old = catalog(&[("i1", api()), ("i2", issuer_item("jwt2"))]);
        let mut changed = api();
        changed
            .policy
            .insert("methods".to_owned(), "POST".to_owned());
        let mut rebound = issuer_item("jwt2");
        rebound.slots = issuer_item("jwt9").slots;
        for (next, why) in [
            (vec![("i1", changed)], "changes the entry \"home-api\""),
            (vec![("i1", api()), ("i2", rebound)], "changes the entry"),
            (vec![("i1", api())], "leaves out the entry \"issuer\""),
        ] {
            let next = catalog(&[next, vec![("i4", tailnet("t1"))]].concat());
            let refused = additions(&old, &next).map(drop).unwrap_err().to_string();
            assert!(refused.contains(why), "{refused}");
        }
        let nothing = additions(&old, &old).map(drop).unwrap_err().to_string();
        assert!(nothing.contains("adds nothing"), "{nothing}");
    }

    #[test]
    fn only_one_issuer_is_ever_there() {
        let issuer = || issuer_item("jwt2");
        let mut second = issuer_item("jwt3");
        second.name = "other".to_owned();
        assert_refused(
            &[("i1", api()), ("i2", issuer())],
            &[("i3", second.clone())],
            "has an issuer already",
        );
        assert_refused(
            &[("i1", api())],
            &[("i2", issuer()), ("i3", second)],
            "adds 2 issuers",
        );
    }

    /// The rules and requests for a tailnet that could not be called would start to work.
    #[test]
    fn an_issuer_never_brings_a_tailnet_to_life() {
        assert_refused(
            &[("i1", api()), ("i4", tailnet("t1"))],
            &[("i2", issuer_item("jwt2"))],
            "would start to work",
        );
        assert_refused(
            &[("i1", api())],
            &[("i4", tailnet("t1"))],
            "needs an issuer",
        );
    }

    #[test]
    fn a_name_a_field_or_a_vault_of_another_entry_is_refused() {
        let old = [("i1", api()), ("i2", issuer_item("jwt2"))];
        assert_refused(&old, &[("i4", tailnet("Home-API"))], "has the name of");
        let twins = [("i4", tailnet("t1")), ("i5", tailnet("T1"))];
        assert_refused(&old, &twins, "has the name of");
        let mut elsewhere = tailnet("t1");
        elsewhere.vault = "vault2".to_owned();
        assert_refused(&old, &[("i4", elsewhere)], "not in the same vault");
        assert_refused(
            &old[..1],
            &[("i2", issuer_item("f1"))],
            "a credential field ID of",
        );
        let shared = [("i2", issuer_item("jwt3")), ("i3", manager("management"))];
        assert_refused(&old[..1], &shared, "a credential field ID of");
        assert_refused(&old[..1], &[("i2", issuer_item("a/b"))], "malformed ID");
    }

    #[test]
    fn any_other_kind_or_shape_is_refused() {
        let old = [("i1", api()), ("i2", issuer_item("jwt2"))];
        let mut other = api();
        other.name = "other".to_owned();
        assert_refused(&old, &[("i9", other)], "--extend does not add \"other\"");
        assert_refused(&old, &[("i9", manager("api"))], "`management`");
        let mut partial = tailnet("t1");
        partial.policy.remove("parent");
        assert_refused(&old, &[("i9", partial)], "lacks a field");
    }

    #[test]
    fn what_is_added_is_said_on_lines_of_its_own() {
        let mut forged = issuer_item("jwt2");
        forged.name = "a\u{202e}b".to_owned();
        let said = described(&forged);
        assert!(said.contains("https://issuer.example.org"), "{said}");
        assert!(
            said.contains("can pose as warden to every service"),
            "{said}"
        );
        assert!(!said.contains('\u{202e}'), "{said}");
        let said = described(&tailnet("t1"));
        for part in ["\"t1\"", "example.ts.net", "k1CNTRL"] {
            assert!(said.contains(part), "{said}");
        }
    }
}
