//! Offline additions to a pinned catalog.
//!
//! Every grant, rule and pending request stays valid, so only what cannot change the meaning
//! of one may be added. docs/threat-model.md has the argument for each kind.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Result, anyhow, ensure};
use serde::Deserialize;
use sqlx::PgPool;
use warden_broker_proto::aws::RoleArn;

use super::super::aws;
use super::edit::{Refused, locked, read, record};
use super::{
    Catalog, Entry, GITHUB_APP_TAG, OnePasswordConnect, RELEASE_APP_TAG, check_id, issuer, nomad,
    tailscale,
};
use crate::policy::SecretBackend as _;
use crate::store::missing_migration;

/// What every refusal starts with.
const REFUSED: &str = "catalog extension refused, nothing was changed";

fn refuse<T>(why: impl Into<String>) -> Result<T, Refused> {
    Err(Refused(why.into()))
}

/// The entry `id` in messages. A name can hold anything but control characters.
pub(super) fn shown(id: &str, entry: &Entry) -> String {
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

/// The fields of an AWS target that only a native controller reads. What one may do is set apart
/// from the catalog, and can name a target that is not there yet. It can use none without
/// `service`, and that needs `custom`.
const NATIVE_FIELDS: &[&str] = &["service", "custom", "policy", "return_body"];

/// Only the kinds that docs/threat-model.md has an argument for, each with its own fields.
fn check_kind(id: &str, entry: &Entry) -> Result<(), Refused> {
    let me = shown(id, entry);
    let (needed, optional): (&[&str], &[&str]) = match entry.kind.as_str() {
        nomad::TAG => {
            if entry.policy.get("mode").map(String::as_str) != Some("management") {
                return refuse(format!(
                    "--extend adds a Nomad target only with `mode` set to `management`, and {me} \
                     has another mode or none"
                ));
            }
            (
                &["origin", "ca_pem", "auth_method", "audience", "mode"],
                &[],
            )
        }
        issuer::TAG => (issuer::POLICY_FIELDS, &[]),
        super::super::cloudflare::TAG => (&["account"], &["zones", "permissions"]),
        tailscale::TAG => (&["tailnet", "parent"], &["description"]),
        aws::TARGET => {
            let is_native = |field: &&&str| entry.policy.contains_key(**field);
            if let Some(field) = NATIVE_FIELDS.iter().find(is_native) {
                return refuse(format!(
                    "{me} has the field `{field}`, which is for native controllers. --extend adds \
                     only AWS targets that none of them can use: for this one, use --replace"
                ));
            }
            (
                &["role_arn", "regions", "max_window"],
                &["whole_role", "sensitive", "list", "description"],
            )
        }
        _ => {
            return refuse(format!(
                "--extend does not add {me}. It adds Nomad management targets, one issuer, \
                 Tailscale or Cloudflare targets, and AWS targets that no native controller can \
                 use. For any other entry, use --replace"
            ));
        }
    };
    if let Some(field) = needed.iter().find(|f| !entry.policy.contains_key(**f)) {
        return refuse(format!(
            "{me} lacks the field `{field}`. See docs/1password-items.md"
        ));
    }
    let is_known = |field: &str| needed.contains(&field) || optional.contains(&field);
    if let Some(field) = entry.policy.keys().find(|f| !is_known(f)) {
        return refuse(format!(
            "{me} has the field `{}`, which it cannot have here. See docs/1password-items.md",
            field.escape_debug()
        ));
    }
    Ok(())
}

/// Nothing of `entry` is that of another entry of `next`: approvals name a target, and a
/// credential serves one purpose.
fn check_fresh(id: &str, entry: &Entry, next: &Catalog) -> Result<(), Refused> {
    let me = shown(id, entry);
    let mut fields = BTreeMap::new();
    for (slot, (field, _)) in &entry.slots {
        if check_id(field).is_err() {
            return refuse(format!("{me} gives `{slot}` a malformed field ID"));
        }
        if let Some(other) = fields.insert(field, slot) {
            return refuse(format!(
                "{me} uses one credential field twice, for `{other}` and `{slot}`"
            ));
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
        let mut taken = peer.slots.values();
        if let Some(slot) = taken.find_map(|(field, _)| fields.get(field)) {
            return refuse(format!(
                "{me} uses for `{slot}` a credential field ID of {them}"
            ));
        }
    }
    Ok(())
}

/// One issuer at most, which every target that needs one has, and never one that brings a target
/// of the pinned catalog to life.
fn check_issuer(
    old: &Catalog,
    next: &Catalog,
    added: &BTreeMap<String, Entry>,
) -> Result<(), Refused> {
    let adds = |kind: &str| added.values().filter(|entry| entry.kind == kind).count();
    let issuers = adds(issuer::TAG);
    let users = adds(tailscale::TAG) + adds(aws::TARGET);
    if issuers > 0 && has(old, issuer::TAG) {
        return refuse("the catalog has an issuer already, and only one may be in it");
    }
    if issuers > 1 {
        return refuse(format!(
            "the document adds {issuers} issuers, and only one may be in the catalog"
        ));
    }
    let is_stranded = |kind: &str| has(old, kind) && !has(old, issuer::TAG);
    if is_stranded(aws::TARGET) && issuers + users > 0 {
        return refuse(
            "the catalog has an AWS target and no issuer. With an issuer, what a native controller \
             may do with that target would start to work. So --extend adds neither an issuer nor \
             a target that needs one to this catalog. Use --replace with a document that has an \
             issuer",
        );
    }
    if is_stranded(tailscale::TAG) && issuers + users > 0 {
        return refuse(
            "the catalog has a Tailscale target and no issuer. A call to that target that needs a \
             token from warden could not be sent until now, and with an issuer the rules and \
             requests that exist for it would start to work. So --extend adds neither an issuer \
             nor a target that needs one to this catalog. Use --replace with a document that has \
             an issuer. It first needs every grant, pending request, enabled rule, open request \
             of a native controller and device's read access to be ended, for all targets",
        );
    }
    if users > 0 && !has(next, issuer::TAG) {
        return refuse(
            "a Tailscale or AWS target needs an issuer, and the catalog has none. Add the issuer \
             first, or in the same document",
        );
    }
    Ok(())
}

/// A policy field of an entry for the operator to read, a CA as its fingerprints.
pub(super) fn policy_line(label: &str, value: &str) -> Result<String, String> {
    if label != "ca_pem" {
        return Ok(format!("{label}: {}", value.escape_debug()));
    }
    let found = crate::ca_fingerprints(value).map_err(|why| format!("`ca_pem` {why}"))?;
    let found = found.join(", ");
    Ok(format!("ca_pem, SHA-256 of each certificate: {found}"))
}

/// What the AWS target `entry` brings, or what keeps it from being told.
fn aws_brings(entry: &Entry) -> Result<String, String> {
    let field = |label: &str| entry.policy.get(label).map_or("", String::as_str);
    let role: RoleArn = field("role_arn")
        .parse()
        .map_err(|_| "`role_arn` names no role that warden can log in to".to_owned())?;
    let listed: Vec<_> = field("whole_role").split_ascii_whitespace().collect();
    let whole = if listed.is_empty() {
        String::new()
    } else {
        let listed = listed.join(", ");
        format!(
            "WARNING: `whole_role` has these sent with the whole role: {}. ",
            listed.escape_debug()
        )
    };
    Ok(format!(
        "Calls to AWS can then be approved, as the role {} in the account {}. What that role may do \
         is the most that they can do. They go to the regions {} and to AWS's global services. \
         {whole}A call that warden cannot limit to its own actions has the whole role too, and its \
         approval says so. No native controller can use this target, and `max_window` limits \
         nothing else. Every enrolled agent sees the target's name, account, role and regions, \
         unless `list` hides them.",
        role.name(),
        role.account(),
        field("regions").escape_debug(),
    ))
}

/// Everything that the catalog records of the entry `id`, and what it brings, for the operator
/// to review. `signer` is the ID of the issuer's key.
fn described(id: &str, entry: &Entry, signer: Option<&str>) -> Result<String, Refused> {
    let unusable = |why: String| Refused(format!("{}: {why}", shown(id, entry)));
    let role;
    let (what, brings) = match entry.kind.as_str() {
        aws::TARGET => {
            role = aws_brings(entry).map_err(unusable)?;
            ("the AWS target", role.as_str())
        }
        issuer::TAG => (
            "warden's own issuer",
            "WARNING: its key signs as warden. Whoever can change the key, or the files published \
             under that URL, can pose as warden to every service that trusts it.",
        ),
        super::super::cloudflare::TAG => (
            "the Cloudflare account",
            "WARNING: the issuer can create API tokens with account-wide privileges. Approval rules for a method and path cover every query and body.",
        ),
        tailscale::TAG => (
            "the Tailscale target",
            "Calls to Tailscale's API can then be approved, with at most what the parent identity \
             holds. Every enrolled agent sees the target's name and that limit.",
        ),
        _ => (
            "the Nomad management target",
            "Calls to that cluster can then be approved. warden holds management rights there.",
        ),
    };
    let mut lines = vec![
        format!("adds {what} \"{}\"", entry.name.escape_debug()),
        format!("1Password item: {id}, in vault {}", entry.vault),
    ];
    for (label, value) in &entry.policy {
        lines.push(policy_line(label, value).map_err(unusable)?);
    }
    for (slot, (field, _)) in &entry.slots {
        lines.push(format!("{slot}: the value of field {field}"));
    }
    if let Some(signer) = signer {
        lines.push(format!(
            "key ID now, which the revision does not cover: {signer}"
        ));
    }
    lines.push(brings.to_owned());
    Ok(lines.join("\n  "))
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
                nomad::TAG
                    | issuer::TAG
                    | super::super::cloudflare::TAG
                    | GITHUB_APP_TAG
                    | RELEASE_APP_TAG
            ) {
                let bytes = self
                    .get_found(&["v1", "vaults", &entry.vault, "items", id], &[])
                    .await
                    .map_err(|_| anyhow!("cannot check binding"))?
                    .ok_or_else(|| Refused(format!("{} is not in 1Password", shown(id, entry))))?;
                let item: Version = serde_json::from_slice(&bytes)?;
                ensure!(item.version > 0, "invalid item version");
                versions.push(item.version);
            }
        }
        Ok(versions)
    }

    /// Add entries of the kinds that cannot change what was approved while the broker is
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
        let next = tokio::task::spawn_blocking(move || read(file))
            .await?
            .map_err(|e| e.context(REFUSED))?;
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
            let mut said = Vec::new();
            for (id, entry) in &added {
                let signer = if entry.kind == issuer::TAG {
                    let issuer = self.issuer().await.map_err(|e| Refused(e.to_string()))?;
                    Some(issuer.published().key.kid)
                } else {
                    None
                };
                said.push(described(id, entry, signer.as_deref())?);
            }
            let ids = added.keys().cloned().collect();
            Catalog(added).write_rows(&mut tx).await?;
            ensure!(
                Catalog::load(&mut tx).await? == *next,
                "catalog readback mismatch"
            );
            record(&mut tx, pin, &digest, ids).await?;
            ensure!(
                self.key_versions(next).await? == versions,
                Refused(
                    "an item with a key was edited in 1Password during the check: run it again"
                        .into()
                )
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
                return e.context(REFUSED);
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

    /// An AWS target with what it needs and `more`.
    fn role(name: &str, more: &[(&str, &str)]) -> Entry {
        let needed = [
            ("role_arn", "arn:aws:iam::123456789012:role/warden-build"),
            ("regions", "eu-west-1 us-east-1"),
            ("max_window", "1h"),
        ];
        entry(aws::TARGET, name, &[&needed, more].concat(), &[])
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
        let stranded = [("i1", api()), ("i4", tailnet("t1"))];
        let (issuer, another) = (("i2", issuer_item("jwt2")), ("i5", tailnet("t2")));
        // Whatever is added, the way out is the same, and it is one that works.
        for added in [
            vec![issuer.clone()],
            vec![another.clone()],
            vec![issuer, another],
        ] {
            assert_refused(&stranded, &added, "would start to work");
            assert_refused(&stranded, &added, "Use --replace with a document");
        }
        let with_role = [("i1", api()), ("i6", role("build", &[]))];
        for added in [
            vec![("i2", issuer_item("jwt2"))],
            vec![("i7", role("deploy", &[]))],
            vec![("i2", issuer_item("jwt2")), ("i7", role("deploy", &[]))],
        ] {
            assert_refused(&with_role, &added, "has an AWS target and no issuer");
        }
        assert_refused(
            &stranded,
            &[("i2", issuer_item("jwt2")), ("i6", role("build", &[]))],
            "has a Tailscale target and no issuer",
        );
        let cluster = extend(&stranded, &[("i3", manager("management"))]);
        assert_eq!(cluster, Ok(vec!["i3".to_owned()]));
        assert_refused(
            &[("i1", api())],
            &[("i4", tailnet("t1"))],
            "Add the issuer first, or in the same document",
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
            "for `jwt_key` a credential field ID of \"home-api\"",
        );
        let shared = [("i2", issuer_item("jwt3")), ("i3", manager("management"))];
        assert_refused(&old[..1], &shared, "a credential field ID of");
        let malformed = [("i2", issuer_item("a/b"))];
        assert_refused(&old[..1], &malformed, "gives `jwt_key` a malformed field");
        let mut twice = manager("management");
        let field = ("tls3".to_owned(), "CONCEALED".to_owned());
        twice.slots.insert("jwt_key".to_owned(), field);
        let why = "one credential field twice, for `identity_pem` and `jwt_key`";
        assert_refused(&old, &[("i3", twice)], why);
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
        assert_refused(&old, &[("i9", partial)], "lacks the field `parent`");
        let mut partial = manager("management");
        partial.policy.remove("audience");
        assert_refused(&old, &[("i9", partial)], "lacks the field `audience`");
        let mut more = manager("management");
        more.policy.insert("job".to_owned(), "web".to_owned());
        assert_refused(&old, &[("i9", more)], "has the field `job`");
    }

    #[test]
    fn an_aws_target_is_added_only_if_no_native_controller_can_use_it() {
        let old = [("i1", api()), ("i2", issuer_item("jwt2"))];
        let optional = [
            ("whole_role", "sts:GetCallerIdentity"),
            ("sensitive", "yes"),
            ("list", "hidden"),
            ("description", "the builds"),
        ];
        let id = || Ok(vec!["i6".to_owned()]);
        assert_eq!(extend(&old, &[("i6", role("build", &[]))]), id());
        assert_eq!(extend(&old, &[("i6", role("build", &optional))]), id());
        let both = [("i2", issuer_item("jwt2")), ("i6", role("build", &[]))];
        let ids = vec!["i2".to_owned(), "i6".to_owned()];
        assert_eq!(extend(&old[..1], &both), Ok(ids));

        let with = |field| role("build", &[field]);
        let without = |field: &str| {
            let mut role = role("build", &[]);
            role.policy.remove(field);
            role
        };
        let secret = Entry {
            slots: api().slots,
            ..role("build", &[])
        };
        for (added, why) in [
            (with(("service", "ec2")), "`service`, which is for native"),
            // Refused whatever it says.
            (with(("custom", "no")), "`custom`, which is for native"),
            (with(("policy", "{}")), "`policy`, which is for native"),
            (with(("return_body", "no")), "`return_body`, which is for"),
            (with(("origin", "x")), "`origin`, which it cannot have"),
            (without("role_arn"), "lacks the field `role_arn`"),
            (without("regions"), "lacks the field `regions`"),
            (without("max_window"), "lacks the field `max_window`"),
            (role("Home-API", &[]), "has the name of \"home-api\""),
            (secret, "a credential field ID of \"home-api\""),
        ] {
            let refused = extend(&old, &[("i6", added)]).unwrap_err();
            assert!(refused.contains(why), "not refused with: {why}");
        }
        let refused = extend(&old[..1], &[("i6", role("build", &[]))]).unwrap_err();
        assert!(refused.contains("needs an issuer"), "without an issuer");

        let mut changed = api();
        changed.name = "other".to_owned();
        let next = catalog(&[
            ("i1", changed),
            ("i2", issuer_item("jwt2")),
            ("i6", role("build", &[])),
        ]);
        let refused = additions(&catalog(&old), &next).map(drop).unwrap_err();
        assert!(
            refused.to_string().contains("changes the entry"),
            "a changed entry"
        );
    }

    #[test]
    fn the_preview_of_an_aws_target_says_what_its_calls_can_do() {
        let whole = "sts:GetCallerIdentity\ncloudformation:CreateStack";
        let said = described("i6", &role("build", &[("whole_role", whole)]), None).unwrap();
        for (index, part) in [
            "adds the AWS target \"build\"\n  1Password item: i6, in vault vault1\n",
            "\n  role_arn: arn:aws:iam::123456789012:role/warden-build\n",
            "\n  regions: eu-west-1 us-east-1\n",
            "\n  max_window: 1h\n",
            "as the role warden-build in the account 123456789012.",
            "whole role: sts:GetCallerIdentity, cloudformation:CreateStack.",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(said.contains(part), "part {index}");
        }
        let said = described("i6", &role("build", &[]), None).unwrap();
        assert!(!said.contains("WARNING"), "no operation is listed");
        let mut unusable = role("build", &[]);
        unusable
            .policy
            .insert("role_arn".to_owned(), "x".to_owned());
        let refused = described("i6", &unusable, None).unwrap_err();
        assert!(refused.to_string().contains("`role_arn`"), "no role");
    }

    /// The operator approves what they read: all that the entry records has to be there.
    #[test]
    fn all_that_an_entry_records_is_said_on_lines_of_its_own() {
        let mut forged = issuer_item("jwt2");
        forged.name = "a\u{202e}b\n".to_owned();
        assert_eq!(
            described("i2", &forged, Some("the-kid")).unwrap(),
            "adds warden's own issuer \"a\\u{202e}b\\n\"\n  \
             1Password item: i2, in vault vault1\n  \
             issuer: https://issuer.example.org\n  \
             jwt_key: the value of field jwt2\n  \
             key ID now, which the revision does not cover: the-kid\n  \
             WARNING: its key signs as warden. Whoever can change the key, or the files published \
             under that URL, can pose as warden to every service that trusts it."
        );

        let mut lab = tailnet("t1");
        let text = "the lab\u{202e}".to_owned();
        lab.policy.insert("description".to_owned(), text);
        let said = described("i4", &lab, None).unwrap();
        for part in [
            "adds the Tailscale target \"t1\"\n  1Password item: i4, in vault vault1\n",
            "\n  description: the lab\\u{202e}\n",
            "\n  tailnet: example.ts.net\n",
            "\n  parent: k1CNTRL\n",
        ] {
            assert!(said.contains(part), "{said}");
        }
        assert!(!said.contains("key ID"), "{said}");

        let ca = include_str!("../../../../tests/fixtures/throwaway-test-only-ca.pem");
        let mut cluster = manager("management");
        cluster.policy.insert("ca_pem".to_owned(), ca.to_owned());
        let said = described("i3", &cluster, None).unwrap();
        let fingerprint = crate::ca_fingerprints(ca).unwrap().join(", ");
        for part in [
            "1Password item: i3, in vault vault1\n",
            "\n  origin: https://cluster.example:4646\n",
            "\n  auth_method: manager\n",
            "\n  audience: management\n",
            "\n  mode: management\n",
            "\n  identity_pem: the value of field tls3\n",
            "\n  jwt_key: the value of field jwt3\n",
            &format!("\n  ca_pem, SHA-256 of each certificate: {fingerprint}\n"),
        ] {
            assert!(said.contains(part), "{said}");
        }
        let unusable = described("i3", &manager("management"), None).unwrap_err();
        assert!(unusable.to_string().contains("`ca_pem`"), "{unusable}");
    }
}
