//! Pinned Cloudflare account policy. Only the broker reads the issuer.
use super::{PolicyError, digest_parts};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

pub(crate) const ORIGIN: &str = "https://api.cloudflare.com";

/// One account. Zone IDs are explicit because a zone path does not carry the account ID.
#[derive(Clone)]
pub struct Target {
    pub(crate) origin: String,
    pub(crate) binding: Binding,
    pub(crate) issuer: Zeroizing<String>,
    pub(crate) client: reqwest::Client,
}

/// Pinned fields sufficient to identify a permission before reading any secret.
#[derive(Clone)]
pub struct Binding {
    pub(crate) account: String,
    pub(crate) zones: BTreeSet<String>,
    pub(crate) permissions: BTreeMap<String, String>,
    pub(crate) destination: String,
}

pub(crate) fn valid_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

impl Target {
    pub(crate) fn new(
        title: &str,
        id: &str,
        account: &str,
        zones: &str,
        permissions: &str,
        issuer: Zeroizing<String>,
    ) -> Result<Self, PolicyError> {
        let binding = Binding::new(title, id, account, zones, permissions)?;
        if !(32..=512).contains(&issuer.len())
            || !issuer.starts_with("cfat_")
            || !issuer
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(PolicyError::Invalid {
                item: title.into(),
                field: "credential".into(),
                reason: "expected an account API token".into(),
            });
        }
        let client = crate::github_http::client(None)
            .map_err(|_| PolicyError::Unavailable("Cloudflare HTTPS client unavailable".into()))?;
        Ok(Self {
            origin: ORIGIN.into(),
            binding,
            issuer,
            client,
        })
    }
}

impl Binding {
    pub(crate) fn new(
        title: &str,
        id: &str,
        account: &str,
        zones: &str,
        permissions: &str,
    ) -> Result<Self, PolicyError> {
        let invalid = |field: &str, reason: &str| PolicyError::Invalid {
            item: title.into(),
            field: field.into(),
            reason: reason.into(),
        };
        if !valid_id(account) {
            return Err(invalid("account", "expected the 32 character account ID"));
        }
        let destination = digest_parts(["cloudflare-v1", id, ORIGIN, account, zones, permissions]);
        let mut enrolled = BTreeSet::new();
        for zone in zones.split_ascii_whitespace() {
            if !valid_id(zone) || !enrolled.insert(zone.to_owned()) {
                return Err(invalid(
                    "zones",
                    "expected distinct zone IDs separated by whitespace",
                ));
            }
        }
        let mut choices = BTreeMap::new();
        for line in permissions.lines() {
            let bad = || {
                invalid(
                    "permissions",
                    "expected one distinct METHOD /template = permission per line",
                )
            };
            let (route, group) = line.split_once(" = ").ok_or_else(bad)?;
            if !warden_broker_proto::cloudflare::enrollment(route).is_some_and(|r| r.accepts(group))
                || line.chars().any(warden_broker_proto::is_hidden_char)
                || choices.insert(route.to_owned(), group.to_owned()).is_some()
            {
                return Err(bad());
            }
        }
        Ok(Self {
            account: account.to_owned(),
            zones: enrolled,
            permissions: choices,
            destination,
        })
    }
}
