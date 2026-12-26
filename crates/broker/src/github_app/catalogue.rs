//! Join GitHub's live registration and installation to operator policy.
//! No public reference data can raise any of those limits. Discovery never
//! returns App IDs, private metadata, credentials or upstream error bodies.
use super::{GithubApi, MintError, jwt};
use crate::{
    github_http::{self, Payload},
    policy::GithubAppKey,
};
use http::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use warden_broker_proto::github_permissions::{Level, Permission, PermissionSet, valid_name};

#[derive(Deserialize)]
struct Registration {
    id: u64,
    client_id: Option<String>,
    permissions: Rights,
}

#[derive(Deserialize)]
struct Account {
    login: String,
}

#[derive(Deserialize)]
struct Installation {
    id: u64,
    app_id: u64,
    account: Account,
    suspended_at: Option<String>,
    permissions: Rights,
}

// Keep one value per identifier. Duplicate JSON object keys must not silently
// turn a lower level into a higher one. An unrecognised rank grants nothing.
pub(super) struct Rights(pub(super) BTreeMap<String, String>);

impl<'de> Deserialize<'de> for Rights {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Rights;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a bounded set of unique GitHub permissions")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Rights, A::Error> {
                use serde::de::Error as _;
                let mut values = BTreeMap::new();
                while let Some((name, value)) = map.next_entry::<String, String>()? {
                    if values.len() >= 512
                        || !valid_name(&name)
                        || values.insert(name, value).is_some()
                    {
                        return Err(A::Error::custom("invalid permission set"));
                    }
                }
                Ok(Rights(values))
            }
        }
        d.deserialize_map(Visitor)
    }
}

/// What GitHub says the App is registered for, and what its installation holds.
pub(super) struct Held {
    registered: Rights,
    installed: Rights,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Catalogue {
    pub(crate) checked_at: i64,
    pub(crate) reference_complete: bool,
    pub(crate) permissions: Vec<Row>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Row {
    pub(crate) name: String,
    scope: &'static str,
    levels: BTreeSet<Level>,
    #[serde(skip)]
    exact_levels: bool,
    app: Option<Level>,
    installed: Option<Level>,
    unrecognized: bool,
    default_level: Option<Level>,
    pub(crate) requestable: BTreeSet<Level>,
    pub(crate) extras: BTreeSet<Level>,
    pub(crate) delegated: BTreeSet<Level>,
    sensitive: BTreeSet<Level>,
}

impl GithubApi {
    async fn read_app<T: serde::de::DeserializeOwned>(
        &self,
        resource: &str,
        bearer: &str,
    ) -> Result<T, MintError> {
        let url = self.base.join(resource).map_err(|_| MintError::Malformed)?;
        let builder = github_http::request(
            &self.client()?,
            Method::GET,
            url,
            bearer,
            github_http::JSON,
            Payload::Empty,
        )?;
        let response = github_http::send(builder).await?;
        if response.status() != StatusCode::OK {
            return Err(MintError::Refused(response.status().as_u16()));
        }
        let raw = github_http::read_body(response, 256 * 1024).await?;
        serde_json::from_slice(&raw).map_err(|_| MintError::Malformed)
    }

    pub(crate) async fn catalogue(
        &self,
        key: &GithubAppKey,
        owner: &str,
        now: i64,
    ) -> Result<Catalogue, MintError> {
        self.live_permissions(key, Some(owner), now).await
    }

    /// Ask GitHub. The account and App must match before consulting public
    /// documentation, and a suspended installation is an error.
    pub(super) async fn held(
        &self,
        key: &GithubAppKey,
        owner: Option<&str>,
        now: i64,
    ) -> Result<Held, MintError> {
        let signer = key.clone();
        let bearer = tokio::task::spawn_blocking(move || jwt(&signer, now))
            .await
            .map_err(|_| MintError::Key)??;
        let app: Registration = self.read_app("app", &bearer).await?;
        if app.id == 0
            || !(app.id.to_string() == key.app_id()
                || app.client_id.as_deref() == Some(key.app_id()))
        {
            return Err(MintError::WrongScope);
        }
        let installation: Installation = self
            .read_app(
                &format!("app/installations/{}", key.installation_id()),
                &bearer,
            )
            .await?;
        drop(bearer);
        if installation.id != key.installation_id()
            || installation.app_id != app.id
            || owner.is_some_and(|value| !installation.account.login.eq_ignore_ascii_case(value))
            || installation.suspended_at.is_some()
        {
            return Err(MintError::WrongScope);
        }
        let held = Held {
            registered: app.permissions,
            installed: installation.permissions,
        };
        if [&held.registered, &held.installed]
            .iter()
            .any(|Rights(rights)| rights.get("metadata").map(String::as_str) != Some("read"))
        {
            return Err(MintError::Malformed);
        }
        Ok(held)
    }

    /// Registration and installation are both current requirements. A
    /// singleton may be inspected before the repo owner has been chosen.
    pub(crate) async fn live_permissions(
        &self,
        key: &GithubAppKey,
        owner: Option<&str>,
        now: i64,
    ) -> Result<Catalogue, MintError> {
        let held = self.held(key, owner, now).await?;
        self.describe(key, &held, now).await
    }

    /// What `held` means under the limits of `key`'s item.
    pub(super) async fn describe(
        &self,
        key: &GithubAppKey,
        held: &Held,
        now: i64,
    ) -> Result<Catalogue, MintError> {
        let Held {
            registered: Rights(registered),
            installed: Rights(installed),
        } = held;
        let reference = self.reference(now).await;
        let limits = key.permissions();
        let ceiling = limits.default.union(&limits.allowed_extras);
        let names: BTreeSet<String> = reference
            .entries
            .keys()
            .chain(registered.keys())
            .chain(installed.keys())
            .cloned()
            .chain(ceiling.iter().map(|p| p.name().to_owned()))
            .collect();
        if names.len() > 512 {
            return Err(MintError::TooLarge);
        }
        let mut permissions = Vec::with_capacity(names.len());
        for name in names {
            let doc = reference.entries.get(&name);
            let app = registered.get(&name).and_then(|l| l.parse::<Level>().ok());
            let held = installed.get(&name).and_then(|l| l.parse::<Level>().ok());
            let unrecognized = (registered.contains_key(&name) && app.is_none())
                || (installed.contains_key(&name) && held.is_none());
            let mut levels = doc.map_or_default(|e| e.levels.clone());
            // New permission names and levels can reach the App before the
            // public reference. A live value is evidence for that exact level.
            levels.extend(app);
            levels.extend(held);
            if name == "metadata" {
                levels.retain(|l| *l == Level::Read);
            }
            let mut row = Row {
                exact_levels: doc.is_some_and(|d| d.exact),
                scope: doc.and_then(|e| e.scope).unwrap_or("other"),
                app,
                installed: held,
                unrecognized,
                default_level: limits
                    .default
                    .iter()
                    .find(|p| p.name() == name)
                    .map(|p| p.level()),
                requestable: BTreeSet::new(),
                extras: BTreeSet::new(),
                delegated: BTreeSet::new(),
                sensitive: BTreeSet::new(),
                name,
                levels,
            };
            for &level in &row.levels {
                let right: Permission = format!("{}:{level}", row.name)
                    .parse()
                    .map_err(|_| MintError::Malformed)?;
                if right.is_sensitive() {
                    row.sensitive.insert(level);
                }
                if app >= Some(level) && held >= Some(level) && ceiling.covers(&right) {
                    row.requestable.insert(level);
                    if row.name != "metadata"
                        && limits.allowed_extras.covers(&right)
                        && !limits.default.covers(&right)
                    {
                        row.extras.insert(level);
                    }
                }
            }
            permissions.push(row);
        }
        Ok(Catalogue {
            checked_at: now,
            reference_complete: reference.complete,
            permissions,
        })
    }
}

impl Catalogue {
    /// Check levels independently of item policy. Existing approval paths
    /// report a policy refusal separately from missing GitHub permissions.
    pub(crate) fn missing(&self, wanted: &PermissionSet) -> Result<Vec<Permission>, MintError> {
        let mut absent = Vec::new();
        let mut uncertain = false;
        for right in wanted.iter() {
            let Some(row) = self.permissions.iter().find(|row| row.name == right.name()) else {
                absent.push(right);
                continue;
            };
            if row.app < Some(right.level()) || row.installed < Some(right.level()) {
                absent.push(right);
            } else if !row.levels.contains(&right.level()) {
                // Both authenticated ceilings still cover this rank. A
                // partial reference cannot establish a permanent downgrade.
                if self.reference_complete || row.exact_levels {
                    absent.push(right);
                } else {
                    uncertain = true;
                }
            }
        }
        if uncertain && absent.is_empty() {
            Err(MintError::Unreachable)
        } else {
            Ok(absent)
        }
    }

    /// The earlier request-all opt-in never included admin. Only an explicit
    /// item entry may offer that level. A name newly reported at a single
    /// level cannot imply that any other level is available.
    pub(crate) fn requestable(&self, explicit: &PermissionSet) -> Result<PermissionSet, MintError> {
        let mut values = Vec::new();
        for row in &self.permissions {
            // With admin held but only ordinary ranks enabled, public data
            // may be the only evidence that a smaller token is supported.
            if !self.reference_complete
                && !row.exact_levels
                && row.app == Some(Level::Admin)
                && row.installed == Some(Level::Admin)
                && !explicit
                    .iter()
                    .any(|p| p.name() == row.name && p.level() == Level::Admin)
            {
                return Err(MintError::Unreachable);
            }
            if let Some(level) = row.levels.iter().rev().find(|&&level| {
                row.app >= Some(level)
                    && row.installed >= Some(level)
                    && (level != Level::Admin
                        || explicit
                            .iter()
                            .any(|p| p.name() == row.name && p.level() == Level::Admin))
            }) {
                values.push(format!("{}:{level}", row.name));
            }
        }
        PermissionSet::parse(&values.join(",")).map_err(|_| MintError::Malformed)
    }

    pub(crate) fn constrain(&mut self, rights: &BTreeSet<String>) {
        for row in &mut self.permissions {
            row.delegated = row
                .requestable
                .iter()
                .filter(|level| {
                    !row.sensitive.contains(level)
                        && rights.contains(&format!("{}:{level}", row.name))
                })
                .copied()
                .collect();
        }
    }

    /// A previous picker response never authorizes a submission.
    pub(crate) fn accepts(&self, wanted: &PermissionSet, extras_only: bool) -> bool {
        wanted.iter().all(|p| {
            self.permissions.iter().any(|row| {
                let levels = if extras_only && p.name() != "metadata" {
                    &row.extras
                } else {
                    &row.requestable
                };
                row.name == p.name() && levels.contains(&p.level())
            })
        })
    }
}
