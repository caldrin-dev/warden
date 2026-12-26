//! Bounded GitHub permission sets for installation tokens. The wire validates
//! shape. Installation membership, levels and approval belong to the broker.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Names eligible for ordinary treatment under existing grants. This is a
/// compatibility boundary for prompting, never a catalogue. All other names
/// are requestable and marked as sensitive. Never add a name here just to
/// support a new GitHub permission.
const ORDINARY_RISK: &[&str] = &[
    "actions",
    "artifact_metadata",
    "attestations",
    "checks",
    "code_quality",
    "codespaces",
    "contents",
    "deployments",
    "discussions",
    "issues",
    "merge_queues",
    "metadata",
    "packages",
    "pages",
    "pull_requests",
    "repository_custom_properties",
    "repository_projects",
    "secret_scanning_alerts",
    "security_events",
    "single_file",
    "statuses",
    "vulnerability_alerts",
];

/// Permissions for which the approval page has specific warnings. A new
/// name still gets sensitive treatment and a generic warning.
pub const SENSITIVE: &[&str] = &[
    "actions_variables",
    "administration",
    "dependabot_secrets",
    "environments",
    "organization_administration",
    "organization_announcement_banners",
    "organization_copilot_agent_settings",
    "organization_copilot_requests",
    "organization_copilot_seat_management",
    "organization_custom_org_roles",
    "organization_custom_properties",
    "organization_custom_roles",
    "organization_events",
    "organization_external_properties_for_repos",
    "organization_hooks",
    "organization_packages",
    "organization_personal_access_token_requests",
    "organization_personal_access_tokens",
    "organization_plan",
    "organization_projects",
    "organization_secrets",
    "organization_self_hosted_runners",
    "organization_user_blocking",
    "repository_hooks",
    "secrets",
    "workflows",
];

/// Whether the owner is warned about the permission wherever it is shown.
#[must_use]
pub fn is_sensitive(name: &str) -> bool {
    !ORDINARY_RISK.contains(&name)
}

/// Descriptions shown during review. These are explanatory only.
const MEANINGS: &[(&str, Option<&str>, Option<&str>)] = &[
    (
        "actions_variables",
        Some("read the values of the repository's Actions variables"),
        Some(
            "create, change and delete the repository's Actions variables, which its workflows expand in commands and runner choices",
        ),
    ),
    (
        "administration",
        Some("read the repository's settings, teams and collaborators"),
        Some("change the repository's settings, teams and collaborators, and delete it"),
    ),
    (
        "dependabot_secrets",
        Some(
            "list the names of the repository's Dependabot secrets (their values cannot be read through the API)",
        ),
        Some(
            "create, replace and delete the repository's Dependabot secrets, which Dependabot then uses",
        ),
    ),
    (
        "environments",
        Some(
            "list the repository's environment secrets and variables (secret values cannot be read through the API)",
        ),
        Some("create, change and delete the repository's environment secrets and variables"),
    ),
    (
        "organization_administration",
        Some("read the organization's settings, rulesets and policies"),
        Some("change the organization's settings, rulesets and policies"),
    ),
    (
        "organization_announcement_banners",
        Some("read the organization's announcement banner"),
        Some("change the organization's announcement banner"),
    ),
    (
        "organization_copilot_agent_settings",
        Some("read the organization's Copilot agent settings"),
        Some("change the organization's Copilot agent settings"),
    ),
    (
        "organization_copilot_requests",
        Some("make Copilot requests billed to the organization"),
        None,
    ),
    (
        "organization_copilot_seat_management",
        Some("read the organization's Copilot seats"),
        Some("add and remove the organization's Copilot seats"),
    ),
    (
        "organization_custom_org_roles",
        Some("read the organization's custom organization roles"),
        Some("manage the organization's custom organization roles"),
    ),
    (
        "organization_custom_properties",
        Some("read the organization's custom properties"),
        Some("set custom property values on the organization's repositories"),
    ),
    (
        "organization_custom_roles",
        Some("read the organization's custom repository roles"),
        Some("read and define the organization's custom repository roles"),
    ),
    (
        "organization_events",
        Some("read events from activity in the organization"),
        None,
    ),
    (
        "organization_external_properties_for_repos",
        Some("read the schema of the app's external custom properties"),
        Some("set and delete the app's external custom property values on repositories"),
    ),
    (
        "organization_hooks",
        Some("list the organization's webhooks"),
        Some(
            "create and change the organization's webhooks, which keep sending its events after the grant ends",
        ),
    ),
    (
        "organization_packages",
        Some("read the organization's packages"),
        Some("change the organization's packages in GitHub Packages"),
    ),
    (
        "organization_personal_access_token_requests",
        Some("list requests for personal access tokens on the organization"),
        Some("approve or deny requests for personal access tokens on the organization"),
    ),
    (
        "organization_personal_access_tokens",
        Some("list the personal access tokens that can reach the organization"),
        Some("list and revoke the personal access tokens that can reach the organization"),
    ),
    (
        "organization_plan",
        Some("read the organization's plan"),
        None,
    ),
    (
        "organization_projects",
        Some("read all of the organization's projects"),
        Some("read and change all of the organization's projects"),
    ),
    (
        "organization_secrets",
        Some(
            "list the names of the organization's secrets (their values cannot be read through the API)",
        ),
        Some("create, replace and delete the organization's secrets, which its workflows then use"),
    ),
    (
        "organization_self_hosted_runners",
        Some("list the organization's self-hosted runners"),
        Some("manage the organization's self-hosted runners, which run its workflows"),
    ),
    (
        "organization_user_blocking",
        Some("list the users the organization has blocked"),
        Some("block and unblock users from the organization"),
    ),
    (
        "repository_hooks",
        Some("list the repository's webhooks and their settings"),
        Some(
            "create and change the repository's webhooks, which keep sending its events after the grant ends",
        ),
    ),
    (
        "secrets",
        Some(
            "list the names of the repository's secrets (their values cannot be read through the API)",
        ),
        Some("create, replace and delete the repository's secrets, which its workflows then use"),
    ),
    (
        "workflows",
        None,
        Some(
            "create and change GitHub Actions workflow files, which run with the repository's secrets",
        ),
    ),
];

/// What `permission` allows, as one fixed phrase that completes "can ...", true at
/// the level it names. `None` for a permission or a level that this version does not
/// know: a caller says so, as a guess would read as a fact.
#[must_use]
pub fn sensitive_meaning(permission: &Permission) -> Option<&'static str> {
    let known = MEANINGS
        .iter()
        .find(|(known, _, _)| *known == permission.name);
    if permission.level == Level::Admin {
        let is_known = known.is_some() || !is_sensitive(&permission.name);
        return is_known
            .then_some("administer the named resource, including changing its settings");
    }
    known.and_then(|(_, read, write)| match permission.level {
        Level::Read => *read,
        Level::Write => *write,
        Level::Admin => None,
    })
}

/// GitHub installation levels, in ascending order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// Read only.
    Read,
    /// Read and write.
    Write,
    /// Administrative access always requires sensitive treatment.
    Admin,
}

impl Level {
    /// The word GitHub uses.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Admin => "admin",
        }
    }
}

impl FromStr for Level {
    type Err = PermissionError;
    fn from_str(text: &str) -> Result<Self, PermissionError> {
        match text {
            "read" => Ok(Self::Read),
            "write" => Ok(Self::Write),
            "admin" => Ok(Self::Admin),
            _ => Err(PermissionError::Malformed),
        }
    }
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Fixed errors never quote untrusted policy or request fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PermissionError {
    /// Invalid format, size, duplicate or metadata level.
    #[error("expected unique name:level permissions joined with commas, with metadata read-only")]
    Malformed,
}

/// Inclusive of the mandatory metadata entry. Limits wire and cache keys.
pub const MAX_PERMISSIONS: usize = 128;
/// Maximum length of a GitHub permission identifier.
pub const NAME_MAX: usize = 64;

/// Validate a single ASCII identifier, without implying GitHub offers it.
#[must_use]
pub fn valid_name(name: &str) -> bool {
    name.len() <= NAME_MAX
        && name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A permission and the exact level requested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Permission {
    name: String,
    level: Level,
}

impl Permission {
    /// GitHub's name for it.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The level.
    #[must_use]
    pub fn level(&self) -> Level {
        self.level
    }

    /// Whether the owner is warned about it wherever it is shown. A controller
    /// never gets one.
    #[must_use]
    pub fn is_sensitive(&self) -> bool {
        self.level == Level::Admin || is_sensitive(&self.name)
    }
}

impl FromStr for Permission {
    type Err = PermissionError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (name, level) = text.split_once(':').ok_or(PermissionError::Malformed)?;
        let level = level.parse()?;
        if !valid_name(name) || (name == "metadata" && level != Level::Read) {
            return Err(PermissionError::Malformed);
        }
        Ok(Self {
            name: name.into(),
            level,
        })
    }
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.name, self.level)
    }
}

/// Permissions by name, each once, always with `metadata:read`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PermissionSet(BTreeMap<String, Level>);

impl PermissionSet {
    /// What every token had before permissions were configurable.
    #[must_use]
    pub fn legacy() -> Self {
        Self(BTreeMap::from([
            ("contents".into(), Level::Write),
            ("issues".into(), Level::Write),
            ("metadata".into(), Level::Read),
            ("pull_requests".into(), Level::Write),
        ]))
    }

    /// The mandatory, read-only metadata permission.
    #[must_use]
    pub fn metadata_only() -> Self {
        Self(BTreeMap::from([("metadata".into(), Level::Read)]))
    }

    /// Parse comma-separated entries without assigning authority to a name.
    ///
    /// # Errors
    /// Returns an error for invalid, duplicate or excessive entries.
    pub fn parse(text: &str) -> Result<Self, PermissionError> {
        let mut map = BTreeMap::new();
        for entry in text.split(',') {
            let permission: Permission = entry.trim().parse()?;
            if map.len() >= MAX_PERMISSIONS
                || map.insert(permission.name, permission.level).is_some()
            {
                return Err(PermissionError::Malformed);
            }
        }
        map.insert("metadata".into(), Level::Read);
        if map.len() > MAX_PERMISSIONS {
            return Err(PermissionError::Malformed);
        }
        Ok(Self(map))
    }

    /// Whether the set has `permission` at its level or higher.
    #[must_use]
    pub fn covers(&self, permission: &Permission) -> bool {
        self.0
            .get(&permission.name)
            .is_some_and(|have| *have >= permission.level)
    }

    /// Whether the set covers every entry of `other`.
    #[must_use]
    pub fn covers_all(&self, other: &Self) -> bool {
        other.iter().all(|p| self.covers(&p))
    }

    /// Both sets together, the higher level where a name is in both.
    #[must_use]
    pub fn union(&self, other: &Self) -> Self {
        let mut map = self.0.clone();
        for (name, level) in &other.0 {
            map.entry(name.clone())
                .and_modify(|have| *have = (*have).max(*level))
                .or_insert(*level);
        }
        Self(map)
    }

    /// What both sets hold: the names in both, each at the lower of its two levels
    /// (`write` covers `read`). `metadata:read`, in every set, stays.
    #[must_use]
    pub fn intersection(&self, other: &Self) -> Self {
        self.capped(|name| other.0.get(name).copied())
    }

    /// This set with each permission at most at the level that `limit` gives for its name,
    /// and without those for which it gives none. `metadata:read` stays.
    #[must_use]
    pub fn capped(&self, limit: impl Fn(&str) -> Option<Level>) -> Self {
        Self(
            self.0
                .iter()
                .filter_map(|(name, level)| {
                    if name == "metadata" {
                        return Some((name.clone(), *level));
                    }
                    limit(name).map(|most| (name.clone(), (*level).min(most)))
                })
                .collect(),
        )
    }

    /// The entries of this set that `other` does not cover.
    #[must_use]
    pub fn missing_from(&self, other: &Self) -> Vec<Permission> {
        self.iter().filter(|p| !other.covers(p)).collect()
    }

    /// The entries in name order.
    pub fn iter(&self) -> impl Iterator<Item = Permission> + '_ {
        self.0.iter().map(|(name, level)| Permission {
            name: name.clone(),
            level: *level,
        })
    }

    /// The entries `default` does not cover, without `metadata`.
    #[must_use]
    pub fn extras_beyond(&self, default: &Self) -> Self {
        let mut map: BTreeMap<_, _> = self
            .missing_from(default)
            .into_iter()
            .map(|p| (p.name, p.level))
            .collect();
        map.remove("metadata");
        Self(map)
    }

    /// The sensitive entries, in name order.
    pub fn sensitive(&self) -> impl Iterator<Item = Permission> + '_ {
        self.iter().filter(Permission::is_sensitive)
    }

    /// The sensitive entries by what they allow, `admin` first, then `write`, then `read`,
    /// and by name within each. A list that is cut off, or longer than a screen, then hides
    /// only the weakest.
    #[must_use]
    pub fn sensitive_strongest_first(&self) -> Vec<Permission> {
        let mut sensitive: Vec<Permission> = self.sensitive().collect();
        // Stable, so the name order of `sensitive` holds within a level.
        sensitive.sort_by_key(|permission| std::cmp::Reverse(permission.level));
        sensitive
    }

    /// Whether `metadata:read` is all it holds.
    #[must_use]
    pub fn is_only_metadata(&self) -> bool {
        self.0.len() == 1 && self.0.contains_key("metadata")
    }
}

impl fmt::Display for PermissionSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, permission) in self.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            write!(f, "{permission}")?;
        }
        Ok(())
    }
}

impl TryFrom<String> for PermissionSet {
    type Error = PermissionError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(&text)
    }
}

impl From<PermissionSet> for String {
    fn from(set: PermissionSet) -> Self {
        set.to_string()
    }
}

/// Canonical permission text carried in a grant or returned by the broker.
/// The stored set conveys no authority without a matching grant and policy.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct GrantedPermissions(String);

impl GrantedPermissions {
    /// What every token had before permissions were configurable.
    #[must_use]
    pub fn legacy() -> Self {
        Self::from(&PermissionSet::legacy())
    }

    /// Parse an explicitly scoped grant with the same bounds as a request.
    ///
    /// # Errors
    /// Returns an error for any invalid permission set.
    pub fn parse(text: &str) -> Result<Self, PermissionError> {
        PermissionSet::parse(text).map(Into::into)
    }

    /// The canonical written form.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The written form without `metadata:read`, which every set holds, or `None`
    /// when nothing else is in it. This is how a line about extras names them.
    #[must_use]
    pub fn without_metadata(&self) -> Option<String> {
        let rest: Vec<&str> = self
            .0
            .split(',')
            .filter(|entry| *entry != "metadata:read")
            .collect();
        (!rest.is_empty()).then(|| rest.join(","))
    }

    /// The set, checked for valid names, levels and size.
    ///
    /// # Errors
    ///
    /// A [`PermissionError`] when this version cannot act on the set.
    pub fn known(&self) -> Result<PermissionSet, PermissionError> {
        PermissionSet::parse(&self.0)
    }
}

impl From<&PermissionSet> for GrantedPermissions {
    fn from(set: &PermissionSet) -> Self {
        Self(set.to_string())
    }
}

impl From<PermissionSet> for GrantedPermissions {
    fn from(set: PermissionSet) -> Self {
        Self::from(&set)
    }
}

impl fmt::Display for GrantedPermissions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for GrantedPermissions {
    type Error = PermissionError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(&text)
    }
}

impl From<GrantedPermissions> for String {
    fn from(set: GrantedPermissions) -> Self {
        set.0
    }
}

#[cfg(test)]
mod tests;
