//! Wire types of GitHub App tokens: the broker holds the App's private key and
//! mints short-lived installation tokens for an agent that has an active
//! `github_token` grant. The key never leaves the broker.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::ParseError;
use crate::free_text::{FreeTextCheck, check_new_free_text, check_stored_free_text};
use crate::github_permissions::{GrantedPermissions, PermissionSet};
use crate::release::RepoName;

/// The most repositories one request or grant may name.
pub const MAX_REPOSITORIES: usize = 10;

/// The longest working directory an automatic request may report, in bytes.
const MAX_DIR_BYTES: usize = 512;

/// What the broker says when the agent has no active GitHub token grant: never
/// had one, or it ended or was revoked. The CLI recognises it to say how to ask.
pub const NO_ACTIVE_GRANT: &str = "no active GitHub token grant for this agent and repository";

/// What follows [`NO_ACTIVE_GRANT`] or [`PERMISSIONS_NOT_IN_GRANT`] when the agent's last
/// grant for the repository ended because the agent left it unused: nobody took it away,
/// so asking for a new one is right. The CLI recognises it to say so.
pub const UNUSED_GRANT_ENDED: &str =
    "; an earlier grant ended because it was unused, so ask for a new one";

/// What the broker says to a CLI that asks for a GitHub token grant without
/// naming repositories, as CLIs did before grants were scoped.
pub const OLD_CLIENT: &str = "this warden CLI predates repository-scoped GitHub grants; upgrade it";

/// What the broker says when GitHub will not issue a token for a repository the
/// grant names.
pub const REPOSITORY_UNREACHABLE: &str = "GitHub would not issue a token for this repository: \
                                          the App may no longer reach it, or it was deleted \
                                          or replaced";

/// What the broker says when GitHub will not issue a token because the App's
/// installation no longer holds permissions the grant was approved with. They
/// follow, as `name:level` joined with `,`.
pub const INSTALLATION_LOST: &str = "GitHub would not issue a token with this grant's \
                                     permissions: the App's installation no longer holds ";

/// What the broker says when two active grants approved with the same extra
/// permissions cover the repository, which approving never leaves, so that it cannot
/// tell which one to mint under. Grants with different extras covering one
/// repository are normal and never give this. Older CLIs look for the text up to
/// "revoke one" with `contains`, so it must keep beginning that way.
pub const AMBIGUOUS_GRANT: &str = "more than one GitHub grant covers this repository; ask the \
                                   owner to revoke one of those with the same extra permissions";

/// What the broker says when, while the token was being minted, another of the
/// agent's grants became the one to mint with for the request, such as a less
/// privileged one approved meanwhile. The first grant is still live; the token is not
/// given out, and asking again mints under the grant that applies now.
pub const OTHER_GRANT_APPLIES: &str =
    "another GitHub grant applies to this repository since the call began; ask again";

/// What the broker says when the App or installation is no longer the one the
/// owner approved. The CLI recognises it to say a new grant is needed.
pub const APP_CHANGED: &str = "the GitHub App changed; request a new grant";

/// What the broker says when an agent has had all the tokens it may have this hour.
pub const HOURLY_LIMIT: &str = "this agent has reached its limit of GitHub tokens for this \
                                hour; it starts again at the top of the hour";

/// What the broker says when it holds no GitHub App.
pub const NOT_CONFIGURED: &str = "GitHub tokens are not configured on this broker";

/// Why a GitHub token request whose permissions the App's installation does not
/// all hold is not approved. The missing permissions follow, as `name:level`
/// joined with `,`.
pub const INSTALLATION_LACKS: &str =
    "this request cannot be approved: the App's installation lacks ";

/// Why a GitHub token request is not approved when the broker could not read what
/// the App's installation holds.
pub const INSTALLATION_UNREADABLE: &str = "this request cannot be approved: the broker could \
                                           not read the permissions of the App's installation";

/// Why a GitHub token request naming an extra permission is refused when the
/// owner's allowlist does not hold it. The known permission name follows, with
/// the level that is allowed when the name is listed at a lower one.
pub const EXTRA_NOT_ALLOWED: &str = "this broker does not allow that extra GitHub permission: ";

/// [`EXTRA_NOT_ALLOWED`] for several permissions, which an approval page or the
/// approval itself names, each as `name:level`, when the owner's allowlist changed
/// after the request was made.
pub const EXTRAS_NOT_ALLOWED: &str = "this broker does not allow these extra GitHub permissions: ";

/// What the broker says when a mint asks for permissions the agent's grant does not
/// hold. The first such known permission name follows, as `name:level`.
pub const PERMISSIONS_NOT_IN_GRANT: &str = "the grant does not hold this GitHub permission: ";

/// What asked for the token without the agent typing a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomaticCaller {
    /// `git`, through the credential helper.
    GitCredential,
    /// The `gh` wrapper.
    GhWrapper,
}

/// Says that a tool asked, not the agent, and from where.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutomaticRequest {
    /// The tool that asked.
    pub by: AutomaticCaller,
    /// The directory it ran in, as the agent reports it: at most 512 bytes,
    /// without control or invisible format characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir: Option<String>,
}

impl AutomaticRequest {
    fn check(&self, check: FreeTextCheck) -> Result<(), ParseError> {
        if let Some(dir) = &self.dir {
            if dir.len() > MAX_DIR_BYTES {
                return Err(ParseError::new("directory", "is too long"));
            }
            check("directory", dir)?;
        }
        Ok(())
    }
}

/// The repositories a GitHub token request asks for. Empty is the shape of
/// requests stored before grants were scoped: the broker refuses new ones.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawGithubTokenAccess")]
pub struct GithubTokenAccess {
    /// The repositories, at most [`MAX_REPOSITORIES`], without repeats.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repositories: Vec<RepoName>,
    /// Set when a tool asked: then exactly one repository.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub automatic: Option<AutomaticRequest>,
    /// The permissions the agent asks for beyond the owner's default, always with
    /// `metadata:read` as every set has, and never only that. Sent by an explicit
    /// request only: a tool's automatic request sends none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_permissions: Option<PermissionSet>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGithubTokenAccess {
    #[serde(default)]
    repositories: Vec<RepoName>,
    #[serde(default)]
    automatic: Option<AutomaticRequest>,
    #[serde(default)]
    extra_permissions: Option<PermissionSet>,
}

impl TryFrom<RawGithubTokenAccess> for GithubTokenAccess {
    type Error = ParseError;

    fn try_from(raw: RawGithubTokenAccess) -> Result<Self, Self::Error> {
        Self::build(
            raw.repositories,
            raw.automatic,
            raw.extra_permissions,
            check_stored_free_text,
        )
    }
}

impl GithubTokenAccess {
    /// Checks the list: at most [`MAX_REPOSITORIES`], no repeat ignoring case,
    /// and `automatic` only with exactly one repository, its directory checked
    /// with the rules for text sent now. An automatic request names no extra
    /// permissions, and extras are never only `metadata:read`.
    ///
    /// # Errors
    ///
    /// When any of those fails.
    pub fn new(
        repositories: Vec<RepoName>,
        automatic: Option<AutomaticRequest>,
        extra_permissions: Option<PermissionSet>,
    ) -> Result<Self, ParseError> {
        Self::build(
            repositories,
            automatic,
            extra_permissions,
            check_new_free_text,
        )
    }

    /// The checks of [`new`](Self::new), with `check` for the directory: a stored
    /// request is read with the rules of earlier versions.
    fn build(
        repositories: Vec<RepoName>,
        automatic: Option<AutomaticRequest>,
        extra_permissions: Option<PermissionSet>,
        check: FreeTextCheck,
    ) -> Result<Self, ParseError> {
        if repositories.len() > MAX_REPOSITORIES {
            return Err(ParseError::new("repositories", "has too many entries"));
        }
        let repeated = repositories
            .iter()
            .enumerate()
            .any(|(i, a)| repositories.iter().take(i).any(|b| a.matches(b)));
        if repeated {
            return Err(ParseError::new("repositories", "names a repository twice"));
        }
        if let Some(automatic) = &automatic {
            if repositories.len() != 1 {
                return Err(ParseError::new(
                    "automatic request",
                    "must name exactly one repository",
                ));
            }
            automatic.check(check)?;
            if extra_permissions.is_some() {
                return Err(ParseError::new(
                    "automatic request",
                    "names no extra permissions",
                ));
            }
        }
        if extra_permissions
            .as_ref()
            .is_some_and(PermissionSet::is_only_metadata)
        {
            return Err(ParseError::new(
                "extra permissions",
                "must name more than metadata:read",
            ));
        }
        Ok(Self {
            repositories,
            automatic,
            extra_permissions,
        })
    }

    /// Checks the directory of an automatic request with the rules for text sent
    /// now.
    pub(crate) fn check_new(&self) -> Result<(), ParseError> {
        self.automatic
            .as_ref()
            .map_or(Ok(()), |automatic| automatic.check(check_new_free_text))
    }

    /// Whether it names no repository: a request stored before grants were scoped.
    #[must_use]
    pub fn is_legacy(&self) -> bool {
        self.repositories.is_empty()
    }

    /// Whether the extra permissions include a sensitive one.
    #[must_use]
    pub fn has_sensitive_extra(&self) -> bool {
        self.extra_permissions
            .as_ref()
            .is_some_and(|extras| extras.sensitive().next().is_some())
    }

    /// The repository names joined with `, `, as the pages and `warden status` show them.
    #[must_use]
    pub fn names(&self) -> String {
        joined(self.repositories.iter())
    }

    /// One line about the request: `github token for <names>`, or
    /// `github token (all repositories)` for one that names none; with extra
    /// permissions, ` +<extras>` follows, in their written form without
    /// `metadata:read`.
    #[must_use]
    pub fn summary(&self) -> String {
        let line = summary(&self.names());
        match &self.extra_permissions {
            Some(extras) => format!(
                "{line} +{}",
                extras.extras_beyond(&PermissionSet::metadata_only())
            ),
            None => line,
        }
    }

    /// The repositories lowercased, sorted and joined with `,`: equal for the
    /// same set whatever the case or order.
    #[must_use]
    pub fn slot(&self) -> String {
        let mut names: Vec<String> = self
            .repositories
            .iter()
            .map(|r| r.as_str().to_ascii_lowercase())
            .collect();
        names.sort();
        names.join(",")
    }
}

/// `names` joined with `, `.
fn joined<'a>(names: impl Iterator<Item = &'a RepoName>) -> String {
    names.map(RepoName::as_str).collect::<Vec<_>>().join(", ")
}

/// The one-line summary of a GitHub token for `names` (empty: every repository).
fn summary(names: &str) -> String {
    if names.is_empty() {
        "github token (all repositories)".to_owned()
    } else {
        format!("github token for {names}")
    }
}

/// A repository a grant covers, with the id GitHub gave it when the owner
/// approved: tokens are minted for the id, so a rename keeps the grant and a
/// deleted and recreated repository does not inherit it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRepository {
    /// The name it had at approval.
    pub name: RepoName,
    /// GitHub's id for it.
    pub id: u64,
}

/// What a grant covers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    try_from = "Option<Vec<GrantRepository>>",
    into = "Option<Vec<GrantRepository>>"
)]
pub enum GrantScope {
    /// Stored before grants were scoped: it names nothing, so nothing is minted
    /// under it.
    #[default]
    Legacy,
    /// One to [`MAX_REPOSITORIES`] repositories, none repeated.
    Repositories(Vec<GrantRepository>),
}

impl TryFrom<Option<Vec<GrantRepository>>> for GrantScope {
    type Error = ParseError;

    fn try_from(list: Option<Vec<GrantRepository>>) -> Result<Self, Self::Error> {
        match list {
            None => Ok(Self::Legacy),
            Some(list) if list.is_empty() => Ok(Self::Legacy),
            Some(list) => Self::repositories(list)
                .ok_or_else(|| ParseError::new("grant repositories", "are repeated or too many")),
        }
    }
}

impl From<GrantScope> for Option<Vec<GrantRepository>> {
    fn from(scope: GrantScope) -> Self {
        match scope {
            GrantScope::Legacy => None,
            GrantScope::Repositories(list) => Some(list),
        }
    }
}

impl GrantScope {
    /// A scope of these repositories; `None` for none, more than
    /// [`MAX_REPOSITORIES`], or a repeated id or name.
    #[must_use]
    pub fn repositories(list: Vec<GrantRepository>) -> Option<Self> {
        if list.is_empty() || list.len() > MAX_REPOSITORIES {
            return None;
        }
        let repeated = list.iter().enumerate().any(|(i, a)| {
            list.iter()
                .take(i)
                .any(|b| a.id == b.id || a.name.matches(&b.name))
        });
        (!repeated).then_some(Self::Repositories(list))
    }

    /// Whether it is the scope of a grant stored before scoping.
    #[must_use]
    pub fn is_legacy(&self) -> bool {
        matches!(self, Self::Legacy)
    }

    /// The repositories, in the order they were given; none for a legacy scope.
    #[must_use]
    pub fn list(&self) -> &[GrantRepository] {
        match self {
            Self::Legacy => &[],
            Self::Repositories(list) => list,
        }
    }

    /// The repository names joined with `, `, as the pages and `warden status` show them.
    #[must_use]
    pub fn names(&self) -> String {
        joined(self.list().iter().map(|r| &r.name))
    }

    /// One line about the grant: `github token for <names>`, or
    /// `github token (all repositories)` for a legacy scope.
    #[must_use]
    pub fn summary(&self) -> String {
        summary(&self.names())
    }

    /// The ids, in this scope, of the repositories the other scope also covers by id
    /// or by name (ignoring case): a repository recreated under its name has a new id
    /// and still overlaps. None when either is legacy.
    #[must_use]
    pub fn overlapping_ids(&self, other: &Self) -> Vec<u64> {
        self.list()
            .iter()
            .filter(|r| {
                other
                    .list()
                    .iter()
                    .any(|o| o.id == r.id || o.name.matches(&r.name))
            })
            .map(|r| r.id)
            .collect()
    }

    /// The entry for this name, ignoring case; `None` for a legacy scope.
    #[must_use]
    pub fn covering(&self, name: &RepoName) -> Option<&GrantRepository> {
        match self {
            Self::Legacy => None,
            Self::Repositories(list) => list.iter().find(|r| r.name.matches(name)),
        }
    }

    /// Whether the two share a repository, by id or by name (ignoring case): a
    /// repository deleted and recreated under its name has a new id, and a grant
    /// for the name still stands for it. A legacy scope overlaps every scope,
    /// since it may stand for any repository.
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Repositories(a), Self::Repositories(b)) => a
                .iter()
                .any(|x| b.iter().any(|y| x.id == y.id || x.name.matches(&y.name))),
            _ => true,
        }
    }
}

/// Fixed, read-only profiles for unattended repository scans.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadProfile {
    /// Pull requests and checks.
    Reviews,
    /// Pull requests, checks and issues.
    Issues,
}

impl ReadProfile {
    /// The complete set, including implicit metadata read.
    ///
    /// # Errors
    /// Returns an error if the permission catalog no longer accepts this set.
    pub fn permissions(self) -> Result<PermissionSet, crate::github_permissions::PermissionError> {
        PermissionSet::parse(match self {
            Self::Reviews => "pull_requests:read,checks:read",
            Self::Issues => "pull_requests:read,checks:read,issues:read",
        })
    }
}

/// A scheduled scan names a single repository by both name and immutable ID.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubReadRequest {
    /// The approved repository.
    pub repository: RepoName,
    /// GitHub's numeric repository ID.
    pub repository_id: std::num::NonZeroU64,
    /// Exact read scope.
    pub profile: ReadProfile,
}

/// GitHub token grant details. The private key itself is never part of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubTokenGrant {
    /// Only for the dedicated scheduled read endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheduled: Option<ReadProfile>,
    /// The App's id, as the owner approved it.
    pub app_id: String,
    /// The installation the tokens are minted for.
    pub installation_id: u64,
    /// Lowercase hex digest of the approved App and installation: minting is
    /// refused once the broker's App no longer matches it.
    pub digest: String,
    /// The repositories the grant covers.
    #[serde(default, skip_serializing_if = "GrantScope::is_legacy")]
    pub repositories: GrantScope,
    /// The permissions its tokens have. Grants stored before permissions were
    /// configurable mean the legacy set. A name this version does not know is
    /// kept as text: the broker reads it strictly before acting on it.
    #[serde(default = "GrantedPermissions::legacy")]
    pub permissions: GrantedPermissions,
    /// The extra permissions the agent asked for, kept for the grant's renewal;
    /// absent when it asked for none. Read as [`GrantedPermissions`] by CLIs, which
    /// must not fail on a name a newer broker knows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_permissions: Option<GrantedPermissions>,
}

/// Body of `POST /v1/github-token`: the repository to mint a token for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubTokenRequest {
    /// The repository.
    pub repository: RepoName,
    /// The permissions the token should have, which the grant's must cover; the
    /// broker mints from the least privileged grant holding them all. Absent means
    /// everything the grant holds, the approved extras too. A broker that predates this
    /// field refuses a body that holds it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<PermissionSet>,
}

/// A token the broker minted and recorded.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubTokenResponse {
    /// The installation token. A secret: `Debug` redacts it.
    pub token: String,
    /// When GitHub ends the token, in seconds since the Unix epoch.
    pub expires_at: i64,
    /// The grant it was minted under.
    pub grant_id: crate::Id,
    /// The repository the token is for.
    pub repository: RepoName,
    /// GitHub's id for it.
    pub repository_id: u64,
    /// The permissions the token has; absent from brokers before 0.15. A name
    /// this version does not know is kept as text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<GrantedPermissions>,
    /// What the grant holds and this token lacks, each as `name:level`, because the App's
    /// installation no longer holds it. Only the answer to a request that names no
    /// permissions has any; absent when empty, and from brokers before this field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lost: Vec<String>,
}

impl fmt::Debug for GithubTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GithubTokenResponse")
            .field("token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field("grant_id", &self.grant_id)
            .field("repository", &self.repository)
            .field("repository_id", &self.repository_id)
            .field("permissions", &self.permissions)
            .field("lost", &self.lost)
            .finish()
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "a test that reads past the end must fail"
)]
mod tests;
