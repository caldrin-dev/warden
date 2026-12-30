//! Validated names for releases: the repository, the tag and the commit.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};

use crate::free_text::{FreeTextCheck, check_new_free_text, check_stored_line};
use crate::{Id, ParseError};

/// The longest tag accepted, in bytes. GitHub refuses a push of a ref longer than 255
/// bytes, and `refs/tags/` is part of the ref.
const MAX_TAG_BYTES: usize = 255 - "refs/tags/".len();

/// What an error about a tag calls it.
const TAG_WHAT: &str = "release tag";

/// A GitHub repository, `owner/name`. The owner matches
/// `^[A-Za-z0-9][A-Za-z0-9-]{0,38}$`, the name `^[A-Za-z0-9._-]{1,100}$` and is
/// not `.` or `..`. GitHub treats both case-insensitively, so [`Self::matches`]
/// does too; the value keeps the case it was given.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RepoName(String);

impl TryFrom<String> for RepoName {
    type Error = ParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let refused = || {
            ParseError::new(
                "repository",
                "must be owner/name, with a GitHub owner and a repository name",
            )
        };
        let (owner, name) = value.split_once('/').ok_or_else(refused)?;
        let owner_ok = owner.len() <= 39
            && owner
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric())
            && owner
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        let name_ok = (1..=100).contains(&name.len())
            && name != "."
            && name != ".."
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if owner_ok && name_ok {
            Ok(Self(value))
        } else {
            Err(refused())
        }
    }
}
string_newtype!(RepoName);

impl RepoName {
    /// The owner, before the slash.
    #[must_use]
    pub fn owner(&self) -> &str {
        self.0.split_once('/').map_or("", |(owner, _)| owner)
    }

    /// The repository name, after the slash.
    #[must_use]
    pub fn name(&self) -> &str {
        self.0.split_once('/').map_or("", |(_, name)| name)
    }

    /// Whether both name the same repository, ignoring ASCII case.
    #[must_use]
    pub fn matches(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(&other.0)
    }
}

/// How many releases the owner approves ahead: from 1 to 20.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct ReleaseCount(u8);

impl ReleaseCount {
    /// The fewest releases: one.
    pub const MIN: Self = Self(1);
    /// The most releases.
    pub const MAX: Self = Self(20);

    /// The number.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }

    /// The next releases of `repository`, this many: `the next 2 releases of owner/name`.
    #[must_use]
    pub fn next_of(self, repository: &RepoName) -> String {
        match self.0 {
            1 => format!("the next release of {repository}"),
            count => format!("the next {count} releases of {repository}"),
        }
    }
}

/// Why a number of releases is refused.
fn not_a_count() -> ParseError {
    ParseError::new("number of releases", "must be a whole number from 1 to 20")
}

impl TryFrom<u8> for ReleaseCount {
    type Error = ParseError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        let count = Self(value);
        if (Self::MIN..=Self::MAX).contains(&count) {
            Ok(count)
        } else {
            Err(not_a_count())
        }
    }
}

impl From<ReleaseCount> for u8 {
    fn from(count: ReleaseCount) -> Self {
        count.0
    }
}

impl FromStr for ReleaseCount {
    type Err = ParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        // `u8` also reads a leading `+`, which is not a plain number.
        if !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(not_a_count());
        }
        Self::try_from(text.parse::<u8>().map_err(|_| not_a_count())?)
    }
}

impl fmt::Display for ReleaseCount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// A release tag: any name of at most 245 bytes that git takes as `refs/tags/<tag>`,
/// `git tag` makes and GitHub stores, such as `v1.2.3`, `2026.12.1`, `cli/v1.2.0` or
/// `nightly`. So it has no space, no `~^:?*[\`, no `..` or `@{`, no empty part between
/// slashes, no part that starts with `.` or ends with `.lock`, no `.` at its end, no
/// `-` at its start, and is not `HEAD`; GitHub also refuses a name that starts with
/// `refs/` or that is 40 hexadecimal digits. No character is hidden or blank, as the
/// owner reads the name before approving it.
///
/// [`TryFrom`] and [`FromStr`] apply all of these rules, for a tag asked for now.
/// Deserializing also takes what a stored request or the broker's answer may hold: a tag
/// that git refuses and that is `^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`, from
/// earlier versions, and a character that only another version's Unicode tables know. One
/// such tag must not make a whole list unreadable. Whatever takes a tag from an agent
/// checks it with [`CreateRequest::check_new`](crate::CreateRequest::check_new).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(into = "String")]
pub struct ReleaseTag(String);

impl TryFrom<String> for ReleaseTag {
    type Error = ParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        check_tag(&value, check_new_free_text)?;
        Ok(Self(value))
    }
}

impl<'de> Deserialize<'de> for ReleaseTag {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        if !is_earlier_form(&value) {
            check_tag(&value, check_stored_line).map_err(serde::de::Error::custom)?;
        }
        Ok(Self(value))
    }
}
string_newtype!(ReleaseTag);

/// Whether `tag` has the only form that versions up to 0.36.0 accepted, of at most 64
/// bytes.
fn is_earlier_form(tag: &str) -> bool {
    if tag.len() > 64 {
        return false;
    }
    let Some(version) = tag.strip_prefix('v') else {
        return false;
    };
    let (core, pre) = match version.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (version, None),
    };
    let numbers: Vec<&str> = core.split('.').collect();
    numbers.len() == 3
        && numbers
            .iter()
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        && pre.is_none_or(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        })
}

/// Refuses a tag that git, `git tag` or GitHub would refuse, or whose characters
/// `check_text` refuses, before the owner is asked and a step of the grant is spent on it.
fn check_tag(tag: &str, check_text: FreeTextCheck) -> Result<(), ParseError> {
    if tag.len() > MAX_TAG_BYTES {
        return Err(ParseError::new(
            TAG_WHAT,
            "must be at most 245 bytes, 255 with refs/tags/",
        ));
    }
    check_text(TAG_WHAT, tag)?;
    let refused = |reason| Err(ParseError::new(TAG_WHAT, reason));
    if tag.contains([' ', '~', '^', ':', '?', '*', '[', '\\'])
        || tag.contains("..")
        || tag.contains("@{")
        || tag.ends_with('.')
        || tag.split('/').any(|part| {
            part.is_empty()
                || part.starts_with('.')
                // Case matters to git, so only the lower-case suffix is refused.
                || part.rsplit_once('.').is_some_and(|(_, end)| end == "lock")
        })
    {
        return refused("must be a name that git accepts under refs/tags/");
    }
    if tag.starts_with('-') || tag == "HEAD" {
        return refused("must not start with a dash or be HEAD, which git tag refuses");
    }
    if tag.starts_with("refs/") || (tag.len() == 40 && tag.bytes().all(|b| b.is_ascii_hexdigit())) {
        return refused("must not start with refs/ or look like a commit id, which GitHub refuses");
    }
    Ok(())
}

impl ReleaseTag {
    /// The version the tag names: without its leading `v` when a digit follows it
    /// (`1.2.3` for `v1.2.3`), and otherwise the whole tag (`cli/v1.2.0`, `nightly`).
    /// It may hold a slash and other characters that a file name must not: see
    /// [`Self::file_version`].
    #[must_use]
    pub fn version(&self) -> &str {
        self.0
            .strip_prefix('v')
            .filter(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
            .unwrap_or(&self.0)
    }

    /// [`Self::version`] as part of a file name, `[A-Za-z0-9._+-]+` that starts with
    /// neither a dash nor a dot. Each run of other characters becomes one dash, and dashes
    /// and dots at the start go: `cli-v1.2.0` for `cli/v1.2.0`. A tag of which nothing
    /// is left gives `tag`. So two tags can give the same text, as `v1.2.3` and `1.2.3` do.
    #[must_use]
    pub fn file_version(&self) -> String {
        let is_plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-');
        let mut name = String::new();
        let mut replaced = false;
        for c in self.version().chars() {
            if is_plain(c) {
                name.push(c);
            } else if !replaced {
                name.push('-');
            }
            replaced = !is_plain(c);
        }
        match name.trim_start_matches(['-', '.']) {
            "" => "tag".to_owned(),
            name => name.to_owned(),
        }
    }

    /// Refuses a tag asked for now that only stored requests may hold.
    pub(crate) fn check_new(&self) -> Result<(), ParseError> {
        check_tag(&self.0, check_new_free_text)
    }
}

/// A Git commit id: exactly 40 lowercase hexadecimal characters. GitHub does not
/// host SHA-256 repositories, so a 64-character id is refused.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CommitId(String);

impl TryFrom<String> for CommitId {
    type Error = ParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.len() == 40
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            Ok(Self(value))
        } else {
            Err(ParseError::new(
                "commit id",
                "must be 40 lowercase hexadecimal characters",
            ))
        }
    }
}
string_newtype!(CommitId);

/// What the broker says when the agent has no active release grant: never had
/// one, or it ended or was revoked. The CLI recognises it to say how to ask.
pub const NO_ACTIVE_GRANT: &str = "no active release grant for this agent";

/// What the broker says when a step is known to have been done under the grant.
/// Brokers up to 0.27.0 said it of every step that was used, also of one that failed.
pub const STEP_DONE: &str = "this step of the release was already done";

/// What the broker says when a step was used under the grant and it cannot tell that
/// the step finished. A step is claimed once: a repeat is refused, whatever became
/// of the first attempt.
pub const STEP_USED: &str = "this step of the release was already used, and it may not have \
                             finished; check the release on GitHub, and if the step is still \
                             to do, ask the owner for a new release grant";

/// What the broker says when the grant the owner approved does not include the
/// step asked for, such as the tag when it was already in place.
pub const STEP_NOT_IN_GRANT: &str = "this step is not part of the approved release";

/// What the broker says when it holds no release signing key or release App.
pub const NOT_CONFIGURED: &str = "releases are not configured on this broker";

/// The longest the broker works on one step of a release, in seconds, apart from the
/// writes to its own audit log that follow. A client waits longer than this.
pub const STEP_MAX_SECS: u64 = 45;

/// The largest manifest the broker signs, in bytes.
pub const MAX_MANIFEST_BYTES: usize = 65_536;

/// Release grant details. The signing key and the App's key are never part of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseGrant {
    /// The repository the release is made in.
    pub repository: RepoName,
    /// The tag the release is made at.
    pub tag: ReleaseTag,
    /// The commit the tag points at, as the owner approved it.
    pub commit: CommitId,
    /// Whether the owner approved a commit that was not on the default branch. False, and
    /// absent, in every grant made before such a commit could be approved.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub off_default_branch: bool,
    /// `SHA256:...` fingerprint of the key that signs the manifest.
    pub key_fingerprint: String,
    /// The steps the owner approved.
    pub steps: ReleaseSteps,
    /// Lowercase hex digest of the approved release facts and key: a step is
    /// refused once what the broker reads no longer matches it.
    pub digest: String,
}

/// The steps of a release a grant covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseSteps {
    /// Whether the broker creates the tag. False when the tag was already in
    /// place when the request was made.
    pub tag: bool,
    /// The name of the manifest file the broker signs, if it signs one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<String>,
    /// Whether the broker publishes the draft release.
    pub publish: bool,
}

/// Body of the tag and publish steps: which release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseTarget {
    /// The repository.
    pub repository: RepoName,
    /// The tag.
    pub tag: ReleaseTag,
}

/// Body of the manifest step: the manifest to sign.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignManifestRequest {
    /// The repository.
    pub repository: RepoName,
    /// The tag.
    pub tag: ReleaseTag,
    /// The manifest's file name.
    pub name: String,
    /// The manifest, standard base64, at most [`MAX_MANIFEST_BYTES`] decoded.
    pub content_b64: String,
}

/// What the tag step did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagResponse {
    /// The grant it was done under.
    pub grant_id: Id,
    /// The tag.
    pub tag: ReleaseTag,
    /// The id of the tag object created.
    pub object: String,
    /// The commit the tag points at.
    pub commit: CommitId,
}

/// What the manifest step did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestResponse {
    /// The grant it was done under.
    pub grant_id: Id,
    /// The manifest's file name.
    pub name: String,
    /// The signature's file name.
    pub signature_name: String,
    /// Lowercase hex SHA-256 of the manifest signed.
    pub sha256: String,
}

/// What the publish step did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishResponse {
    /// The grant it was done under.
    pub grant_id: Id,
    /// The tag of the release published.
    pub tag: ReleaseTag,
}

#[cfg(test)]
#[expect(
    clippy::string_slice,
    reason = "a test that reads past the end must fail"
)]
mod tests;
