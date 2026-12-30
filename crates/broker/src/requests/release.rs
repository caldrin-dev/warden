//! A release request: what the broker checks against GitHub, and against the
//! repository's release key, before it asks the owner.
//!
//! The owner approves what the broker read: the commit's title and date, the
//! changelog section, whether the tag is already there. The broker reads it once,
//! when the request is made, and stores it with the request (`release_facts`).
//! Nothing GitHub said is quoted in an error: every refusal here is a fixed
//! message or one made of values the broker validated.

use sha2::{Digest as _, Sha256};
use warden_broker_proto::release::{self, CommitId, ReleaseSteps, ReleaseTag, RepoName};
use warden_broker_proto::{Access, AgentName};

use super::{RequestError, Requests, release_version};
use crate::github_release::{GithubError, ReleaseClient, is_asset_name};
use crate::policy::{ManifestSpec, PolicyError, ReleaseAppKey, ReleaseSigningKey};

/// What the broker says about a tag that already exists but is not its own.
const TAG_NOT_OURS: &str = "the tag exists on another commit or under another key";
/// What the broker says about a tag that git cannot hold beside one that exists.
pub(crate) const TAG_CLASHES: &str = "git cannot hold this tag beside one that exists, as with \
                                      cli and cli/v1: neither name can be a folder in the other; \
                                      choose another tag";
/// What the broker says when GitHub would refuse the manifest's files for their names.
const MANIFEST_NAME_TOO_LONG: &str = "with this tag, the name of the manifest's signature would be \
                                      longer than the 255 characters GitHub takes; choose a \
                                      shorter tag";
/// What the broker says when there is nothing for a grant to do.
const NOTHING_LEFT: &str = "nothing left to do: the tag exists and this repository signs no manifest and publishes nothing";
/// What the broker says when GitHub has no such repository installation or commit.
const NOT_ON_GITHUB: &str =
    "GitHub has no such commit, or the release App is not installed on this repository";
/// The same for a request that names no commit.
pub(super) const NOT_INSTALLED: &str =
    "the release App is not installed on this repository, or GitHub cannot say";
/// What the broker says when GitHub cannot be asked, for a reason that may pass.
pub(super) const GITHUB_UNAVAILABLE: &str =
    "GitHub could not be asked about this release; try again";
/// What the broker says when it does not read an answer of GitHub to its end.
const ANSWER_TOO_LARGE: &str = "one of GitHub's answers about this release, such as the commit or \
                                CHANGELOG.md, is larger than the broker reads (1 MiB); asking \
                                again gives the same answer";

/// What the broker read from GitHub for a release request, stored with it as JSON.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReleaseFacts {
    /// The commit's first line.
    pub commit_title: String,
    /// When the commit was made, as `YYYY-MM-DDTHH:MM:SSZ`.
    pub commit_date: String,
    /// Whether the commit is on the default branch. The page warns when it is not.
    pub on_default_branch: bool,
    /// The changelog section for the version, if the commit has one.
    pub changelog: Option<String>,
    /// Whether `changelog` was cut short, and ends in a marker saying so. Absent
    /// from requests stored before it existed, which were never cut.
    #[serde(default)]
    pub changelog_cut: bool,
    /// Whether the tag was already in place, signed by the repository's key.
    pub tag_in_place: bool,
    /// The tag of the same form just below this one, for a link to compare them.
    pub previous_tag: Option<ReleaseTag>,
}

/// What a release request is bound to: the repository's key and what it does,
/// and the App that acts on GitHub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleasePolicy {
    /// The repository.
    pub repository: RepoName,
    /// The `SHA256:...` fingerprint of the key that signs the tag and manifest.
    pub key_fingerprint: String,
    /// The manifest's file name for this version, if the repository signs one.
    pub manifest: Option<String>,
    /// Whether the broker publishes the draft release.
    pub publish: bool,
    /// [`ReleaseSigningKey::destination_digest`].
    pub key_digest: String,
    /// [`ReleaseAppKey::digest`].
    pub app_digest: String,
    /// What the two digests cover beyond the fields above.
    pub settings: ReleaseSettings,
}

/// What the release key's item and the App set, which a rule keeps only in its digest.
/// The review of a stopped rule shows them.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ReleaseSettings {
    /// The name on the tags.
    pub tagger_name: String,
    /// The email on the tags.
    pub tagger_email: String,
    /// The manifest's file name pattern and namespace, if the repository signs one.
    pub manifest: Option<ManifestSpec>,
    /// The release App's ID.
    pub app_id: String,
}

impl ReleaseSettings {
    /// What `key` and `app` set.
    pub(super) fn of(key: &ReleaseSigningKey, app: &ReleaseAppKey) -> Self {
        Self {
            tagger_name: key.tagger_name().to_owned(),
            tagger_email: key.tagger_email().to_owned(),
            manifest: key.manifest().cloned(),
            app_id: app.app_id().to_owned(),
        }
    }
}

/// [`ReleasePolicy::digest`] of releasing with `key` and `app`, which is the same for every tag.
pub(super) fn policy_digest(key: &ReleaseSigningKey, app: &ReleaseAppKey) -> String {
    digest_of(&key.destination_digest(), &app.digest())
}

/// Lowercase hex digest of the digests of a release key and of the App.
fn digest_of(key: &str, app: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"warden release v1\0");
    hasher.update(key.as_bytes());
    hasher.update(b"\0");
    hasher.update(app.as_bytes());
    hex::encode(hasher.finalize())
}

impl ReleasePolicy {
    /// The policy of releasing `tag` with `key` and `app`.
    #[must_use]
    pub fn new(key: &ReleaseSigningKey, app: &ReleaseAppKey, tag: &ReleaseTag) -> Self {
        Self {
            repository: key.repository().clone(),
            key_fingerprint: key.fingerprint(),
            manifest: key
                .manifest()
                .map(|spec| spec.file_name(&tag.file_version())),
            publish: key.publish(),
            key_digest: key.destination_digest(),
            app_digest: app.digest(),
            settings: ReleaseSettings::of(key, app),
        }
    }

    /// Lowercase hex digest of what an approval is bound to: the key and the App.
    /// The approval is refused if either changed meanwhile.
    #[must_use]
    pub fn digest(&self) -> String {
        digest_of(&self.key_digest, &self.app_digest)
    }

    /// The steps a grant covers, given whether the tag was already in place.
    #[must_use]
    pub fn steps(&self, tag_in_place: bool) -> ReleaseSteps {
        ReleaseSteps {
            tag: !tag_in_place,
            manifest: self.manifest.clone(),
            publish: self.publish,
        }
    }
}

impl ReleaseFacts {
    /// Lowercase hex digest of what approving the release with these facts under `policy`
    /// binds the owner's passkey to: [`ReleasePolicy::digest`], and whether the commit is
    /// on the default branch, which decides what the page warns of.
    pub(super) fn approval_digest(&self, policy: &ReleasePolicy) -> String {
        let place = if self.on_default_branch { "on" } else { "off" };
        let text = format!("{} {place} the default branch", policy.digest());
        hex::encode(Sha256::digest(text.as_bytes()))
    }
}

/// The key and App a release of `repository` needs. A repository with no key, or a
/// broker with no App, gets the same answer: releases are not configured.
fn not_configured(e: PolicyError) -> RequestError {
    match e {
        PolicyError::NoReleaseKey | PolicyError::NoReleaseApp => {
            RequestError::Rejected(release::NOT_CONFIGURED.to_owned())
        }
        other => other.into(),
    }
}

/// A refusal for a call to GitHub that failed. The reason is logged by kind only.
fn github_failed(e: &GithubError) -> RequestError {
    github_failed_or(e, NOT_ON_GITHUB)
}

/// As [`github_failed`], with `not_found` for what GitHub does not have.
fn github_failed_or(e: &GithubError, not_found: &str) -> RequestError {
    tracing::warn!(error = %e, "release request: GitHub could not be asked");
    match e {
        GithubError::NotFound => RequestError::Rejected(not_found.to_owned()),
        GithubError::TooLarge => RequestError::Rejected(ANSWER_TOO_LARGE.to_owned()),
        _ => RequestError::ReleaseUnavailable,
    }
}

impl Requests {
    /// The key and the App that release `repository`, as they are now.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] with [`release::NOT_CONFIGURED`] when the
    /// repository has no key or there is no App, or the backend's errors.
    pub(super) async fn release_keys(
        &self,
        repository: &RepoName,
    ) -> Result<(ReleaseSigningKey, ReleaseAppKey), RequestError> {
        let key = self
            .backend
            .release_signing(repository)
            .await
            .map_err(not_configured)?;
        let app = self
            .backend
            .release_app(repository)
            .await
            .map_err(not_configured)?;
        Ok((key, app))
    }

    /// The policy of releasing `tag` of `repository` as the key and App are now.
    ///
    /// # Errors
    /// As [`Self::release_keys`].
    pub(super) async fn release_policy(
        &self,
        repository: &RepoName,
        tag: &ReleaseTag,
    ) -> Result<ReleasePolicy, RequestError> {
        let (key, app) = self.release_keys(repository).await?;
        Ok(ReleasePolicy::new(&key, &app, tag))
    }

    /// A release request with the repository's key and the App, which are read here.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] with [`release::NOT_CONFIGURED`], or with
    /// [`MANIFEST_NAME_TOO_LONG`], or backend errors.
    pub(super) async fn release_candidate(
        &self,
        access: &Access,
    ) -> Result<ReleaseCandidate, RequestError> {
        let Access::Release {
            repository,
            tag,
            commit,
        } = access
        else {
            return Err(RequestError::Internal("not a release request"));
        };
        let (key, app) = self.release_keys(repository).await?;
        if let Some(spec) = key.manifest() {
            let signature = format!("{}.sig", spec.file_name(&tag.file_version()));
            if !is_asset_name(&signature) {
                return Err(RequestError::Rejected(MANIFEST_NAME_TOO_LONG.to_owned()));
            }
        }
        Ok(ReleaseCandidate {
            repository: repository.clone(),
            tag: tag.clone(),
            commit: commit.clone(),
            key,
            app,
        })
    }

    /// A connection to GitHub as `app` on `repository`, which finds its installation there.
    /// `not_found` says that there is none.
    ///
    /// # Errors
    /// As [`Self::check_release`].
    pub(super) async fn release_client(
        &self,
        app: &ReleaseAppKey,
        repository: &RepoName,
        not_found: &str,
    ) -> Result<ReleaseClient<'_>, RequestError> {
        ReleaseClient::connect(&self.github, app, repository, self.clock.now())
            .await
            .map_err(|e| github_failed_or(&e, not_found))
    }

    /// Check a release request against GitHub: the commit, the tag and the
    /// changelog. Returns what GitHub said.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] with a message that quotes nothing GitHub said, and
    /// [`RequestError::ReleaseUnavailable`] when GitHub cannot say. Nothing is stored.
    pub(super) async fn check_release(
        &self,
        candidate: &ReleaseCandidate,
    ) -> Result<ReleaseFacts, RequestError> {
        let ReleaseCandidate {
            repository,
            tag,
            commit,
            key,
            app,
        } = candidate;
        let client = self.release_client(app, repository, NOT_ON_GITHUB).await?;
        let facts = read_facts(&client, key, tag, commit).await?;
        let policy = ReleasePolicy::new(key, app, tag);
        if facts.tag_in_place && policy.manifest.is_none() && !policy.publish {
            return Err(RequestError::Rejected(NOTHING_LEFT.to_owned()));
        }
        Ok(facts)
    }
}

/// The slot that a pending request of `agent` to release `tag` of `repository` holds.
pub(super) fn slot(agent: &AgentName, repository: &RepoName, tag: &ReleaseTag) -> String {
    let repository = repository.as_str().to_ascii_lowercase();
    format!("{agent}|release|{repository}|{tag}")
}

/// A release request as far as it can be checked without GitHub.
pub(super) struct ReleaseCandidate {
    repository: RepoName,
    tag: ReleaseTag,
    commit: CommitId,
    key: ReleaseSigningKey,
    app: ReleaseAppKey,
}

/// Read what the owner is shown, and refuse a tag that is not the repository key's own
/// at the commit or that git cannot hold, and a commit whose place on the default branch
/// GitHub does not tell.
async fn read_facts(
    client: &ReleaseClient<'_>,
    key: &ReleaseSigningKey,
    tag: &ReleaseTag,
    commit: &CommitId,
) -> Result<ReleaseFacts, RequestError> {
    let info = client.commit(commit).await.map_err(|e| github_failed(&e))?;
    let on_default_branch = client
        .on_default_branch(commit)
        .await
        .map_err(|e| github_failed(&e))?;
    let tag_in_place = match client
        .tag_target(tag)
        .await
        .map_err(|e| github_failed(&e))?
    {
        None => {
            if client
                .tag_clashes(tag)
                .await
                .map_err(|e| github_failed(&e))?
            {
                return Err(RequestError::Rejected(TAG_CLASHES.to_owned()));
            }
            false
        }
        Some(existing) => {
            let ours = existing.commit.as_ref() == Some(commit)
                && existing
                    .raw
                    .as_deref()
                    .is_some_and(|raw| key.verifies_tag(raw));
            if !ours {
                return Err(RequestError::Rejected(TAG_NOT_OURS.to_owned()));
            }
            true
        }
    };
    let changelog = client
        .changelog_section(commit, tag.version())
        .await
        .map_err(|e| github_failed(&e))?;
    let changelog_cut = changelog.as_ref().is_some_and(|section| section.cut);
    let tags = client.release_tags().await.map_err(|e| github_failed(&e))?;
    Ok(ReleaseFacts {
        commit_title: info.title,
        commit_date: info.date,
        on_default_branch,
        changelog: changelog.map(|section| section.text),
        changelog_cut,
        tag_in_place,
        previous_tag: release_version::previous(tag, &tags).cloned(),
    })
}
