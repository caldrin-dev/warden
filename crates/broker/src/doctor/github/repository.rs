//! Doctor's checks of each repository with a release signing key: the release App is
//! installed there, its signers file lists the key, and its tag ruleset.

use warden_broker_proto::doctor::Check;
use warden_broker_proto::release::RepoName;

use super::apps::release_jwt;
use super::client::{AskError, Github, ReadToken, reason};
use super::rulesets::{self, RULESET};
use super::signers::{Listing, listing};
use super::{TRY_AGAIN, not_checked};
use crate::github_http;
use crate::github_release::{GithubError, installation_for};
use crate::policy::{ManifestSpec, ReleaseAppKey, ReleaseSigningKey};

const REPOSITORY: &str = "github.release-repository";
const SIGNERS: &str = "github.release-signers";

/// Where a repository lists its release keys, as warden's own does. The signing item
/// does not say, so a repository without this file may keep the list elsewhere.
const SIGNERS_PATH: [&str; 2] = ["docs", "release-signers"];

/// The namespace of tag signatures.
const TAG_NAMESPACE: &str = "git";

/// The three checks of `key`'s repository. `app` is the release App for it and its
/// number at GitHub, if GitHub accepts it.
pub(super) async fn check(
    github: &mut Github<'_>,
    key: &ReleaseSigningKey,
    app: Option<(&ReleaseAppKey, Option<u64>)>,
    checks: &mut Vec<Check>,
) {
    let repo = key.repository();
    let (app, number) = match app {
        Some((app, Some(number))) => (app, number),
        Some((_, None)) => {
            not_checked(
                &[REPOSITORY, SIGNERS, RULESET],
                &format!("{repo}: GitHub did not confirm the release App."),
                "Do what github.release-app says, then run doctor again.",
                checks,
            );
            return;
        }
        None => {
            not_checked(
                &[REPOSITORY, SIGNERS, RULESET],
                &format!("{repo}: no usable release App covers it."),
                "Do what release-app says, then run doctor again.",
                checks,
            );
            return;
        }
    };
    let found = github
        .in_time(installation_for(github.api(), app, repo, Github::now()))
        .await;
    let installation = match found {
        Ok(installation) => installation,
        Err(e) => {
            checks.push(not_installed(repo, &e));
            not_checked(
                &[SIGNERS, RULESET],
                &format!("{repo}: the release App's installation there was not found."),
                "Do what github.release-repository says, then run doctor again.",
                checks,
            );
            return;
        }
    };
    checks.push(Check::pass(
        REPOSITORY,
        format!("{repo}: the release App is installed on it."),
    ));
    match read_token(github, app, installation, repo).await {
        Ok(token) => {
            checks.push(signers_check(github, &token, key).await);
            checks.push(rulesets::check(github, &token, repo, number).await);
            github.revoke(token).await;
        }
        Err(e) => not_checked(
            &[SIGNERS, RULESET],
            &format!("{repo}: no token to read it with: {}.", reason(&e)),
            "Check github.release-app first, then run doctor again.",
            checks,
        ),
    }
}

/// A token that reads the contents and metadata of `repo` alone.
async fn read_token(
    github: &mut Github<'_>,
    app: &ReleaseAppKey,
    installation: u64,
    repo: &RepoName,
) -> Result<ReadToken, AskError> {
    let jwt = release_jwt(app).await?;
    github
        .mint(&jwt, installation, &["contents", "metadata"], Some(repo))
        .await
}

fn not_installed(repo: &RepoName, error: &AskError) -> Check {
    match error {
        AskError::Call(GithubError::NotFound) => Check::fail(
            REPOSITORY,
            format!("{repo}: the release App is not installed on it, or it does not exist."),
            format!(
                "The owner: in the browser, add {repo} to the repositories of the release App's \
                 installation, or correct repository in the signing item."
            ),
        ),
        other => {
            Check::could_not_check(REPOSITORY, format!("{repo}: {}.", reason(other)), TRY_AGAIN)
        }
    }
}

/// Whether the signers file on the default branch lists the public half of `key`, for
/// tags and for the manifest if there is one.
async fn signers_check(github: &Github<'_>, token: &ReadToken, key: &ReleaseSigningKey) -> Check {
    let repo = key.repository();
    let path = SIGNERS_PATH.join("/");
    let [directory, file] = SIGNERS_PATH;
    let segments = [
        "repos",
        repo.owner(),
        repo.name(),
        "contents",
        directory,
        file,
    ];
    let by_hand = format!(
        "Compare by hand: the file {repo} verifies its releases with must list the public half of \
         private_key in the repository's signing item. An agent or the owner can read the file; \
         the owner sees the public key in 1Password."
    );
    // Without a branch named, GitHub reads the default one.
    let read = github
        .bytes(token.secret(), github_http::RAW, &segments, &[])
        .await;
    let raw = match read {
        Ok(raw) => raw,
        Err(AskError::Call(GithubError::NotFound)) => {
            return Check::could_not_check(
                SIGNERS,
                format!(
                    "{repo}: there is no {path} on the default branch, and warden does not know \
                     where else the repository lists its release keys."
                ),
                by_hand,
            );
        }
        Err(e) => {
            return Check::could_not_check(
                SIGNERS,
                format!("{repo}: {path} could not be read: {}.", reason(&e)),
                by_hand,
            );
        }
    };
    let Ok(text) = std::str::from_utf8(&raw) else {
        return Check::could_not_check(SIGNERS, format!("{repo}: {path} is not text."), by_hand);
    };
    let mut namespaces = vec![TAG_NAMESPACE];
    namespaces.extend(key.manifest().map(ManifestSpec::namespace));
    let wanted = namespaces.join(", ");
    match listing(text, key.private_key().public_key(), &namespaces) {
        Listing::Listed => Check::pass(
            SIGNERS,
            format!("{repo}: {path} on the default branch lists the release key, for {wanted}."),
        ),
        Listing::Absent => Check::fail(
            SIGNERS,
            format!(
                "{repo}: {path} on the default branch does not list the release key, so its \
                 releases do not verify."
            ),
            format!(
                "The owner: copy the public key of the signing item from 1Password. An agent can \
                 then open a pull request that adds it to {path}, which the owner reviews and \
                 merges."
            ),
        ),
        Listing::OtherNamespaces => Check::fail(
            SIGNERS,
            format!(
                "{repo}: {path} on the default branch lists the release key, but not for every \
                 namespace it signs in: {wanted}."
            ),
            format!(
                "An agent can open a pull request that corrects namespaces in {path}, which the \
                 owner reviews and merges."
            ),
        ),
        Listing::Limited => Check::could_not_check(
            SIGNERS,
            format!(
                "{repo}: {path} lists the release key with options that doctor does not judge, \
                 such as a validity period, or that ssh-keygen may refuse, such as namespaces \
                 without quotes."
            ),
            by_hand,
        ),
    }
}
