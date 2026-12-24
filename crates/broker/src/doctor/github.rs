//! `warden-server doctor --check-github`: whether GitHub agrees with what is configured.
//!
//! Loading an App and a key shows nothing about GitHub: the App may be suspended, lack a
//! permission or not be installed on a repository. These checks ask, with reads only.
//! Most use the App's own JWT. Listing an installation's repositories and reading a
//! repository take an installation token, which only reads and is revoked after use.
//!
//! An answer that cannot be read is never a pass, and no text GitHub sent is shown
//! except repository names, once they are valid ones.

use std::time::Duration;

use warden_broker_proto::doctor::Check;

use self::client::Github;
use crate::github_app::GithubApi;
use crate::policy::{
    GithubAppKey, GithubAppProbe, PolicyError, ReleaseAppKey, ReleaseAppProbe, ReleaseSigningKey,
};

mod apps;
mod client;
mod repository;
mod rulesets;
mod signers;

/// The check that stands for all of them when they do not run.
pub(super) const NAME: &str = "github";

/// How long GitHub has for each call.
const CALL_LIMIT: Duration = Duration::from_secs(15);

/// How long all the calls may take together, however many Apps and repositories there
/// are. Only the revocation of the last token may still follow, for [`CALL_LIMIT`].
const RUN_LIMIT: Duration = Duration::from_secs(120);

const TRY_AGAIN: &str = "Check that this host may reach api.github.com over HTTPS and that \
     githubstatus.com reports no incident, then run doctor again.";

const NO_CALL: &str = "Did not call GitHub.";

/// What asking GitHub found, and what it did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubAccess {
    /// The checks, in the order they ran.
    pub checks: Vec<Check>,
    /// The sentences that say what the calls did.
    pub effects: String,
}

/// The Apps and keys to ask about, as the backend gave them.
pub(super) struct Keys {
    pub(super) agents: Result<Vec<GithubAppKey>, PolicyError>,
    pub(super) release_apps: Result<Vec<(Option<String>, ReleaseAppKey)>, PolicyError>,
    pub(super) signing: Result<Vec<ReleaseSigningKey>, PolicyError>,
}

/// Each of `names` as a check that did not run.
fn not_checked(names: &[&str], why: &str, action: &str, checks: &mut Vec<Check>) {
    for name in names {
        checks.push(Check::could_not_check(
            *name,
            format!("Not checked: {why}"),
            action,
        ));
    }
}

/// Whether an App or a release key loads, so that there is something to ask GitHub.
pub(super) const fn is_configured(
    agents: Option<&GithubAppProbe>,
    release: Option<&ReleaseAppProbe>,
) -> bool {
    matches!(
        agents,
        Some(GithubAppProbe::Loaded { .. } | GithubAppProbe::Accounts(_))
    ) || matches!(
        release,
        Some(ReleaseAppProbe::Loaded { .. } | ReleaseAppProbe::Accounts(_))
    )
}

/// The check of a run that was not asked to call GitHub.
pub(super) fn not_asked() -> Check {
    Check::could_not_check(
        NAME,
        "Not asked: whether GitHub accepts the Apps takes calls to GitHub, so it takes a flag.",
        "Run doctor with --check-github.",
    )
}

/// The check when the vault that holds the Apps is not usable.
pub(super) fn no_vault() -> Check {
    Check::could_not_check(
        NAME,
        "Not checked: Connect or the vault is not usable.",
        "Fix Connect first, then run doctor again.",
    )
}

/// The check when there is no App to ask about.
pub(super) fn nothing_to_ask() -> Check {
    Check::pass(NAME, "No GitHub App is configured: GitHub was not asked.")
}

/// Ask GitHub about everything in `keys`.
pub(super) async fn access(keys: Keys, api: &GithubApi) -> GithubAccess {
    let mut github = Github::new(api);
    let mut checks = Vec::new();
    let mut unusable = |what: &str, check: &str| {
        checks.push(Check::could_not_check(
            NAME,
            format!("Not checked: {what} cannot be used."),
            format!("Do what {check} says, then run doctor again."),
        ));
    };
    let agents = match keys.agents {
        Ok(apps) => apps,
        Err(PolicyError::NoGithubApp) => Vec::new(),
        Err(_) => {
            unusable("the agents' GitHub App", "github-app");
            Vec::new()
        }
    };
    let release_apps = match keys.release_apps {
        Ok(apps) => apps,
        Err(PolicyError::NoReleaseApp) => Vec::new(),
        Err(_) => {
            unusable("the release App", "release-app");
            Vec::new()
        }
    };
    let signing = keys.signing.unwrap_or_else(|_| {
        unusable("the release signing keys", "release-signing");
        Vec::new()
    });
    if checks.is_empty() && agents.is_empty() && release_apps.is_empty() && signing.is_empty() {
        return GithubAccess {
            checks: vec![nothing_to_ask()],
            effects: NO_CALL.to_owned(),
        };
    }
    for app in &agents {
        apps::check_agents_app(&mut github, app, &mut checks).await;
    }
    let mut confirmed = Vec::with_capacity(release_apps.len());
    for (owner, app) in &release_apps {
        let number = apps::check_release_app(&github, owner.as_deref(), app, &mut checks).await;
        confirmed.push((owner.as_deref(), app, number));
    }
    for key in &signing {
        // As a release picks its App.
        let app = confirmed
            .iter()
            .find(|(owner, ..)| {
                owner.is_none_or(|owner| owner.eq_ignore_ascii_case(key.repository().owner()))
            })
            .map(|(_, app, number)| (*app, *number));
        repository::check(&mut github, key, app, &mut checks).await;
    }
    // Every call is made as an App.
    let effects = if agents.is_empty() && release_apps.is_empty() {
        NO_CALL.to_owned()
    } else {
        github.effects()
    };
    GithubAccess { checks, effects }
}

#[cfg(test)]
mod tests;
