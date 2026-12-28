//! What an approver device shows of a request for GitHub tokens.

use warden_broker_proto::github_permissions::{Permission, PermissionSet};
use warden_broker_proto::github_token::{GithubTokenAccess, GrantScope};
use warden_broker_proto::release::RepoName;

use super::{Lines, NeedsPasskey, NoDisplay, READ_ONLY, modify};
use crate::approval::words::{self, TokenReach};
use crate::policy::GithubTokenPolicy;
use crate::requests::{PendingView, ReplacedGrant, Resolution};

/// `permissions` as the pages write them.
fn listed(permissions: impl IntoIterator<Item = Permission>) -> String {
    let written: Vec<String> = permissions
        .into_iter()
        .map(|permission| format!("{}: {}", permission.name(), permission.level().as_str()))
        .collect();
    written.join(", ")
}

/// Whether only the passkey gives `set`.
pub(super) fn is_sensitive(set: &PermissionSet) -> bool {
    set.iter().any(|permission| permission.is_sensitive())
}

/// The names of what `grant` is for.
fn names_of(grant: &ReplacedGrant) -> String {
    match &grant.scope {
        GrantScope::Legacy => "all repositories of the installation".to_owned(),
        GrantScope::Repositories(list) => {
            let names: Vec<&str> = list.iter().map(|repo| repo.name.as_str()).collect();
            names.join(", ")
        }
    }
}

/// What the owner had left out of `grant`, which the new request may ask for again, except the
/// permissions in `told`, which stay out.
fn left_out_of(grant: &ReplacedGrant, told: &[Permission]) -> Option<String> {
    let stays_out = |left: &&Permission| told.iter().any(|told| told.name() == left.name());
    let permissions = grant.left_out.iter().filter(|left| !stays_out(left));
    let permissions = listed(permissions.cloned());
    let repositories = &grant.left_out_repositories;
    let repositories: Vec<&str> = repositories.iter().map(RepoName::as_str).collect();
    let parts: Vec<String> = [repositories.join(", "), permissions]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect();
    (!parts.is_empty()).then(|| format!("You had left out of it: {}", parts.join("; ")))
}

/// The agent's other live grants are not among the lines: approving leaves them as they are.
pub(super) fn token(
    lines: &mut Lines,
    view: &PendingView,
    access: &GithubTokenAccess,
    policy: &GithubTokenPolicy,
) -> Result<(), NoDisplay> {
    let github = view.github.as_ref().ok_or(NoDisplay::Inconsistent)?;
    let given = &github.permissions;
    if is_sensitive(&given.full) {
        return Err(NeedsPasskey::SensitiveGithub.into());
    }
    let Resolution::Resolved(repositories) = &github.resolution else {
        return Err(NoDisplay::Inconsistent);
    };
    let [first, others @ ..] = repositories.as_slice() else {
        return Err(NoDisplay::Inconsistent);
    };
    let names: Vec<String> = repositories
        .iter()
        .map(|repo| match &repo.renamed_from {
            Some(old) => format!("{} (approved as {old})", repo.name),
            None => repo.name.to_string(),
        })
        .collect();
    lines.say("access", format!("GitHub tokens for {}", names.join(", ")));
    let can = match words::token_reach(&given.full) {
        TokenReach::ReadOnly => READ_ONLY.to_owned(),
        TokenReach::Modify(what) => modify(&what),
        TokenReach::PushAndMerge if others.is_empty() => {
            format!("Can push and merge on {}", first.name)
        }
        TokenReach::PushAndMerge => {
            let count = repositories.len();
            format!("Can push and merge on these {count} repositories")
        }
    };
    lines.say("can", can);
    let agent = &view.agent;
    for grant in &github.replaces {
        let (names, held) = (names_of(grant), listed(grant.permissions.iter()));
        let ends = format!("Approving ends {agent}’s grant for {names}. Its permissions: {held}");
        lines.say("warning", ends);
        if let Some(said) = left_out_of(grant, &given.left_out_before) {
            lines.say("detail", said);
        }
    }
    lines.say("permissions", listed(given.full.iter()));
    if !given.beyond_default.is_empty() {
        let beyond = listed(given.beyond_default.iter().cloned());
        lines.say("beyond the default", beyond);
        let every = format!(
            "Every session of {agent} gets what is beyond the default too, in each token that \
             does not ask for less, such as for a plain git push."
        );
        lines.say("detail", every);
    }
    if let Some(filed) = &access.automatic {
        let by = words::filed_by(filed.by);
        lines.say("detail", format!("Filed automatically by {by}"));
        if let Some(directory) = &filed.dir {
            lines.quote("working directory", directory);
        }
    }
    let (app, installation) = (&policy.app_id, policy.installation_id);
    let minted = format!("Mints tokens for GitHub App {app}, installation {installation}");
    lines.say("detail", minted);
    lines.say("detail", words::REVOKING_TOKENS);
    Ok(())
}
