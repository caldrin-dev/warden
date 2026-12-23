//! `warden request github` and the requests git and `gh` make by themselves: the
//! owner approves GitHub tokens for the repositories named.

use std::path::Path;
use warden_broker_proto::output::eprintln;

use anyhow::{Context as _, Result, bail};
use warden_broker_proto::github_permissions::PermissionSet;
use warden_broker_proto::github_token::{AutomaticCaller, AutomaticRequest};
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{
    Access, CreateRequest, GithubTokenAccess, Goal, GrantAccess, GrantView, SessionLabel,
    SessionLink, Window,
};

use super::leftover::used_or_revoked;
use super::{Pending, announce, not_granted, request_grant, resolve_context};
use crate::client::{Client, fetch_info, require_permissions, require_scoped, scoped_or_refuse};
use crate::config::Config;
use crate::github_token;
use crate::request_context::RequestContext;
use crate::{EXIT_USAGE, Exit, client, local_time};

/// What completes "a request …" for a GitHub token request.
const SUBJECT: &str = "for a github token";

pub(crate) async fn request_github(
    repositories: Vec<RepoName>,
    window: Option<Window>,
    extra_permissions: Option<PermissionSet>,
    goal: Goal,
    context: RequestContext,
) -> Result<()> {
    let window = window.unwrap_or_else(|| default_window(extra_permissions.as_ref()));
    let access = GithubTokenAccess::new(repositories.clone(), None, extra_permissions.clone())
        .map_err(|e| Exit::new(EXIT_USAGE, format!("{e}")))?;
    let (session, link) = resolve_context(context)?;
    let (config, client) = client()?;
    if extra_permissions.is_some() {
        require_permissions(&config.server).await?;
    } else {
        require_scoped(&config.server).await?;
    }
    if let Some(notice) = several_notice(repositories.len()) {
        eprintln!("{notice}");
    }
    let req = github_request(goal, window, access, session, link);
    let (grant, created) = request_grant(&config, &client, &req, SUBJECT, Pending::Same).await?;
    checked_or_revoked(&client, &req, &grant, created, &repositories).await?;
    // Tokens minted before the approval were cut to the permissions the grant then
    // had: they are not served in place of one that may hold more now.
    if !config.device
        && let Err(e) = github_token::discard_repositories(&repositories).await
    {
        eprintln!("warden: warning: cannot clear the cached GitHub tokens: {e:#}");
    }
    announce(
        &grant,
        Some(
            "git and gh get GitHub tokens under it until then. Set them up with `warden setup \
             github` if they are not yet set up.",
        ),
    )
}

/// Ask for a shorter default when the request includes a sensitive extra.
fn default_window(extras: Option<&PermissionSet>) -> Window {
    if extras.is_some_and(|set| set.sensitive().next().is_some()) {
        Window::M15
    } else {
        Window::D30
    }
}

/// What is said when a request names more than one repository: the owner approves
/// them together.
fn several_notice(count: usize) -> Option<String> {
    (count > 1)
        .then(|| format!("this request covers {count} repositories, and the owner sees it as such"))
}

/// Ask the owner for a GitHub token grant for `repository` on behalf of git or
/// `gh`, which found none, and wait for the decision as `warden request` does: the
/// longest window up to 30 days that the broker allows, the session label from the
/// environment, and `dir` as the directory the tool ran in. Writes only to stderr,
/// as git and the `gh` wrapper read stdout. A pending GitHub token request of this
/// agent for the same repository, made some other way, is waited on instead: the
/// broker keeps one per agent, set of repositories and set of extra permissions, and
/// this request names no extras, so it only meets one that names none, which grants
/// the same.
///
/// # Errors
/// [`Exit`] with [`EXIT_NO_GRANT`](crate::EXIT_NO_GRANT) when the request ends
/// without a grant (denied, expired, cancelled, revoked, or no decision in time),
/// saying not to work around it; a broker that cannot be reached, does not scope
/// GitHub grants to repositories, or refuses the request as it is.
pub(crate) async fn request_github_for_tool(
    config: &Config,
    client: &Client,
    goal: Goal,
    caller: AutomaticCaller,
    repository: &RepoName,
    dir: Option<&Path>,
) -> Result<()> {
    let info = fetch_info(&config.server).await;
    let max = info
        .as_ref()
        .ok()
        .and_then(|info| info.github_token_max_window);
    scoped_or_refuse(info)?;
    let (session, link) = resolve_context(RequestContext::default())?;
    let access = tool_access(caller, repository, dir)?;
    let req = github_request(goal, tool_window(max), access, session, link);
    eprintln!(
        "warden: this agent has no active GitHub token grant for {repository}; asking the owner \
         for one"
    );
    let (grant, created) = request_grant(config, client, &req, SUBJECT, Pending::AnyOfKind)
        .await
        .map_err(not_granted)?;
    let asked = std::slice::from_ref(repository);
    checked_or_revoked(client, &req, &grant, created, asked).await?;
    eprintln!(
        "warden: approved: grant {} until {}",
        grant.grant_id,
        local_time(grant.not_after)
    );
    Ok(())
}

/// The window of a request made for git or `gh`, given the broker's longest: the
/// default is 30 days, or the lower maximum advertised by an older broker.
pub(super) fn tool_window(max: Option<Window>) -> Window {
    max.unwrap_or(Window::D30).min(Window::D30)
}

/// The access of a request made for git or `gh`: the one repository they found,
/// and the directory they ran in when it is usable as free text.
fn tool_access(
    caller: AutomaticCaller,
    repository: &RepoName,
    dir: Option<&Path>,
) -> Result<GithubTokenAccess> {
    let dir = dir.and_then(Path::to_str).map(str::to_owned);
    let automatic = |dir| Some(AutomaticRequest { by: caller, dir });
    GithubTokenAccess::new(vec![repository.clone()], automatic(dir), None)
        .or_else(|_| GithubTokenAccess::new(vec![repository.clone()], automatic(None), None))
        .context("cannot build the GitHub token request")
}

fn github_request(
    goal: Goal,
    window: Window,
    access: GithubTokenAccess,
    session: Option<SessionLabel>,
    link: Option<SessionLink>,
) -> CreateRequest {
    CreateRequest {
        goal,
        access: Access::GithubToken(access),
        window,
        session,
        link,
    }
}

/// Check `grant`, approved for `req`, as [`check_github_grant`] does, and deal with
/// one that fails as [`used_or_revoked`] does.
///
/// # Errors
/// Those of [`check_github_grant`], with what became of the grant.
async fn checked_or_revoked(
    client: &Client,
    req: &CreateRequest,
    grant: &GrantView,
    created_here: bool,
    repositories: &[RepoName],
) -> Result<()> {
    let checked = check_github_grant(grant, repositories);
    used_or_revoked(client, req.session.as_ref(), grant, created_here, checked).await
}

/// Whether `grant` is a GitHub token grant that covers every one of `repositories`,
/// as a broker that scopes grants approves.
///
/// # Errors
/// If it is another kind of grant, a grant stored before scoping, or one that does
/// not cover a repository asked for.
pub(super) fn check_github_grant(grant: &GrantView, repositories: &[RepoName]) -> Result<()> {
    let GrantAccess::GithubToken(access) = &grant.access else {
        bail!("the broker returned another kind of grant for a github token request");
    };
    if access.repositories.is_legacy() {
        bail!("the broker approved an unscoped GitHub grant: upgrade the broker");
    }
    for repository in repositories {
        if access.repositories.covering(repository).is_none() {
            bail!("the broker approved a grant that does not cover {repository}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
