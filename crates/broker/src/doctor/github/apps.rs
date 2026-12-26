//! Doctor's checks of the GitHub Apps themselves: GitHub accepts each one, and its
//! installation exists, is not suspended, holds what warden needs and is limited to
//! selected repositories.

use serde::{Deserialize, Deserializer};
use warden_broker_proto::doctor::Check;
use warden_broker_proto::github_permissions::{Permission, PermissionSet};
use warden_broker_proto::release::RepoName;
use zeroize::Zeroizing;

use super::client::{AskError, Github, reason};
use super::{TRY_AGAIN, not_checked};
use crate::github_app::InstallationPermissions;
use crate::github_http;
use crate::github_release::GithubError;
use crate::policy::{GithubAppKey, ReleaseAppKey};

const AGENTS: &str = "github.agents-app";
const PERMISSIONS: &str = "github.agents-app.permissions";
const REPOSITORIES: &str = "github.agents-app.repositories";
const RELEASE: &str = "github.release-app";

/// How many of an installation's repositories are asked for and named.
const NAMED: usize = 10;
/// How many installations of a release App are asked for: the most GitHub gives at once.
const INSTALLATIONS: usize = 100;

const FIX_KEY: &str = "The owner: in the browser, open the App's settings on GitHub and compare \
     its App ID with app_id in the 1Password item; if the App no longer lists the key, add a new \
     one and put it in private_key. A wrong clock on this host is refused the same way.";
const FIX_SUSPENDED: &str = "The owner: in the browser, unsuspend the App under Settings > \
     Applications > Installed GitHub Apps of the account.";

/// `GET /app`: the App a JWT is for.
#[derive(Deserialize)]
struct Registration {
    id: u64,
    client_id: Option<String>,
    permissions: InstallationPermissions,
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
    repository_selection: String,
    // An answer without this field is not understood, rather than not suspended.
    #[serde(deserialize_with = "present")]
    suspended_at: Option<String>,
    permissions: InstallationPermissions,
}

fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Option::deserialize(d)
}

#[derive(Deserialize)]
struct Covered {
    total_count: usize,
    repositories: Vec<CoveredRepository>,
}

#[derive(Deserialize)]
struct CoveredRepository {
    full_name: RepoName,
}

/// The JWT for the App `app_id`, signed off the async workers (RSA takes milliseconds).
async fn jwt(
    app_id: &str,
    sign: impl FnOnce(&[u8]) -> Result<Vec<u8>, &'static str> + Send + 'static,
) -> Result<Zeroizing<String>, AskError> {
    let app_id = app_id.to_owned();
    let now = Github::now();
    tokio::task::spawn_blocking(move || github_http::app_jwt(&app_id, now, sign))
        .await
        .map_err(|_| GithubError::Unreachable)?
        .map_err(|failure| GithubError::from(failure).into())
}

pub(super) async fn release_jwt(app: &ReleaseAppKey) -> Result<Zeroizing<String>, AskError> {
    let signer = app.clone();
    jwt(app.app_id(), move |msg| signer.sign_rs256(msg)).await
}

async fn agents_jwt(app: &GithubAppKey) -> Result<Zeroizing<String>, AskError> {
    let signer = app.clone();
    jwt(app.app_id(), move |msg| {
        signer
            .sign_rs256(msg)
            .map_err(|_| "the App's key could not sign")
    })
    .await
}

/// What GitHub says the App of `jwt` is. An answer about another App than `app_id` is
/// not understood.
async fn registration(
    github: &Github<'_>,
    jwt: &str,
    app_id: &str,
) -> Result<Registration, AskError> {
    let app: Registration = github.get(jwt, &["app"], &[]).await?;
    if app.id.to_string() == app_id || app.client_id.as_deref() == Some(app_id) {
        Ok(app)
    } else {
        Err(GithubError::Unreadable.into())
    }
}

/// The check `name` when `GET /app` gave no App.
fn not_accepted(name: &str, label: &str, error: &AskError) -> Check {
    match error {
        // 404 is GitHub's answer to an App id it does not know.
        AskError::Call(
            GithubError::Refused(http::StatusCode::UNAUTHORIZED) | GithubError::NotFound,
        ) => Check::fail(
            name,
            format!("{label}: GitHub does not accept the App's id and key."),
            FIX_KEY,
        ),
        other => Check::could_not_check(name, format!("{label}: {}.", reason(other)), TRY_AGAIN),
    }
}

fn names(permissions: &[Permission]) -> String {
    permissions
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The three checks of one agents' App.
pub(super) async fn check_agents_app(
    github: &mut Github<'_>,
    app: &GithubAppKey,
    checks: &mut Vec<Check>,
) {
    let label = format!(
        "{} (App {}, installation {})",
        app.owner.as_deref().unwrap_or("every owner"),
        app.app_id(),
        app.installation_id()
    );
    let (registered, installation, jwt) = match agents_installation(github, app, &label).await {
        Ok(found) => found,
        Err(check) => {
            checks.push(check);
            not_checked(
                &[PERMISSIONS, REPOSITORIES],
                &format!("{label}: the check of the installation did not pass."),
                "Do what github.agents-app says, then run doctor again.",
                checks,
            );
            return;
        }
    };
    checks.push(Check::pass(
        AGENTS,
        format!("{label}: GitHub accepts the App, and the installation is active."),
    ));
    checks.push(permissions_check(
        app,
        &label,
        &registered.permissions,
        &installation.permissions,
    ));
    checks.push(repositories_check(github, &installation, &jwt, &label).await);
}

type Found = (Registration, Installation, Zeroizing<String>);

/// The App and its installation as GitHub has them, or the check that says why not.
async fn agents_installation(
    github: &Github<'_>,
    app: &GithubAppKey,
    label: &str,
) -> Result<Found, Check> {
    let could_not = |e: &AskError| {
        Check::could_not_check(AGENTS, format!("{label}: {}.", reason(e)), TRY_AGAIN)
    };
    let jwt = agents_jwt(app).await.map_err(|e| could_not(&e))?;
    let registered = registration(github, &jwt, app.app_id())
        .await
        .map_err(|e| not_accepted(AGENTS, label, &e))?;
    let id = app.installation_id().to_string();
    let installation: Installation = match github
        .get(&jwt, &["app", "installations", &id], &[])
        .await
    {
        Ok(installation) => installation,
        Err(AskError::Call(GithubError::NotFound)) => {
            return Err(Check::fail(
                AGENTS,
                format!("{label}: GitHub accepts the App, but it has no such installation."),
                "The owner: in the browser, install the App on the account, then put the number at \
                 the end of the installation page's address in installation_id of the 1Password item.",
            ));
        }
        Err(e) => return Err(could_not(&e)),
    };
    if installation.id != app.installation_id() || installation.app_id != registered.id {
        return Err(could_not(&GithubError::Unreadable.into()));
    }
    if app
        .owner
        .as_ref()
        .is_some_and(|owner| !installation.account.login.eq_ignore_ascii_case(owner))
    {
        return Err(Check::fail(
            AGENTS,
            format!("{label}: the installation is on another account than the item's owner."),
            "The owner: correct owner or installation_id in the 1Password item, so that both name \
             the same account.",
        ));
    }
    if installation.suspended_at.is_some() {
        return Err(Check::fail(
            AGENTS,
            format!("{label}: the installation is suspended, so GitHub gives no token."),
            FIX_SUSPENDED,
        ));
    }
    Ok((registered, installation, jwt))
}

/// Whether the installation holds every permission the item names: its default and, when
/// the owner limits them, the extras.
fn permissions_check(
    app: &GithubAppKey,
    label: &str,
    registered: &InstallationPermissions,
    installed: &InstallationPermissions,
) -> Check {
    let policy = app.permissions();
    let (offered, more) = match &policy.allowed_extras {
        Some(limit) => (policy.default.union(limit), ""),
        None => (
            policy.default.clone(),
            " The item has no extra_permissions, so agents may also ask you for anything else \
             the installation holds.",
        ),
    };
    let missing = installed.missing(&offered);
    if missing.is_empty() {
        let held: Vec<Permission> = offered.iter().collect();
        return Check::pass(
            PERMISSIONS,
            format!(
                "{label}: the installation holds what the item offers: {}.{more}",
                names(&held)
            ),
        );
    }
    let not_in_app = registered.missing(&offered);
    let action = if not_in_app.is_empty() {
        "The owner: in the browser, accept the App's new permissions on the installation's page \
         (Settings > Applications > Installed GitHub Apps)."
            .to_owned()
    } else {
        format!(
            "The owner: either take what agents do not need out of default_permissions and \
             extra_permissions of the 1Password item, or, in the browser, add {} to the App's \
             permissions, then accept them on the installation's page.",
            names(&not_in_app)
        )
    };
    Check::fail(
        PERMISSIONS,
        format!(
            "{label}: the installation lacks {}, which the item offers to agents: a request that \
             needs it is refused.",
            names(&missing)
        ),
        action,
    )
}

/// Whether the installation is limited to selected repositories, and to which.
async fn repositories_check(
    github: &mut Github<'_>,
    installation: &Installation,
    jwt: &str,
    label: &str,
) -> Check {
    let error = match installation.repository_selection.as_str() {
        "all" => {
            return Check::fail(
                REPOSITORIES,
                format!(
                    "{label}: the installation covers all repositories of the account, new ones \
                     included."
                ),
                "The owner: in the browser, on the installation's page, choose \"Only select \
                 repositories\" and pick those agents may work on (docs/github-app.md).",
            );
        }
        "selected" => match covered(github, installation.id, jwt).await {
            Ok(covered) if covered.total_count == 0 => {
                return Check::fail(
                    REPOSITORIES,
                    format!("{label}: the installation covers no repository."),
                    "The owner: in the browser, on the installation's page, select the \
                     repositories agents may work on.",
                );
            }
            Ok(covered) => {
                let shown: Vec<&str> = covered
                    .repositories
                    .iter()
                    .map(|repository| repository.full_name.as_str())
                    .collect();
                let more = covered.total_count - shown.len();
                let more = if more > 0 {
                    format!(" and {more} more")
                } else {
                    String::new()
                };
                return Check::pass(
                    REPOSITORIES,
                    format!(
                        "{label}: limited to {} selected repository(ies): {}{more}.",
                        covered.total_count,
                        shown.join(", ")
                    ),
                );
            }
            Err(e) => e,
        },
        _ => GithubError::Unreadable.into(),
    };
    Check::could_not_check(
        REPOSITORIES,
        format!(
            "{label}: the repositories could not be listed: {}.",
            reason(&error)
        ),
        "Run doctor again later. Until then the owner can see the repositories in the browser, on \
         the installation's page: it must say \"Only select repositories\".",
    )
}

/// The repositories of `installation`, with a token that reads metadata only. It cannot
/// be limited to one repository, as it is there to list them.
async fn covered(
    github: &mut Github<'_>,
    installation: u64,
    jwt: &str,
) -> Result<Covered, AskError> {
    let token = github.mint(jwt, installation, &["metadata"], None).await?;
    let listed: Result<Covered, _> = github
        .get(
            token.secret(),
            &["installation", "repositories"],
            &[("per_page", &NAMED.to_string())],
        )
        .await;
    github.revoke(token).await;
    let listed = listed?;
    // A page that does not fit the count is not understood, rather than shown in part.
    if listed.repositories.len() == listed.total_count.min(NAMED) {
        Ok(listed)
    } else {
        Err(GithubError::Unreadable.into())
    }
}

/// The check of one release App, and its number at GitHub if GitHub accepts it.
pub(super) async fn check_release_app(
    github: &Github<'_>,
    owner: Option<&str>,
    app: &ReleaseAppKey,
    checks: &mut Vec<Check>,
) -> Option<u64> {
    let label = format!("{} (App {})", owner.unwrap_or("every owner"), app.app_id());
    let could_not = |e: &AskError| {
        Check::could_not_check(RELEASE, format!("{label}: {}.", reason(e)), TRY_AGAIN)
    };
    let jwt = match release_jwt(app).await {
        Ok(jwt) => jwt,
        Err(e) => {
            checks.push(could_not(&e));
            return None;
        }
    };
    let id = match registration(github, &jwt, app.app_id()).await {
        Ok(registered) => registered.id,
        Err(e) => {
            checks.push(not_accepted(RELEASE, &label, &e));
            return None;
        }
    };
    let listed: Result<Vec<Installation>, _> = github
        .get(
            &jwt,
            &["app", "installations"],
            &[("per_page", &INSTALLATIONS.to_string())],
        )
        .await;
    checks.push(match listed {
        Ok(all) => release_installations_check(&all, owner, id, &label),
        Err(e) => could_not(&e),
    });
    Some(id)
}

fn release_installations_check(
    all: &[Installation],
    owner: Option<&str>,
    app: u64,
    label: &str,
) -> Check {
    let mine: Vec<&Installation> = all
        .iter()
        .filter(|i| owner.is_none_or(|owner| i.account.login.eq_ignore_ascii_case(owner)))
        .collect();
    // An account has one installation of an App, so finding the owner's is enough.
    let more_unread = all.len() >= INSTALLATIONS && (owner.is_none() || mine.is_empty());
    let unread = || {
        Check::could_not_check(
            RELEASE,
            format!("{label}: the App has more installations than doctor reads."),
            "The owner: in the browser, check that the App is installed on the accounts warden \
             releases from, on selected repositories only, and nowhere else.",
        )
    };
    if mine.is_empty() && more_unread {
        return unread();
    }
    if mine.is_empty() {
        return Check::fail(
            RELEASE,
            format!("{label}: GitHub accepts the App, but it is not installed on the account."),
            "The owner: in the browser, install the App on the repositories warden releases, and \
             on no other (docs/github-app.md).",
        );
    }
    if mine.iter().any(|i| i.app_id != app) {
        return Check::could_not_check(
            RELEASE,
            format!("{label}: {}.", reason(&GithubError::Unreadable.into())),
            TRY_AGAIN,
        );
    }
    if let Some(suspended) = mine.iter().find(|i| i.suspended_at.is_some()) {
        return Check::fail(
            RELEASE,
            format!("{label}: the installation {} is suspended.", suspended.id),
            FIX_SUSPENDED,
        );
    }
    let Ok(needed) = PermissionSet::parse("contents:write") else {
        return Check::could_not_check(
            RELEASE,
            format!("{label}: the App's permissions could not be compared."),
            TRY_AGAIN,
        );
    };
    for installation in &mine {
        let missing = installation.permissions.missing(&needed);
        if !missing.is_empty() {
            return Check::fail(
                RELEASE,
                format!(
                    "{label}: the installation {} lacks {}, which every release step needs.",
                    installation.id,
                    names(&missing)
                ),
                "The owner: in the browser, give the App contents write and metadata read, and \
                 nothing else, then accept that on the installation's page.",
            );
        }
    }
    if let Some(wide) = mine.iter().find(|i| i.repository_selection == "all") {
        return Check::fail(
            RELEASE,
            format!(
                "{label}: the installation {} covers all repositories of the account, new ones \
                 included.",
                wide.id
            ),
            "The owner: in the browser, on the installation's page, choose \"Only select \
             repositories\" and pick those warden releases, and no other (docs/github-app.md).",
        );
    }
    if mine.iter().any(|i| i.repository_selection != "selected") {
        return Check::could_not_check(
            RELEASE,
            format!(
                "{label}: whether the installation is limited to selected repositories: {}.",
                reason(&GithubError::Unreadable.into())
            ),
            "The owner: in the browser, check that the installation's page says \"Only select \
             repositories\" and lists those warden releases, and no other.",
        );
    }
    if more_unread {
        return unread();
    }
    Check::pass(
        RELEASE,
        format!(
            "{label}: GitHub accepts the App, and its installation is active, limited to selected \
             repositories and may write contents."
        ),
    )
}
