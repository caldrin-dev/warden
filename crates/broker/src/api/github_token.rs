//! `POST /v1/github-token`.
//!
//! The broker mints a GitHub App installation token for an agent only under one of
//! that agent's own active grants that cover the repository the request names (see
//! `github_pick` for which), which is looked up for every mint, and only for that
//! repository's id. A token holds what the request names or, when it names nothing, all
//! that the grant holds and the App's installation still has. Each token is
//! recorded before it leaves the broker, and each refusal is recorded too. The
//! token, the JWT that asked for it and anything GitHub said never appear in an
//! error, a log line or the audit log.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use secrecy::ExposeSecret as _;
use warden_broker_proto::github_permissions::{Permission, PermissionSet};
use warden_broker_proto::github_token::{
    AMBIGUOUS_GRANT, APP_CHANGED, GithubReadRequest, GithubTokenRequest, GithubTokenResponse,
    HOURLY_LIMIT, INSTALLATION_LOST, NO_ACTIVE_GRANT, OLD_CLIENT, OTHER_GRANT_APPLIES,
    PERMISSIONS_NOT_IN_GRANT, REPOSITORY_UNREACHABLE, UNUSED_GRANT_ENDED,
};
use warden_broker_proto::{AgentName, Id, Window};

use super::{ApiJson, Failure};
use crate::AppState;
use crate::audit::AuditEvent;
use crate::github_app;
use crate::identity::AuthedAgent;
use crate::requests::device_tokens::{Lookup, Refusal, Scope, reusable};
use crate::requests::{ActiveGithubToken, GithubLookup, RequestError};

/// What the agent is told when GitHub gave no token. Fixed: nothing GitHub said, and
/// nothing about why, is passed on.
const GITHUB_UNAVAILABLE: &str = "GitHub could not issue a token; try again later";

/// How the 409 for a grant that ended while the token was being minted begins; the
/// CLI recognises the first words.
const REVOKED_DURING: &str = "grant revoked during the call";
const EXPIRED_DURING: &str = "grant expired during the call";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Direct,
    Reuse,
    Refresh,
}

enum Input {
    Interactive(GithubTokenRequest),
    Scheduled(GithubReadRequest),
}

pub(super) async fn read(
    State(state): State<AppState>,
    AuthedAgent(agent): AuthedAgent,
    identity: Option<axum::Extension<crate::identity::RuleIdentity>>,
    body: Result<ApiJson<GithubReadRequest>, Failure>,
) -> Result<Json<GithubTokenResponse>, Failure> {
    let key = identity.map(|axum::Extension(id)| id.0);
    let body = body
        .map(|ApiJson(value)| Input::Scheduled(value))
        .map_err(|_| refused(StatusCode::BAD_REQUEST, "invalid scheduled read"));
    state
        .requests
        .background()
        .spawn(audited(state, agent, key, Mode::Reuse, body))
        .await
        .map_err(|_| Failure::Request(RequestError::Internal("scheduled read task failed")))?
        .map(Json)
}

/// `POST /v1/github-token`: mint a token for the repository the body names, under
/// the agent's grant that covers it. Runs on its own task, so that a disconnecting
/// agent can neither stop it halfway nor keep it out of the audit log. A body that
/// does not name a repository is a refusal like any other, and recorded.
pub(super) async fn mint(
    State(state): State<AppState>,
    AuthedAgent(agent): AuthedAgent,
    identity: Option<axum::Extension<crate::identity::RuleIdentity>>,
    device: Option<axum::Extension<crate::identity::DeviceLogin>>,
    axum::extract::RawQuery(query): axum::extract::RawQuery,
    body: Result<ApiJson<serde_json::Value>, Failure>,
) -> Result<Json<GithubTokenResponse>, Failure> {
    // Fixed text, as it goes in the audit log: a parser's message can quote the body.
    let body = body.map_err(|failure| match failure {
        Failure::Client(status, _) => refused(status, "the request body is not valid"),
        other @ (Failure::Request(_) | Failure::Ended(_)) => other,
    });
    let body = body.and_then(|ApiJson(value)| {
        // An empty object is what a CLI sent before grants were scoped.
        if value.as_object().is_some_and(serde_json::Map::is_empty) {
            return Err(refused(StatusCode::BAD_REQUEST, OLD_CLIENT));
        }
        serde_json::from_value::<GithubTokenRequest>(value)
            .map_err(|_| refused(StatusCode::BAD_REQUEST, "the request body is not valid"))
    });
    let key = identity.map(|axum::Extension(id)| id.0);
    // An old CLI sends no query, including for --fresh. Preserve its semantics.
    let mode = match (device, query.as_deref()) {
        (Some(_), Some("cache=reuse")) => Mode::Reuse,
        (Some(_), Some("cache=refresh")) => Mode::Refresh,
        _ => Mode::Direct,
    };
    let body = body.map(Input::Interactive);
    state
        .requests
        .background()
        .spawn(audited(state, agent, key, mode, body))
        .await
        .map_err(|_| Failure::Request(RequestError::Internal("minting task failed")))?
        .map(Json)
}

async fn audited(
    state: AppState,
    agent: AgentName,
    key: Option<String>,
    mode: Mode,
    body: Result<Input, Failure>,
) -> Result<GithubTokenResponse, Failure> {
    let mut grant_id = None;
    let result = attempt(&state, &agent, key.as_deref(), mode, body, &mut grant_id).await;
    if let Err(failure) = &result {
        let reason = failure.outcome();
        tracing::info!(agent = %agent, reason = %reason, "GitHub token refused");
        state
            .requests
            .record_github_token_refusal(&agent, grant_id, reason)
            .await;
    }
    result
}

fn refused(status: StatusCode, message: impl Into<String>) -> Failure {
    Failure::Client(status, message.into())
}

/// The end of a refusal of `request` for want of a grant: why there is none, if the
/// agent's last one for it ended because it was unused, and otherwise nothing. It is about
/// the calling agent's own grants only. A scheduled read is never told: asking the owner
/// for a grant would not help it.
async fn because_unused(
    state: &AppState,
    agent: &AgentName,
    request: &GithubTokenRequest,
    is_scheduled: bool,
) -> &'static str {
    let wanted = request.permissions.as_ref();
    if !is_scheduled
        && state
            .requests
            .last_ended_unused(agent, &request.repository, wanted)
            .await
    {
        UNUSED_GRANT_ENDED
    } else {
        ""
    }
}

/// The refusal of `request` because no active grant of `agent` covers its repository.
async fn no_grant(
    state: &AppState,
    agent: &AgentName,
    request: &GithubTokenRequest,
    is_scheduled: bool,
) -> Failure {
    let why = because_unused(state, agent, request, is_scheduled).await;
    refused(StatusCode::FORBIDDEN, format!("{NO_ACTIVE_GRANT}{why}"))
}

/// The grant that `body` may be answered under. A grant that covers all the call names is
/// marked as used, whatever becomes of the call after this.
async fn authorize(
    state: &AppState,
    agent: &AgentName,
    authenticated_key: Option<&str>,
    body: Result<Input, Failure>,
    seen: &mut Option<Id>,
) -> Result<(GithubTokenRequest, ActiveGithubToken), Failure> {
    let (request, scheduled) = match body? {
        Input::Interactive(request) => (request, None),
        Input::Scheduled(read) => {
            let key =
                authenticated_key.ok_or_else(|| refused(StatusCode::FORBIDDEN, NO_ACTIVE_GRANT))?;
            if !state.requests.scheduled_read(agent, key, &read).await? {
                return Err(refused(StatusCode::FORBIDDEN, NO_ACTIVE_GRANT));
            }
            let permissions = read
                .profile
                .permissions()
                .map_err(|_| RequestError::Internal("invalid read profile"))?;
            (
                GithubTokenRequest {
                    repository: read.repository.clone(),
                    permissions: Some(permissions),
                },
                Some(read),
            )
        }
    };
    let wanted = request.permissions.as_ref();
    state.requests.sync_github_file().await?;
    // Unreadable state refuses here: `?` on a storage failure, before GitHub or the
    // key is touched.
    let lookup = state
        .requests
        .github_lookup(
            agent,
            &request.repository,
            wanted,
            scheduled.as_ref().map(|r| r.profile),
        )
        .await?;
    let needs_grant = match &lookup {
        GithubLookup::None => true,
        GithubLookup::One(active) => wanted.is_some_and(|set| !active.permissions.covers_all(set)),
        GithubLookup::Ambiguous(_) => false,
    };
    let lookup = if needs_grant
        && scheduled.is_none()
        && let (Some(key), Some(set)) = (authenticated_key, wanted)
        && state
            .requests
            .installation_mint(agent, key, &request.repository, set)
            .await?
    {
        state
            .requests
            .github_lookup(agent, &request.repository, wanted, None)
            .await?
    } else {
        lookup
    };
    let active = match lookup {
        GithubLookup::None => {
            return Err(no_grant(state, agent, &request, scheduled.is_some()).await);
        }
        GithubLookup::Ambiguous(first) => {
            *seen = Some(first);
            return Err(refused(StatusCode::CONFLICT, AMBIGUOUS_GRANT));
        }
        GithubLookup::One(active) => active,
    };
    *seen = Some(active.grant_id.clone());
    if !state
        .requests
        .automatic_grant_key_matches(&active.grant_id, agent, authenticated_key)
        .await?
    {
        return Err(refused(StatusCode::FORBIDDEN, NO_ACTIVE_GRANT));
    }
    let owner = request.repository.owner();
    if let Some(read) = &scheduled
        && (active.repository.id != read.repository_id.get()
            || !active.repository.name.matches(&read.repository)
            || Some(&active.permissions) != wanted
            || active.grant.repositories.list().len() != 1
            || !state.requests.scheduled_current(&active.grant_id).await?)
    {
        return Err(refused(StatusCode::FORBIDDEN, NO_ACTIVE_GRANT));
    }
    check_grant_scope(&active, owner)?;
    let is_use = wanted.is_none_or(|set| active.permissions.covers_all(set));
    if is_use && !state.requests.mark_used(&active).await? {
        return Err(no_grant(state, agent, &request, scheduled.is_some()).await);
    }
    Ok((request, active))
}

async fn attempt(
    state: &AppState,
    agent: &AgentName,
    authenticated_key: Option<&str>,
    mode: Mode,
    body: Result<Input, Failure>,
    seen: &mut Option<Id>,
) -> Result<GithubTokenResponse, Failure> {
    let (request, active) = authorize(state, agent, authenticated_key, body, seen).await?;
    let wanted = request.permissions.as_ref();
    precheck(state, agent, mode, &request).await?;
    let permissions = match narrowed(wanted, active.permissions.clone()) {
        Ok(permissions) => permissions,
        Err(missing) => {
            let is_scheduled = active.grant.scheduled.is_some();
            let why = because_unused(state, agent, &request, is_scheduled).await;
            return Err(refused(
                StatusCode::FORBIDDEN,
                format!("{PERMISSIONS_NOT_IN_GRANT}{missing}{why}"),
            ));
        }
    };
    let call = Call {
        state,
        agent,
        key: authenticated_key,
        request: &request,
        active: &active,
        permissions: &permissions,
    };
    let (minted, reused) = if mode == Mode::Direct {
        (call.deliverable(None).await?, false)
    } else {
        let scope = Scope {
            agent: agent.clone(),
            identity: authenticated_key
                .ok_or_else(|| refused(StatusCode::FORBIDDEN, NO_ACTIVE_GRANT))?
                .to_owned(),
            grant: active.grant_id.clone(),
            destination: active.grant.digest.clone(),
            repository: active.repository.clone(),
            permissions: permissions.clone(),
            names_nothing: wanted.is_none(),
        };
        let cache = &state.requests.device_tokens;
        let refresh = mode == Mode::Refresh;
        match cache.lookup(scope, state.clock.as_ref(), refresh).await {
            Lookup::Hit(token) => (call.deliverable(Some(token)).await?, true),
            Lookup::Miss(reservation) => {
                let result = call.deliverable(None).await;
                let outcome = match &result {
                    Ok(token) => Ok(token.clone()),
                    // As the agent is told it: a cause that is not described to this
                    // call is not described to those waiting either.
                    Err(failure) => Err(Refusal {
                        status: failure.status(),
                        message: failure.outcome(),
                    }),
                };
                cache.settle(*reservation, outcome).await;
                (result?, false)
            }
            Lookup::Refused(Refusal { status, message }) => return Err(refused(status, message)),
            Lookup::Busy => {
                return Err(refused(StatusCode::SERVICE_UNAVAILABLE, "token cache busy"));
            }
        }
    };
    // What was asked for and GitHub did not give, usually because the installation no longer
    // holds it.
    let lost = permissions.missing_from(&minted.granted);
    let ActiveGithubToken {
        grant_id,
        repository,
        ..
    } = active;
    if reused {
        tracing::info!(agent = %agent, grant = %grant_id, "GitHub token reused");
    } else {
        tracing::info!(agent = %agent, grant = %grant_id, "GitHub token minted");
    }
    Ok(GithubTokenResponse {
        token: minted.token.token.expose_secret().to_owned(),
        expires_at: minted.token.expires_at,
        grant_id,
        repository: repository.name,
        repository_id: repository.id,
        permissions: Some(minted.granted.clone().into()),
        lost: lost.iter().map(ToString::to_string).collect(),
    })
}

/// One authorized call, and what a token for it must be.
struct Call<'a> {
    state: &'a AppState,
    agent: &'a AgentName,
    key: Option<&'a str>,
    request: &'a GithubTokenRequest,
    active: &'a ActiveGithubToken,
    permissions: &'a PermissionSet,
}

impl Call<'_> {
    /// `held`, or else a new token, once it may be given to the agent.
    async fn deliverable(
        &self,
        held: Option<Arc<github_app::Minted>>,
    ) -> Result<Arc<github_app::Minted>, Failure> {
        let Self {
            state,
            agent,
            permissions,
            ..
        } = *self;
        let owner = self.request.repository.owner();
        let grant_id = &self.active.grant_id;
        let grant = &self.active.grant;
        let repository_id = self.active.repository.id;
        let reused = held.is_some();
        let minted = if let Some(token) = held {
            token
        } else {
            // Charged before the App's key is read, after ruling out a device cache hit.
            take_mint(state, agent).await?;
            if grant.scheduled.is_some() {
                check_read_policy(state, owner, permissions).await?;
            }
            let key = checked_app(state, owner, &grant.digest).await?;
            let names_nothing = self.request.permissions.is_none();
            Arc::new(
                mint_and_record(state, agent, self.active, &key, permissions, names_nothing)
                    .await?,
            )
        };

        // Reuse only audited tokens. Both paths must pass the same delivery checks.
        checked_app(state, owner, &grant.digest).await?;
        state.requests.sync_github_file().await?;
        if !state
            .requests
            .automatic_grant_key_matches(grant_id, agent, self.key)
            .await?
        {
            return Err(ended(state, agent, grant_id, REVOKED_DURING).await);
        }
        if grant.scheduled.is_some() {
            check_read_policy(state, owner, permissions).await?;
            if minted.granted != *permissions || !state.requests.scheduled_current(grant_id).await?
            {
                return Err(refused(StatusCode::FORBIDDEN, NO_ACTIVE_GRANT));
            }
        }
        still_the_grant(
            state,
            agent,
            self.request,
            grant_id,
            repository_id,
            grant.scheduled,
        )
        .await?;
        let now = state.clock.now();
        if minted.token.expires_at <= now || (reused && !reusable(&minted, now)) {
            return Err(refused(StatusCode::SERVICE_UNAVAILABLE, GITHUB_UNAVAILABLE));
        }
        Ok(minted)
    }
}

/// Count a call of `agent` that can read the App's item before its mint is taken, or
/// refuse it: one the device cache may answer, as the policy is read at each use, and one
/// that names no permissions. The item is read for the latter here, only to see that it can
/// be: `git` and `gh` make these calls by themselves, and while 1Password is down they must
/// not use up the hour's mints. Any other call reads nothing before its mint is taken.
async fn precheck(
    state: &AppState,
    agent: &AgentName,
    mode: Mode,
    request: &GithubTokenRequest,
) -> Result<(), Failure> {
    let is_plain = request.permissions.is_none();
    if mode != Mode::Direct || is_plain {
        state.requests.take_token_call(agent)?;
    }
    if is_plain {
        state
            .backend
            .github_permissions(Some(request.repository.owner()))
            .await
            .map_err(RequestError::from)?;
    }
    Ok(())
}

/// Take one of `agent`'s mints for this hour, or refuse.
async fn take_mint(state: &AppState, agent: &AgentName) -> Result<(), Failure> {
    if state.requests.take_mint(agent).await? {
        Ok(())
    } else {
        Err(refused(StatusCode::TOO_MANY_REQUESTS, HOURLY_LIMIT))
    }
}

async fn check_read_policy(
    state: &AppState,
    owner: &str,
    permissions: &PermissionSet,
) -> Result<(), Failure> {
    let policy = state
        .backend
        .github_permissions(Some(owner))
        .await
        .map_err(RequestError::from)?;
    if policy.permits_all(permissions) {
        Ok(())
    } else {
        Err(refused(StatusCode::FORBIDDEN, NO_ACTIVE_GRANT))
    }
}

/// A token with `permissions` for a call under `active`, or, when the call
/// `names_nothing`, with those of them that the App's installation still holds. The audit
/// entry says what GitHub granted.
async fn mint_and_record(
    state: &AppState,
    agent: &AgentName,
    active: &ActiveGithubToken,
    key: &crate::policy::GithubAppKey,
    permissions: &PermissionSet,
    names_nothing: bool,
) -> Result<github_app::Minted, Failure> {
    let repository = &active.repository;
    // Removing a name is always a reduction. Requesting a different level
    // also requires evidence GitHub accepts that level for this name.
    if permissions
        .iter()
        .any(|p| !active.permissions.iter().any(|held| held == p))
    {
        let inventory = state
            .github
            .catalogue(key, repository.name.owner(), state.clock.now())
            .await
            .map_err(|_| RequestError::GithubUnavailable)?;
        if !inventory
            .missing(permissions)
            .map_err(|_| RequestError::GithubUnavailable)?
            .is_empty()
        {
            return Err(refused(
                StatusCode::FORBIDDEN,
                "GitHub does not offer the requested permission level",
            ));
        }
    }
    let mint = async |permissions: &PermissionSet| {
        github_app::mint(
            &state.github,
            key,
            repository.id,
            repository.name.owner(),
            permissions,
            state.clock.now(),
        )
        .await
    };
    let minted = match mint(permissions).await {
        Ok(minted) => minted,
        // GitHub answers the same for a repository out of reach and for a permission
        // the installation no longer holds.
        Err(error @ github_app::MintError::NotAccessible) => {
            let failure = mint_refusal(agent, &error);
            let Some(lost) = lost_permissions(state, agent, key, permissions).await else {
                return Err(failure);
            };
            // Without the retry, taking one extra from the App would stop every plain
            // `git push` until the grant ends.
            if !names_nothing || lost.left.is_only_metadata() {
                return Err(lost.refusal());
            }
            mint(&lost.left)
                .await
                .map_err(|error| mint_refusal(agent, &error))?
        }
        Err(error) => return Err(mint_refusal(agent, &error)),
    };

    let event = AuditEvent::GithubTokenMinted {
        grant_id: active.grant_id.clone(),
        agent: agent.clone(),
        installation_id: key.installation_id(),
        permissions: minted.granted.iter().map(|p| p.to_string()).collect(),
        expires_at: minted.token.expires_at,
        repository: Some(repository.name.clone()),
        repository_id: Some(repository.id),
    };
    state
        .audit
        .append(event)
        .await
        .map_err(RequestError::from)?;
    Ok(minted)
}

fn check_grant_scope(active: &ActiveGithubToken, owner: &str) -> Result<(), Failure> {
    if !(Window::MIN.secs()..=Window::MAX.secs()).contains(&active.window_secs)
        || !active.window_secs.is_multiple_of(60)
    {
        return Err(refused(
            StatusCode::FORBIDDEN,
            "invalid stored grant duration",
        ));
    }
    if !active.repository.name.owner().eq_ignore_ascii_case(owner) {
        return Err(refused(StatusCode::CONFLICT, APP_CHANGED));
    }
    Ok(())
}

async fn checked_app(
    state: &AppState,
    owner: &str,
    digest: &str,
) -> Result<crate::policy::GithubAppKey, Failure> {
    let app = state
        .backend
        .github_app(owner)
        .await
        .map_err(RequestError::from)?;
    if app.policy().destination_digest() != digest {
        return Err(refused(StatusCode::CONFLICT, APP_CHANGED));
    }
    Ok(app)
}

fn mint_refusal(agent: &AgentName, error: &github_app::MintError) -> Failure {
    tracing::warn!(agent = %agent, %error, "minting a GitHub token failed");
    match error {
        github_app::MintError::NotAccessible | github_app::MintError::WrongScope => {
            refused(StatusCode::CONFLICT, REPOSITORY_UNREACHABLE)
        }
        github_app::MintError::Key
        | github_app::MintError::Unreachable
        | github_app::MintError::Refused(_)
        | github_app::MintError::Malformed
        | github_app::MintError::TooLarge
        | github_app::MintError::Compressed => {
            refused(StatusCode::SERVICE_UNAVAILABLE, GITHUB_UNAVAILABLE)
        }
    }
}

/// How what a grant holds differs from what the App's installation holds now.
struct Lost {
    /// What the installation lacks, at the level approved.
    missing: Vec<Permission>,
    /// What it still holds of the grant's permissions, never more than those.
    left: PermissionSet,
}

impl Lost {
    /// The refusal naming what is missing. The names are the grant's, never GitHub's.
    fn refusal(&self) -> Failure {
        let missing: Vec<String> = self.missing.iter().map(ToString::to_string).collect();
        refused(
            StatusCode::CONFLICT,
            format!("{INSTALLATION_LOST}{}", missing.join(",")),
        )
    }
}

/// What of `permissions` the App's installation no longer holds, or `None` when it holds
/// them all or cannot be read.
async fn lost_permissions(
    state: &AppState,
    agent: &AgentName,
    key: &crate::policy::GithubAppKey,
    permissions: &PermissionSet,
) -> Option<Lost> {
    let read = github_app::installation_permissions(&state.github, key, state.clock.now()).await;
    let held = match read {
        Ok(held) => held,
        Err(error) => {
            tracing::warn!(agent = %agent, %error, "the App's installation could not be read after a refused mint");
            return None;
        }
    };
    let missing = held.missing(permissions);
    (!missing.is_empty()).then(|| Lost {
        missing,
        left: held.held_of(permissions),
    })
}

/// The check after GitHub answered and the mint was logged: the same pick for the same
/// `request` must find `grant_id`, still active, for `repository_id`. The call to
/// GitHub and the log both take time, and a revocation does not wait for them.
async fn still_the_grant(
    state: &AppState,
    agent: &AgentName,
    request: &GithubTokenRequest,
    grant_id: &Id,
    repository_id: u64,
    scheduled: Option<warden_broker_proto::github_token::ReadProfile>,
) -> Result<(), Failure> {
    // A grant that has ended meanwhile, or been replaced, gets nothing. Only storage
    // is read: the set to mint with was settled before GitHub was asked.
    let still_active = state
        .requests
        .github_lookup(
            agent,
            &request.repository,
            request.permissions.as_ref(),
            scheduled,
        )
        .await?;
    match &still_active {
        GithubLookup::One(active)
            if active.grant_id == *grant_id && active.repository.id == repository_id =>
        {
            Ok(())
        }
        GithubLookup::Ambiguous(_) => Err(refused(StatusCode::CONFLICT, AMBIGUOUS_GRANT)),
        GithubLookup::One(other) if other.grant_id != *grant_id => {
            Err(ended(state, agent, grant_id, OTHER_GRANT_APPLIES).await)
        }
        GithubLookup::One(_) | GithubLookup::None => {
            Err(ended(state, agent, grant_id, REVOKED_DURING).await)
        }
    }
}

/// The permissions of `mint` that `wanted` names, or what to call the first it lacks.
/// Missing names that were never approved are untrusted input. Keep them out
/// of both the response and audit log. A higher rank on an approved name
/// can be identified without echoing untrusted text.
fn narrowed(wanted: Option<&PermissionSet>, mint: PermissionSet) -> Result<PermissionSet, String> {
    let Some(wanted) = wanted else {
        return Ok(mint);
    };
    match wanted.missing_from(&mint).first() {
        Some(missing) => {
            if mint.iter().any(|held| held.name() == missing.name()) {
                Err(missing.to_string())
            } else {
                Err("unapproved name".to_owned())
            }
        }
        None => Ok(wanted.clone()),
    }
}

/// The failure for grant `grant_id`, which the check after the mint no longer
/// finds: a 409 that says it expired or was revoked if it did, and otherwise
/// `live`, which says why a grant still live was not the one found. Anything unclear
/// is called revoked: the refusal is the same. A failed lookup is the failure instead.
async fn ended(state: &AppState, agent: &AgentName, grant_id: &Id, live: &'static str) -> Failure {
    let reason = match state.requests.agent_grant(agent, grant_id).await {
        Ok((_, true)) | Err(RequestError::NotFound) => REVOKED_DURING,
        Ok((view, false)) if state.clock.now() >= view.not_after => EXPIRED_DURING,
        Ok((_, false)) => live,
        Err(e) => return e.into(),
    };
    refused(StatusCode::CONFLICT, reason)
}
