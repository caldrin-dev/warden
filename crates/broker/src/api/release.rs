//! The steps of a release: `POST /v1/release/tag` here, `POST /v1/release/manifest`
//! in [`mod@manifest`] and `POST /v1/release/publish` in [`mod@publish`].
//!
//! Each step runs only under the release grant the agent holds for that release,
//! looked up for every call. The order is the same for every step: find the grant
//! (403), check the step is part of it (409), read the key and the App again and
//! compare them with what the owner approved (409), run the read-only checks, claim
//! the step (409), sign if the step signs, write `release_step_started` and check
//! the grant again, act on GitHub, audit the result, and end the grant if that was
//! its last step. Nothing GitHub said, and nothing about the keys, appears in an error,
//! a log line or the audit log.
//!
//! A step that fails after its claim stays used. The code after the claim returns only a
//! [`StepFailure`], so that no such failure looks like one worth a repeat, and [`end`]
//! records it. A step whose task dies after the claim is recorded by [`supervised()`]. The
//! work before and after the claim is limited in time, so that the answer reaches a client
//! that still waits for it.

mod failure;
mod manifest;
mod publish;
mod supervised;

use self::failure::{StepError, StepFailure, end};
pub(super) use self::manifest::manifest;
pub(super) use self::publish::publish;
use self::supervised::{Progress, Recorded, supervised};
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use tokio::time::Instant;
use warden_broker_proto::AgentName;
use warden_broker_proto::release::{
    NO_ACTIVE_GRANT, NOT_CONFIGURED, ReleaseTarget, STEP_DONE, STEP_NOT_IN_GRANT, STEP_USED,
    TagResponse,
};

use super::{ApiJson, Failure, POLICY_CHANGED};
use crate::AppState;
use crate::audit::AuditEvent;
use crate::github_release::{CreateTag, GithubError, ReleaseClient};
use crate::identity::AuthedAgent;
use crate::policy::{PolicyError, ReleaseAppKey, ReleaseSigningKey};
use crate::release_signing::{sign_tag, tag_object_id, tag_payload};
use crate::requests::{
    ActiveRelease, ReleasePolicy, ReleaseStep, RequestError, RunningRelease, TAG_CLASHES,
};

/// What the agent is told when GitHub failed, or the time for the checks ran out, before
/// the step was claimed. Reading the keys takes from that time too, so this does not blame
/// GitHub alone. Fixed: nothing GitHub said is passed on.
const NOT_CHECKED: &str = "the checks before the step did not finish: GitHub could not be read, or \
                           the time ran out; nothing was used, try again later";
/// Like [`NOT_CHECKED`], for an answer that stays too large however often it is asked for.
const ANSWER_TOO_LARGE: &str = "one of GitHub's answers for the checks before the step is larger \
                                than the broker reads; nothing was used, and calling again gives \
                                the same answer: tell the owner";
/// Another step of the same grant is running. It may be the step asked for, whose
/// caller stopped waiting.
const STEP_RUNNING: &str = "another call for this release is still running, and this one used \
                            nothing; once it has finished, check the release on GitHub before \
                            you call again";
/// The tag already exists, or is not at the commit the owner approved.
const TAG_EXISTS: &str = "the tag already exists";
/// The owner approved a commit on the default branch, and it is no longer there.
const COMMIT_MOVED: &str = "the approved commit is not on the repository's default branch";
/// What the body of a step must be.
const BAD_BODY: &str = "the request body is not valid";

fn refused(status: StatusCode, message: impl Into<String>) -> Failure {
    Failure::Client(status, message.into())
}

/// A grant, the key and the App as they are now, once they agree with what the
/// owner approved. No other step of the grant runs while `release` is held.
struct Ready {
    release: RunningRelease,
    key: ReleaseSigningKey,
    app: ReleaseAppKey,
    /// When the step must have been claimed.
    claim_by: Instant,
}

/// `POST /v1/release/tag`: sign the tag and create it. Runs on its own task, so that
/// a disconnecting agent can neither stop it halfway nor keep it out of the audit
/// log.
pub(super) async fn tag(
    State(state): State<AppState>,
    AuthedAgent(agent): AuthedAgent,
    identity: Option<axum::Extension<crate::identity::RuleIdentity>>,
    body: Result<ApiJson<ReleaseTarget>, Failure>,
) -> Result<Json<TagResponse>, Failure> {
    let body = body.map(|ApiJson(target)| target);
    let key = identity.map(|axum::Extension(id)| id.0);
    supervised(
        state,
        agent,
        ReleaseStep::Tag,
        |state, agent, progress| async move {
            create_tag(&state, &agent, key.as_deref(), body, &progress).await
        },
    )
    .await
}

/// Find the grant `agent` holds for `target` and check that `step` may run under
/// what is configured now. Tells `progress` as soon as a grant is found.
async fn prepare(
    state: &AppState,
    agent: &AgentName,
    authenticated_key: Option<&str>,
    target: Result<ReleaseTarget, Failure>,
    step: ReleaseStep,
    progress: &Progress,
) -> Result<(ReleaseTarget, Ready), Failure> {
    let claim_by = Instant::now() + state.github.step_limits().before_claim;
    // Fixed text, as it goes in the audit log: a parser's message can quote the body.
    let target = target.map_err(|failure| match failure {
        Failure::Client(status, _) => refused(status, BAD_BODY),
        other @ (Failure::Request(_) | Failure::Ended(_)) => other,
    })?;
    // Unreadable state refuses here: `?` on a storage failure, before anything else.
    let release = state
        .requests
        .active_release(agent, &target.repository, &target.tag)
        .await?
        .ok_or_else(|| refused(StatusCode::FORBIDDEN, NO_ACTIVE_GRANT))?;
    progress.found(release.grant_id().clone());
    if !state
        .requests
        .automatic_grant_key_matches(release.grant_id(), agent, authenticated_key)
        .await?
    {
        return Err(refused(StatusCode::FORBIDDEN, NO_ACTIVE_GRANT));
    }
    if !step.covered_by(&release.grant().steps) {
        return Err(refused(StatusCode::CONFLICT, STEP_NOT_IN_GRANT));
    }
    let release = state
        .requests
        .start_step(release)
        .ok_or_else(|| refused(StatusCode::CONFLICT, STEP_RUNNING))?;
    let key = state
        .backend
        .release_signing(&release.grant().repository)
        .await
        .map_err(not_configured)?;
    let app = state
        .backend
        .release_app(&release.grant().repository)
        .await
        .map_err(not_configured)?;
    if ReleasePolicy::new(&key, &app, &release.grant().tag).digest() != release.grant().digest {
        return Err(refused(StatusCode::CONFLICT, POLICY_CHANGED));
    }
    // Said before GitHub is asked anything: a step used is used, whatever GitHub
    // looks like now.
    if state.requests.step_claimed(&release, step).await? {
        return Err(used(state, &release, step).await?);
    }
    let ready = Ready {
        release,
        key,
        app,
        claim_by,
    };
    Ok((target, ready))
}

fn not_configured(e: PolicyError) -> Failure {
    match e {
        PolicyError::NoReleaseKey | PolicyError::NoReleaseApp => {
            refused(StatusCode::BAD_REQUEST, NOT_CONFIGURED)
        }
        other => RequestError::from(other).into(),
    }
}

/// A client for the repository of `release`, whose calls end at `claim_by`.
async fn connect<'a>(
    state: &'a AppState,
    agent: &AgentName,
    release: &ActiveRelease,
    app: ReleaseAppKey,
    step: ReleaseStep,
    claim_by: Instant,
) -> Result<ReleaseClient<'a>, Failure> {
    let repository = &release.grant().repository;
    let connecting = ReleaseClient::connect(&state.github, &app, repository, state.clock.now());
    tokio::time::timeout_at(claim_by, connecting)
        .await
        .unwrap_or(Err(GithubError::Unreachable))
        .map(|github| github.until(claim_by))
        .map_err(|e| github_failed(agent, step, &e))
}

/// Claim `step` of `release`, tell `progress`, and give back `github` with the time the
/// claimed step has.
/// A revocation since the grant was read gives the same refusal as no grant. Nothing is
/// claimed once the time of `github` is over, as the caller may have stopped waiting; any
/// other reason the claim fails is that the step was used.
async fn claim<'a>(
    state: &AppState,
    agent: &AgentName,
    target: &ReleaseTarget,
    release: &ActiveRelease,
    step: ReleaseStep,
    github: ReleaseClient<'a>,
    progress: &Progress,
) -> Result<ReleaseClient<'a>, Failure> {
    github
        .in_time(async {})
        .await
        .map_err(|e| github_failed(agent, step, &e))?;
    if state
        .requests
        .claim_step(release, step, state.clock.now())
        .await?
    {
        progress.claimed(release.clone());
        let deadline = Instant::now() + state.github.step_limits().after_claim;
        return Ok(github.until(deadline));
    }
    let still_active = state
        .requests
        .active_release(agent, &target.repository, &target.tag)
        .await?
        .is_some_and(|active| active.grant_id() == release.grant_id());
    Err(if still_active {
        used(state, release, step).await?
    } else {
        refused(StatusCode::FORBIDDEN, NO_ACTIVE_GRANT)
    })
}

/// Write the entry that `step` of `release` is about to act on GitHub, then check
/// that the grant is still active: nothing signed leaves the broker, and GitHub is
/// not changed, unless both hold. `signed` is what the release key signed for the
/// step, if anything.
async fn record_start(
    state: &AppState,
    agent: &AgentName,
    release: &ActiveRelease,
    step: ReleaseStep,
    signed: Option<String>,
) -> Result<(), StepFailure> {
    let grant = release.grant();
    let not_started = |e: RequestError| {
        tracing::error!(grant = %release.grant_id(), step = step.name(), error = %e, "could not start a claimed release step");
        StepFailure::NotStarted
    };
    state
        .audit
        .append(AuditEvent::ReleaseStepStarted {
            grant_id: release.grant_id().clone(),
            agent: agent.clone(),
            repository: grant.repository.clone(),
            tag: grant.tag.clone(),
            step: step.name().to_owned(),
            signed,
        })
        .await
        .map_err(|e| not_started(e.into()))?;
    // Writing the log can take long, and a revocation does not wait for it.
    let still_active = state
        .requests
        .active_release(agent, &grant.repository, &grant.tag)
        .await
        .map_err(not_started)?
        .is_some_and(|active| active.grant_id() == release.grant_id());
    if still_active {
        Ok(())
    } else {
        Err(StepFailure::GrantEnded)
    }
}

/// End the grant of `release` if every step it covers is used. If this fails the grant
/// simply runs out its window, which gives no step back.
async fn end_grant_if_done(state: &AppState, release: &ActiveRelease) {
    if let Err(e) = state
        .requests
        .end_if_done(release.grant_id(), state.clock.now())
        .await
    {
        tracing::warn!(error = %e, "could not end the release grant");
    }
}

fn github_failed(agent: &AgentName, step: ReleaseStep, e: &GithubError) -> Failure {
    // The error's text is fixed and carries nothing GitHub said.
    tracing::warn!(agent = %agent, step = step.name(), error = %e, "a release call to GitHub failed, or had no time left");
    match e {
        GithubError::TooLarge => refused(StatusCode::CONFLICT, ANSWER_TOO_LARGE),
        _ => refused(StatusCode::SERVICE_UNAVAILABLE, NOT_CHECKED),
    }
}

/// Like [`github_failed`], once the step is claimed: calling again cannot help.
fn github_failed_after_claim(agent: &AgentName, step: ReleaseStep, e: &GithubError) -> StepFailure {
    tracing::warn!(agent = %agent, step = step.name(), error = %e, "a release call to GitHub failed after the step was claimed");
    StepFailure::Github
}

/// Whether `e` is GitHub's refusal to do what was asked, so that nothing was done and the
/// same call can be refused again. A failure of GitHub's own, a limit on calls and a token
/// it does not take are not: they pass, or end with a new token.
fn is_final(e: &GithubError) -> bool {
    match e {
        GithubError::NotFound => true,
        GithubError::Refused(status) => {
            status.is_client_error()
                && !matches!(
                    *status,
                    StatusCode::UNAUTHORIZED | StatusCode::REQUEST_TIMEOUT
                )
        }
        GithubError::Unreachable
        | GithubError::RateLimited
        | GithubError::TooLarge
        | GithubError::Unreadable => false,
    }
}

/// How the tag step of `release` ended when GitHub answered the call for the ref at
/// `object` with `e`. GitHub gives a tag that exists the status of other refusals, so the
/// tag is read again to tell them apart.
async fn ref_not_created(
    state: &AppState,
    agent: &AgentName,
    github: &ReleaseClient<'_>,
    release: &ActiveRelease,
    object: String,
    e: &GithubError,
) -> StepFailure {
    let step = ReleaseStep::Tag;
    let failure = github_failed_after_claim(agent, step, e);
    if !is_final(e) {
        return failure;
    }
    match github.tag_target(&release.grant().tag).await {
        Ok(None) => {
            state.requests.tag_refused(release, object.clone());
            StepFailure::RefRefused { object }
        }
        Ok(Some(_)) => StepFailure::TagAppeared,
        Err(e) => github_failed_after_claim(agent, step, &e),
    }
}

/// Why `step` of `release`, which is claimed, is refused. Only the manifest step
/// leaves something in the database that says it finished; a finished publish ends the
/// grant. A tag that GitHub refused gets the message of the first call again, as the owner
/// can still put it in place.
async fn used(
    state: &AppState,
    release: &ActiveRelease,
    step: ReleaseStep,
) -> Result<Failure, RequestError> {
    if step == ReleaseStep::Tag
        && let Some(object) = state.requests.refused_tag(release)
    {
        return Ok(StepFailure::RefRefused { object }.refusal());
    }
    let is_done =
        step == ReleaseStep::Manifest && state.requests.recorded_manifest(release).await?.is_some();
    Ok(refused(
        StatusCode::CONFLICT,
        if is_done { STEP_DONE } else { STEP_USED },
    ))
}

async fn create_tag(
    state: &AppState,
    agent: &AgentName,
    authenticated_key: Option<&str>,
    body: Result<ReleaseTarget, Failure>,
    progress: &Progress,
) -> Result<TagResponse, StepError> {
    let step = ReleaseStep::Tag;
    let (target, ready) = prepare(state, agent, authenticated_key, body, step, progress).await?;
    let Ready {
        release,
        key,
        app,
        claim_by,
    } = ready;
    let grant = release.grant();
    let tagged_at = jiff::Timestamp::from_second(state.clock.now())
        .map_err(|_| RequestError::Internal("the clock is out of range"))?;

    // Read-only checks, before the step is claimed: a refusal here costs the owner
    // nothing.
    let github = connect(state, agent, &release, app, step, claim_by).await?;
    if github
        .tag_target(&grant.tag)
        .await
        .map_err(|e| github_failed(agent, step, &e))?
        .is_some()
    {
        return Err(refused(StatusCode::CONFLICT, TAG_EXISTS).into());
    }
    if github
        .tag_clashes(&grant.tag)
        .await
        .map_err(|e| github_failed(agent, step, &e))?
    {
        return Err(refused(StatusCode::CONFLICT, TAG_CLASHES).into());
    }
    // An owner who approved a commit off the default branch was warned of just that.
    if !grant.off_default_branch
        && !github
            .on_default_branch(&grant.commit)
            .await
            .map_err(|e| github_failed(agent, step, &e))?
    {
        return Err(refused(StatusCode::CONFLICT, COMMIT_MOVED).into());
    }
    let github = claim(state, agent, &target, &release, step, github, progress).await?;
    let created = create_claimed(state, agent, &github, &release, key, tagged_at, progress).await;
    end(state, agent, &release, step, created, progress).await
}

/// Sign and create the tag of `release`, whose tag step is claimed.
async fn create_claimed(
    state: &AppState,
    agent: &AgentName,
    github: &ReleaseClient<'_>,
    release: &ActiveRelease,
    key: ReleaseSigningKey,
    tagged_at: jiff::Timestamp,
    progress: &Progress,
) -> Result<TagResponse, StepFailure> {
    let step = ReleaseStep::Tag;
    let grant = release.grant();
    let message = format!("{} {}", grant.repository.name(), grant.tag.version());
    let payload = tag_payload(
        &grant.commit,
        &grant.tag,
        key.tagger_name(),
        key.tagger_email(),
        tagged_at.as_second(),
        &message,
    );
    let signature = sign_tag(&key, &payload).map_err(|_| StepFailure::NotSigned)?;
    let expected = tag_object_id(&payload, &signature);
    record_start(state, agent, release, step, Some(expected.clone())).await?;
    let created = github
        .create_tag(&CreateTag {
            tag: grant.tag.clone(),
            message: format!("{message}\n{signature}"),
            object: grant.commit.clone(),
            tagger_name: key.tagger_name().to_owned(),
            tagger_email: key.tagger_email().to_owned(),
            tagged_at,
        })
        .await
        .map_err(|e| github_failed_after_claim(agent, step, &e))?;
    drop(key);
    // The ref is made only for the object that was signed.
    if created != expected {
        return Err(StepFailure::TagDiffers);
    }
    if let Err(e) = github.create_ref(&grant.tag, &created).await {
        return Err(ref_not_created(state, agent, github, release, created, &e).await);
    }

    let is_recorded = state
        .requests
        .release_tag_created(agent, release, created.clone())
        .await;
    if is_recorded {
        progress.recorded(Recorded::Outcome);
    }
    end_grant_if_done(state, release).await;
    if !is_recorded {
        return Err(StepFailure::TagUnrecorded);
    }
    tracing::info!(agent = %agent, grant = %release.grant_id(), "release tag created");
    Ok(TagResponse {
        grant_id: release.grant_id().clone(),
        tag: grant.tag.clone(),
        object: created,
        commit: grant.commit.clone(),
    })
}
