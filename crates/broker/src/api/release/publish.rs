//! `POST /v1/release/publish`: make the draft release public.
//!
//! Every check is read-only and runs before the step is claimed: the release is a
//! draft, the tag is in place on the approved commit and signed by the release key
//! (publishing a draft whose tag is missing would make GitHub create an unsigned
//! one at whatever commit the draft names), and when the grant has a manifest step,
//! the manifest was signed and the draft still holds exactly the two files that step
//! attached. A refusal for any of
//! them costs the owner nothing. Nothing GitHub said appears in an error or the
//! audit log.
//!
//! GitHub has no conditional publish, so a write can land between the checks and
//! the publish. The publish sets the approved tag and commit itself. Afterwards the
//! broker compares the release's tag name, the files it was published with and the
//! tag with what it checked; when they differ it records `release_published_changed`,
//! tells the owner and refuses the call, although the release is published.
//!
//! An error from the publish does not say that GitHub did nothing, so the broker then
//! reads the release again: one that is public takes the same path as any other, and
//! when that cannot be found out it records `release_publish_unconfirmed` and tells
//! the owner.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use warden_broker_proto::release::{PublishResponse, ReleaseTarget};
use warden_broker_proto::{AgentName, Id};

use super::manifest::{NO_DRAFT, PUBLISHED};
use super::{Ready, claim, github_failed, prepare, record_refusal, record_start, refused};
use crate::AppState;
use crate::api::{ApiJson, Failure};
use crate::audit::AuditEvent;
use crate::github_release::{Asset, GithubError, ReleaseClient, ReleaseState};
use crate::identity::AuthedAgent;
use crate::policy::ReleaseSigningKey;
use crate::requests::{ActiveRelease, RecordedManifest, ReleaseStep, RequestError};

/// The tag is missing, is on another commit, or is not the release key's signed
/// annotated tag.
const TAG_NOT_IN_PLACE: &str = "the tag is not in place on the approved commit";
/// The grant has a manifest step and it has not finished.
const MANIFEST_NOT_SIGNED: &str = "the manifest has not been signed";
/// The draft lacks one of the two files the manifest step attached, or one is not
/// the file that was signed.
const FILES_DIFFER: &str = "the draft's files are not the ones signed";
/// GitHub gave no digest for one of the two files, so they cannot be compared.
const NO_DIGESTS: &str = "GitHub did not report the files' digests";
/// The release was published, but not as it was checked.
/// A 409, not a 5xx: the step is done, and calling again cannot help.
const PUBLISHED_CHANGED: &str = "the release was published, but its files or tag changed after \
                                 they were checked; do not call again, tell the owner";
/// The release was published as checked, but its audit entry could not be
/// written. A 409 for the same reason.
const PUBLISHED_UNRECORDED: &str = "the release was published, but the broker could not write that \
                                    to its audit log; do not call again, tell the owner";
/// GitHub gave no usable answer to the publish, and the release could not be read
/// afterwards. A 409 for the same reason.
const PUBLISH_UNCONFIRMED: &str = "the release may have been published: GitHub gave no usable \
                                   answer and the release could not be read again; do not call \
                                   again, tell the owner";
/// GitHub did not publish the release. A 409: the step is used all the same.
const NOT_PUBLISHED: &str = "GitHub did not publish the release: it is still a draft, and the \
                             step is used; ask the owner for a new release grant";

/// What can differ after the publish, as the audit entry and the owner's notice
/// say it.
const TAG_NAME_CHANGED: &str = "its tag name is not the one approved";
const FILES_CHANGED: &str = "its manifest or signature is not the one signed";
const TAG_CHANGED: &str = "its tag is not the one checked";
const TAG_UNREADABLE: &str = "its tag could not be read back";

/// `POST /v1/release/publish`. Runs on its own task, so that a disconnecting agent
/// can neither stop it halfway nor keep it out of the audit log.
pub(in crate::api) async fn publish(
    State(state): State<AppState>,
    AuthedAgent(agent): AuthedAgent,
    identity: Option<axum::Extension<crate::identity::RuleIdentity>>,
    body: Result<ApiJson<ReleaseTarget>, Failure>,
) -> Result<Json<PublishResponse>, Failure> {
    let body = body.map(|ApiJson(target)| target);
    let key = identity.map(|axum::Extension(id)| id.0);
    tokio::spawn(audited(state, agent, key, body))
        .await
        .map_err(|_| Failure::Request(RequestError::Internal("release step task failed")))?
        .map(Json)
}

async fn audited(
    state: AppState,
    agent: AgentName,
    key: Option<String>,
    body: Result<ReleaseTarget, Failure>,
) -> Result<PublishResponse, Failure> {
    let mut grant_id = None;
    let result = run(&state, &agent, key.as_deref(), body, &mut grant_id).await;
    if let Err(failure) = &result {
        record_refusal(&state, &agent, ReleaseStep::Publish, grant_id, failure).await;
    }
    result
}

/// Whether the draft's `assets` hold `name` with the digest `sha256`, once.
fn holds(assets: &[Asset], name: &str, sha256: &str) -> Result<bool, Failure> {
    let mut named = assets.iter().filter(|asset| asset.name == name);
    let (Some(asset), None) = (named.next(), named.next()) else {
        return Ok(false);
    };
    let digest = asset
        .digest
        .as_deref()
        .ok_or_else(|| refused(StatusCode::CONFLICT, NO_DIGESTS))?;
    Ok(digest.strip_prefix("sha256:") == Some(sha256))
}

/// Refuse unless the draft holds the manifest and signature the manifest step
/// recorded, under the names it gave them.
fn check_files(assets: &[Asset], name: &str, recorded: &RecordedManifest) -> Result<(), Failure> {
    let signature_name = format!("{name}.sig");
    // Both are read before either decides, so that a missing digest is told apart
    // from a file that was swapped.
    let manifest = holds(assets, name, &recorded.manifest_sha256);
    let signature = holds(assets, &signature_name, &recorded.signature_sha256);
    match (manifest, signature) {
        (Err(e), _) | (_, Err(e)) => Err(e),
        (Ok(true), Ok(true)) => Ok(()),
        _ => Err(refused(StatusCode::CONFLICT, FILES_DIFFER)),
    }
}

/// Refuse unless the tag is in place: made by the tag step when the grant has one,
/// and an annotated tag on the approved commit that the release key signed. The id
/// of its tag object.
async fn check_tag(
    state: &AppState,
    agent: &AgentName,
    github: &ReleaseClient<'_>,
    release: &ActiveRelease,
    key: &ReleaseSigningKey,
) -> Result<String, Failure> {
    let grant = release.grant();
    if grant.steps.tag
        && !state
            .requests
            .step_claimed(release, ReleaseStep::Tag)
            .await?
    {
        return Err(refused(StatusCode::CONFLICT, TAG_NOT_IN_PLACE));
    }
    let existing = github
        .tag_target(&grant.tag)
        .await
        .map_err(|e| github_failed(agent, ReleaseStep::Publish, &e))?;
    existing
        .filter(|tag| {
            tag.commit.as_ref() == Some(&grant.commit)
                && tag.raw.as_deref().is_some_and(|raw| key.verifies_tag(raw))
        })
        .map(|tag| tag.object_sha)
        .ok_or_else(|| refused(StatusCode::CONFLICT, TAG_NOT_IN_PLACE))
}

/// What the broker checked before the publish, to compare the published release with.
struct Checked<'a> {
    /// The manifest's file name and the digests recorded for it, when the grant has a
    /// manifest step.
    manifest: Option<(&'a str, RecordedManifest)>,
    /// The id of the tag object.
    tag_object: String,
}

/// What differs between the release as published and what was checked before: its
/// tag name, the two files the manifest step attached, as `published` lists them, and
/// the tag object.
async fn changed_since_checked(
    github: &ReleaseClient<'_>,
    release: &ActiveRelease,
    published: &ReleaseState,
    checked: &Checked<'_>,
) -> Option<&'static str> {
    if !published.has_tag_name {
        return Some(TAG_NAME_CHANGED);
    }
    if let Some((name, recorded)) = &checked.manifest
        && published
            .assets
            .as_deref()
            .is_none_or(|assets| check_files(assets, name, recorded).is_err())
    {
        return Some(FILES_CHANGED);
    }
    let tag = &release.grant().tag;
    // Read once more before saying it could not be read: a passing GitHub error
    // should not alarm the owner.
    let read = match github.tag_target(tag).await {
        Err(_) => github.tag_target(tag).await,
        read => read,
    };
    match read {
        Ok(Some(tag)) if tag.object_sha == checked.tag_object => None,
        Ok(_) => Some(TAG_CHANGED),
        Err(_) => Some(TAG_UNREADABLE),
    }
}

/// What became of a publish that GitHub did not confirm.
enum Outcome {
    /// The release is public.
    Published(ReleaseState),
    /// It is still a draft, and stays one.
    Draft,
    /// It could not be read.
    Unknown,
}

/// Read the release with the id `id` until it says what became of its publish, which
/// failed with `error`.
///
/// A refusal in the 4xx range is GitHub's decision, so one read that shows a draft
/// settles it. After any other error GitHub may still be at work: only a draft at the
/// last read, after all the waits, was not published.
async fn settle(
    state: &AppState,
    github: &ReleaseClient<'_>,
    release: &ActiveRelease,
    id: u64,
    error: &GithubError,
) -> Outcome {
    let refused = matches!(error, GithubError::Refused(status) if status.is_client_error());
    let mut outcome = Outcome::Unknown;
    for wait in state.github.reread_waits() {
        tokio::time::sleep(*wait).await;
        outcome = match github.release_state(id, &release.grant().tag).await {
            Ok(found) if !found.draft => return Outcome::Published(found),
            Ok(_) if refused => return Outcome::Draft,
            Ok(_) => Outcome::Draft,
            Err(_) => Outcome::Unknown,
        };
    }
    outcome
}

/// Publish the draft with the id `draft`: the release as it is once public, or why
/// the call is refused.
async fn publish_draft(
    state: &AppState,
    agent: &AgentName,
    github: &ReleaseClient<'_>,
    release: &ActiveRelease,
    draft: u64,
) -> Result<ReleaseState, Failure> {
    let grant = release.grant();
    let error = match github.publish(draft, &grant.tag, &grant.commit).await {
        Ok(published) => return Ok(published),
        Err(error) => error,
    };
    // The error's text is fixed and carries nothing GitHub said.
    tracing::warn!(agent = %agent, grant = %release.grant_id(), error = %error, "GitHub did not confirm a publish; reading the release again");
    match settle(state, github, release, draft, &error).await {
        Outcome::Published(published) => Ok(published),
        Outcome::Draft => Err(refused(StatusCode::CONFLICT, NOT_PUBLISHED)),
        Outcome::Unknown => {
            tracing::error!(agent = %agent, grant = %release.grant_id(), "could not find out whether a release was published");
            state
                .requests
                .release_publish_unconfirmed(agent, release)
                .await;
            Err(refused(StatusCode::CONFLICT, PUBLISH_UNCONFIRMED))
        }
    }
}

async fn run(
    state: &AppState,
    agent: &AgentName,
    authenticated_key: Option<&str>,
    body: Result<ReleaseTarget, Failure>,
    seen: &mut Option<Id>,
) -> Result<PublishResponse, Failure> {
    let step = ReleaseStep::Publish;
    let (target, Ready { release, key, app }) =
        prepare(state, agent, authenticated_key, body, step, seen).await?;
    let grant = release.grant();
    let now = state.clock.now();

    // Read-only checks, before the step is claimed.
    let github = ReleaseClient::connect(&state.github, &app, &grant.repository, now)
        .await
        .map_err(|e| github_failed(agent, step, &e))?;
    drop(app);
    let draft = github
        .release_for_tag(&grant.tag)
        .await
        .map_err(|e| github_failed(agent, step, &e))?
        .ok_or_else(|| refused(StatusCode::CONFLICT, NO_DRAFT))?;
    if !draft.draft {
        return Err(refused(StatusCode::CONFLICT, PUBLISHED));
    }
    // The key checks the tag below and is not needed after that.
    let tag_object = check_tag(state, agent, &github, &release, &key).await?;
    drop(key);
    let manifest = match &grant.steps.manifest {
        Some(name) => {
            let recorded = state
                .requests
                .recorded_manifest(&release)
                .await?
                .ok_or_else(|| refused(StatusCode::CONFLICT, MANIFEST_NOT_SIGNED))?;
            check_files(&draft.assets, name, &recorded)?;
            Some((name.as_str(), recorded))
        }
        None => None,
    };
    let checked = Checked {
        manifest,
        tag_object,
    };
    claim(state, agent, &target, &release, step).await?;
    record_start(state, agent, &release, step, None).await?;
    let published = publish_draft(state, agent, &github, &release, draft.id).await?;
    finish(state, agent, &github, &release, &published, &checked).await
}

/// Record that the release is `published`, end the grant, and compare the release with
/// what was `checked`.
async fn finish(
    state: &AppState,
    agent: &AgentName,
    github: &ReleaseClient<'_>,
    release: &ActiveRelease,
    published: &ReleaseState,
    checked: &Checked<'_>,
) -> Result<PublishResponse, Failure> {
    let grant = release.grant();
    // The release is public whatever happens to this entry: the check below must run
    // and reach the owner even when it cannot be written.
    let recorded_publish = state
        .audit
        .append(AuditEvent::ReleasePublished {
            grant_id: release.grant_id().clone(),
            agent: agent.clone(),
            repository: grant.repository.clone(),
            tag: grant.tag.clone(),
        })
        .await;
    if let Err(e) = &recorded_publish {
        tracing::error!(grant = %release.grant_id(), error = %e, "could not audit a published release");
    }
    // If this fails the grant simply runs out its window, which gives no step back.
    if let Err(e) = state
        .requests
        .end_if_done(release.grant_id(), state.clock.now())
        .await
    {
        tracing::warn!(error = %e, "could not end the release grant");
    }
    if let Some(reason) = changed_since_checked(github, release, published, checked).await {
        tracing::error!(agent = %agent, grant = %release.grant_id(), reason, "a release was published unlike it was checked");
        state
            .requests
            .release_published_changed(agent, release, reason)
            .await;
        return Err(refused(StatusCode::CONFLICT, PUBLISHED_CHANGED));
    }
    if recorded_publish.is_err() {
        return Err(refused(StatusCode::CONFLICT, PUBLISHED_UNRECORDED));
    }
    tracing::info!(agent = %agent, grant = %release.grant_id(), "release published");
    Ok(PublishResponse {
        grant_id: release.grant_id().clone(),
        tag: grant.tag.clone(),
    })
}
