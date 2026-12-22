//! `POST /v1/release/manifest`: sign the manifest the agent built and attach it,
//! with its signature, to the draft release.
//!
//! The manifest is checked and the draft is read before the step is claimed, so a
//! refusal for either costs the owner nothing and the agent may try again. Nothing
//! the agent sent, and nothing GitHub said, appears in an error or the audit log:
//! the manifest's rules have fixed messages.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest as _, Sha256};
use warden_broker_proto::AgentName;
use warden_broker_proto::release::{
    ManifestResponse, ReleaseTarget, STEP_NOT_IN_GRANT, SignManifestRequest,
};

use super::{
    BAD_BODY, Progress, Ready, Recorded, StepError, StepFailure, claim, connect, end,
    end_grant_if_done, github_failed, github_failed_after_claim, prepare, record_start, refused,
    supervised,
};
use crate::AppState;
use crate::api::{ApiJson, Failure};
use crate::audit::AuditEvent;
use crate::github_release::{Release, ReleaseClient};
use crate::identity::AuthedAgent;
use crate::policy::ReleaseSigningKey;
use crate::release_signing::{check_manifest, sign_manifest};
use crate::requests::{ActiveRelease, ReleaseStep, RequestError};

/// The tag has no release.
pub(super) const NO_DRAFT: &str = "the tag has no draft release";
/// The release was published already.
pub(super) const PUBLISHED: &str = "the release is already published";

/// `POST /v1/release/manifest`. Runs on its own task, so that a disconnecting
/// agent can neither stop it halfway nor keep it out of the audit log.
pub(in crate::api) async fn manifest(
    State(state): State<AppState>,
    AuthedAgent(agent): AuthedAgent,
    identity: Option<axum::Extension<crate::identity::RuleIdentity>>,
    body: Result<ApiJson<SignManifestRequest>, Failure>,
) -> Result<Json<ManifestResponse>, Failure> {
    let body = body.map(|ApiJson(request)| request);
    let key = identity.map(|axum::Extension(id)| id.0);
    supervised(
        state,
        agent,
        ReleaseStep::Manifest,
        |state, agent, progress| async move {
            sign(&state, &agent, key.as_deref(), body, &progress).await
        },
    )
    .await
}

/// The manifest to attach, checked, and the draft it goes to.
struct Checked {
    name: String,
    bytes: Vec<u8>,
    draft: Release,
}

async fn sign(
    state: &AppState,
    agent: &AgentName,
    authenticated_key: Option<&str>,
    body: Result<SignManifestRequest, Failure>,
    progress: &Progress,
) -> Result<ManifestResponse, StepError> {
    let step = ReleaseStep::Manifest;
    let (target, request) = match body {
        Ok(request) => (
            Ok(ReleaseTarget {
                repository: request.repository.clone(),
                tag: request.tag.clone(),
            }),
            Some(request),
        ),
        Err(failure) => (Err(failure), None),
    };
    let (target, ready) = prepare(state, agent, authenticated_key, target, step, progress).await?;
    let Ready {
        release,
        key,
        app,
        claim_by,
    } = ready;
    let grant = release.grant();
    // `prepare` returned, so the body parsed.
    let request = request.ok_or_else(|| refused(StatusCode::BAD_REQUEST, BAD_BODY))?;

    // The grant covers the step, and the key is the one the owner approved: its
    // manifest spec says what the file is called and which namespace signs it.
    let name = key
        .manifest()
        .ok_or_else(|| refused(StatusCode::CONFLICT, STEP_NOT_IN_GRANT))?
        .file_name(grant.tag.version());
    let bytes = STANDARD
        .decode(request.content_b64.as_bytes())
        .map_err(|_| refused(StatusCode::BAD_REQUEST, BAD_BODY))?;
    check_manifest(&name, grant.tag.version(), &request.name, &bytes)
        .map_err(|e| refused(StatusCode::BAD_REQUEST, e.to_string()))?;

    // Read-only checks, before the step is claimed.
    let github = connect(state, agent, &release, app, step, claim_by).await?;
    let draft = github
        .release_for_tag(&grant.tag)
        .await
        .map_err(|e| github_failed(agent, step, &e))?
        .ok_or_else(|| refused(StatusCode::CONFLICT, NO_DRAFT))?;
    if !draft.draft {
        return Err(refused(StatusCode::CONFLICT, PUBLISHED).into());
    }
    let checked = Checked { name, bytes, draft };
    let github = claim(state, agent, &target, &release, step, github, progress).await?;
    let attached = attach(state, agent, &github, &release, key, checked, progress).await;
    end(state, agent, &release, step, attached, progress).await
}

/// Sign the manifest and attach it with its signature, once the manifest step of
/// `release` is claimed.
async fn attach(
    state: &AppState,
    agent: &AgentName,
    github: &ReleaseClient<'_>,
    release: &ActiveRelease,
    key: ReleaseSigningKey,
    Checked { name, bytes, draft }: Checked,
    progress: &Progress,
) -> Result<ManifestResponse, StepFailure> {
    let step = ReleaseStep::Manifest;
    let grant = release.grant();
    let signature = key
        .manifest()
        .and_then(|spec| sign_manifest(&key, spec.namespace(), &bytes).ok())
        .ok_or(StepFailure::NotSigned)?;
    drop(key);
    let signature_name = format!("{name}.sig");
    let sha256 = hex::encode(Sha256::digest(&bytes));
    record_start(state, agent, release, step, Some(sha256.clone())).await?;
    for old in draft
        .assets
        .iter()
        .filter(|asset| asset.name == name || asset.name == signature_name)
    {
        github
            .delete_asset(old.id)
            .await
            .map_err(|e| github_failed_after_claim(agent, step, &e))?;
    }
    for (file, content) in [
        (&name, bytes.as_slice()),
        (&signature_name, signature.as_bytes()),
    ] {
        github
            .upload_asset(draft.id, file, content)
            .await
            .map_err(|e| github_failed_after_claim(agent, step, &e))?;
    }

    let signature_sha256 = hex::encode(Sha256::digest(signature.as_bytes()));
    // Both are tried: the files are attached whichever of the two fails.
    let kept = state
        .requests
        .record_manifest(release.grant_id(), &sha256, &signature_sha256)
        .await;
    let recorded = state
        .audit
        .append(AuditEvent::ReleaseManifestSigned {
            grant_id: release.grant_id().clone(),
            agent: agent.clone(),
            repository: grant.repository.clone(),
            tag: grant.tag.clone(),
            name: name.clone(),
            sha256: sha256.clone(),
        })
        .await
        .map_err(RequestError::from);
    if recorded.is_ok() {
        progress.recorded(Recorded::Outcome);
    }
    end_grant_if_done(state, release).await;
    if let Err(e) = kept.and(recorded.map(drop)) {
        tracing::error!(grant = %release.grant_id(), error = %e, "could not record a signed release manifest");
        return Err(StepFailure::ManifestUnrecorded);
    }
    tracing::info!(agent = %agent, grant = %release.grant_id(), "release manifest signed");
    Ok(ManifestResponse {
        grant_id: release.grant_id().clone(),
        name,
        signature_name,
        sha256,
    })
}
