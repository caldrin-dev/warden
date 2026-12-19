//! An authenticated read of one enrolled project and repository. Only an
//! operator can add scopes or bind numerical IDs. Never mint a usable grant.
use super::{Failure, intent, limit};
use crate::{
    AppState,
    github_app::{self, MintError},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use warden_broker_proto::{DelegateName, release::RepoName};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    project: String,
    repository: RepoName,
}

impl From<MintError> for Failure {
    fn from(error: MintError) -> Self {
        match error {
            MintError::WrongScope | MintError::NotAccessible => Self::Denied,
            _ => Self::Unavailable,
        }
    }
}

pub(super) async fn discover(
    state: &AppState,
    name: &DelegateName,
    bytes: &[u8],
) -> Result<Value, Failure> {
    let Query {
        project,
        repository,
    } = serde_json::from_slice(bytes).map_err(|_| Failure::Invalid)?;
    if !intent::uuid(&project) || repository.as_str().bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(Failure::Invalid);
    }
    let scope = limit::github_scope(state, name, &project, &repository).await?;
    let app = state.backend.github_app(repository.owner()).await?;
    let now = state.clock.now();
    // Same metadata-only lookup as repository offers. The credential is
    // immediately discarded and only the verified repository ID is compared.
    let repos =
        github_app::resolve(&state.github, &app, std::slice::from_ref(&repository), now).await?;
    if !matches!(repos.as_slice(), [only] if only.id==scope.id) {
        return Err(Failure::Denied);
    }
    let mut catalogue = state
        .github
        .catalogue(&app, repository.owner(), now)
        .await?;
    catalogue.constrain(&scope.rights);
    let identity = app.policy().destination_digest();
    let current = state.backend.github_app(repository.owner()).await?;
    if identity != current.policy().destination_digest()
        || current.permissions() != app.permissions()
        || scope != limit::github_scope(state, name, &project, &repository).await?
    {
        return Err(Failure::Conflict);
    }
    let binding = serde_json::to_vec(&(
        &project,
        &repository,
        scope.id,
        scope.revision,
        identity,
        &catalogue.permissions,
        catalogue.reference_complete,
    ))
    .map_err(|_| Failure::Unavailable)?;
    let revision = hex::encode(Sha256::digest(binding));
    Ok(
        json!({"version":1,"project":project,"repository":repository,"revision":revision,
        "catalogue":catalogue}),
    )
}
