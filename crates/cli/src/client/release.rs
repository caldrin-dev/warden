//! The calls of the release steps: `POST /v1/release/{tag,manifest,publish}`.

use std::time::Duration;

use reqwest::{Method, StatusCode};
use warden_broker_proto::release::{
    ManifestResponse, PublishResponse, ReleaseTag, ReleaseTarget, RepoName, STEP_MAX_SECS,
    SignManifestRequest, TagResponse,
};

use super::{CallError, Client, json_body, json_noting};

impl Client {
    /// Have the broker create the tag under this agent's release grant.
    ///
    /// # Errors
    /// If the server is unreachable or refuses.
    pub(crate) async fn release_tag(
        &self,
        repository: &RepoName,
        tag: &ReleaseTag,
    ) -> Result<TagResponse, CallError> {
        self.release_step("v1/release/tag", &target(repository, tag))
            .await
    }

    /// Have the broker sign a manifest under this agent's release grant.
    ///
    /// # Errors
    /// If the server is unreachable or refuses.
    pub(crate) async fn release_manifest(
        &self,
        request: &SignManifestRequest,
    ) -> Result<ManifestResponse, CallError> {
        self.release_step("v1/release/manifest", request).await
    }

    /// Have the broker publish the draft under this agent's release grant.
    ///
    /// # Errors
    /// If the server is unreachable or refuses.
    pub(crate) async fn release_publish(
        &self,
        repository: &RepoName,
        tag: &ReleaseTag,
    ) -> Result<PublishResponse, CallError> {
        self.release_step("v1/release/publish", &target(repository, tag))
            .await
    }

    async fn release_step<B, R>(&self, path: &str, body: &B) -> Result<R, CallError>
    where
        B: serde::Serialize,
        R: serde::de::DeserializeOwned,
    {
        let url = self.url(path)?;
        let body = Some(json_body(body)?);
        let resp = self
            .call_noting(Method::POST, url, body, STEP_TIMEOUT, CHECK_THE_RELEASE)
            .await?;
        json_noting(resp, StatusCode::OK, CHECK_THE_RELEASE).await
    }
}

/// The longest a release step may take: the broker's own limit, with time for its last
/// writes to the audit log and for the network.
const STEP_TIMEOUT: Duration = Duration::from_secs(STEP_MAX_SECS + 15);

/// What the error of a release step says when the broker may have taken the step and
/// its own word on it is missing.
const CHECK_THE_RELEASE: &str = "; the step may have taken effect: check the release on GitHub, \
                                 and do not repeat the step";

fn target(repository: &RepoName, tag: &ReleaseTag) -> ReleaseTarget {
    ReleaseTarget {
        repository: repository.clone(),
        tag: tag.clone(),
    }
}
