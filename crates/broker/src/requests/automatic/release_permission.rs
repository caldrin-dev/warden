//! A permission for the next releases of a repository that an agent asks for before there is a tag
//! or a commit. Approving the request saves the rule for them, and gives no grant.

use warden_broker_proto::permissions::Answer;
use warden_broker_proto::release::{ReleaseCount, RepoName};
use warden_broker_proto::{AgentName, Window};

use super::permission::ALREADY_ALLOWED;
use super::releases::slot_of;
use super::{
    ENABLED, NEEDS_REVIEW, PAUSED, ReleasesScope, Rule, enrolled_key, is_plain_token, refused,
};
use crate::requests::ahead::must_last_until;
use crate::requests::release::NOT_INSTALLED;
use crate::requests::{ReleaseSettings, RequestError, Requests, sha256_hex};

/// What approving a permission for the next releases of a repository saves.
#[derive(Debug, Clone)]
pub struct ReleasePermissionTerms {
    /// The identity of the agent that the rule works for, as [`enrolled_key`] gives it.
    pub(super) agent_key: String,
    /// With the number that the agent asked for.
    pub(crate) scope: ReleasesScope,
    /// What the scope has only as a digest, for the owner to see.
    pub(crate) settings: ReleaseSettings,
    /// The rule for the same repository, whatever its state, that the new version replaces.
    pub(crate) replaces: Option<Rule>,
    digest: String,
}

impl ReleasePermissionTerms {
    pub(crate) fn new(
        agent_key: String,
        scope: ReleasesScope,
        settings: ReleaseSettings,
        replaces: Option<Rule>,
    ) -> Result<Self, RequestError> {
        let earlier = replaces.as_ref().map(|rule| {
            let end = rule.scope.expires_at;
            let given = rule.releases_given;
            (
                &rule.id,
                rule.generation,
                rule.revision,
                &rule.state,
                end,
                given,
            )
        });
        let digest = sha256_hex(&serde_json::to_string(&(&agent_key, &scope, earlier))?);
        Ok(Self {
            agent_key,
            scope,
            settings,
            replaces,
            digest,
        })
    }

    /// Of everything that the owner is shown, for the passkey to commit to.
    pub(crate) fn digest(&self) -> &str {
        &self.digest
    }

    /// As [`RuleScope::uses_plain_token`](super::RuleScope::uses_plain_token), for the rule that
    /// approving saves.
    pub(crate) fn uses_plain_token(&self) -> bool {
        is_plain_token(&self.agent_key)
    }
}

/// The slot of a pending request of `agent` for the next releases of `repository`.
pub(in crate::requests) fn release_permission_slot(
    agent: &AgentName,
    repository: &RepoName,
) -> String {
    let repository = repository.as_str().to_ascii_lowercase();
    format!("{agent}|permission|releases|{repository}")
}

impl Requests {
    /// Check that the owner can be asked for the next `count` releases of `repository` for
    /// `window`.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] if a rule of `agent` allows them already for that time, if
    /// releases of `repository` are not configured or if the App is not installed on it;
    /// [`RequestError::ReleaseUnavailable`] if GitHub cannot say; failures of the storage or of
    /// the secret backend.
    pub(in crate::requests) async fn check_release_permission(
        &self,
        agent: &AgentName,
        repository: &RepoName,
        count: ReleaseCount,
        window: Window,
    ) -> Result<(), RequestError> {
        let key = enrolled_key(&mut *self.pool.acquire().await?, agent)
            .await?
            .ok_or(RequestError::AgentRevoked)?;
        let secs = u32::try_from(window.secs())
            .map_err(|_| RequestError::Internal("window length out of range"))?;
        let end = must_last_until(self.clock.now(), secs);
        let answer = self.release_permission_ahead(agent, &key, repository, count, end);
        if matches!(answer.await?, Answer::Allowed { .. }) {
            return Err(refused(ALREADY_ALLOWED));
        }
        let (_, app) = self.release_keys(repository).await?;
        let client = self.release_client(&app, repository, NOT_INSTALLED);
        client.await.map(drop)
    }

    /// What approving the next `count` releases of `repository` for `agent` saves now.
    ///
    /// # Errors
    /// [`RequestError::AgentRevoked`]; [`RequestError::Rejected`] if releases of `repository` are
    /// not configured; failures of the storage or of the secret backend, and a rule that cannot be
    /// read.
    pub(in crate::requests) async fn release_permission_terms(
        &self,
        agent: &AgentName,
        repository: &RepoName,
        count: ReleaseCount,
    ) -> Result<ReleasePermissionTerms, RequestError> {
        let agent_key = enrolled_key(&mut *self.pool.acquire().await?, agent)
            .await?
            .ok_or(RequestError::AgentRevoked)?;
        let (key, app) = self.release_keys(repository).await?;
        let states = [ENABLED, NEEDS_REVIEW, PAUSED];
        let replaces = self
            .rule_in_state(agent, slot_of(repository), &states)
            .await?;
        ReleasePermissionTerms::new(
            agent_key,
            ReleasesScope::new(&key, &app, count),
            ReleaseSettings::of(&key, &app),
            replaces,
        )
    }

    /// Whether the rule of `agent` with `key` for releases of `repository` allows `count` more of
    /// them until `end`.
    ///
    /// # Errors
    /// Storage failures, and a rule or a count that cannot be read.
    pub(in crate::requests) async fn release_permission_ahead(
        &self,
        agent: &AgentName,
        key: &str,
        repository: &RepoName,
        count: ReleaseCount,
        end: i64,
    ) -> Result<Answer, RequestError> {
        let rule = self.releases_rule(agent, key, repository).await?;
        let allowed = rule
            .filter(|rule| rule.releases_left().is_some_and(|left| left >= count.get()))
            .and_then(|rule| rule.scope.answer_until(end));
        Ok(allowed.unwrap_or(Answer::NeedsApproval))
    }
}
