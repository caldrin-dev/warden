//! A scheduled scan can only consume a separately approved read rule.
//! It never enters the pending request or owner notification paths.

use super::RuleTarget;
use crate::requests::{GithubLookup, RequestError, Requests};
use warden_broker_proto::github_token::GithubReadRequest;
use warden_broker_proto::{Access, AgentName, CreateRequest, GithubTokenAccess, Goal, Id, Window};

/// What every scheduled read asks for, so its grant is never longer.
pub(super) const LONGEST_READ: Window = Window::H1;

impl Requests {
    pub(crate) async fn scheduled_read(
        &self,
        agent: &AgentName,
        key: &str,
        read: &GithubReadRequest,
    ) -> Result<bool, RequestError> {
        let permissions = read
            .profile
            .permissions()
            .map_err(|_| RequestError::Internal("invalid read profile"))?;
        let Some(rule) = self
            .scheduled_rule(agent, &read.repository, &permissions)
            .await?
        else {
            return Ok(false);
        };
        let RuleTarget::Github(scope) = &rule.scope.target else {
            return Ok(false);
        };
        if rule.scope.key_fingerprint != key
            || scope.scheduled != Some(read.profile)
            || scope.extras.is_some()
            || scope.permissions != permissions
            || !matches!(scope.repositories.as_slice(),[one] if one.id==read.repository_id.get() && one.name.matches(&read.repository))
        {
            return Ok(false);
        }
        let lookup = self
            .github_lookup(
                agent,
                &read.repository,
                Some(&permissions),
                Some(read.profile),
            )
            .await?;
        if !matches!(lookup, GithubLookup::None) {
            return Ok(matches!(lookup, GithubLookup::One(_)));
        }
        let access = GithubTokenAccess::new(vec![read.repository.clone()], None, None)
            .map_err(|_| RequestError::Internal("invalid read repository"))?;
        let checked = Self::scheduled_check(agent, &access, permissions);
        let request = CreateRequest {
            goal: Goal::try_from(format!(
                "Scheduled GitHub read for repository {} with {}",
                read.repository_id, scope.permissions
            ))
            .map_err(|_| RequestError::Internal("invalid read goal"))?,
            access: Access::GithubToken(access),
            session: None,
            link: None,
            window: LONGEST_READ,
        };
        Ok(self
            .issue_for_rule(agent, key, &request, &checked, rule)
            .await?
            .is_some())
    }

    /// Grant reuse and delivery both require the exact enabled revision.
    pub(crate) async fn scheduled_current(&self, grant: &Id) -> Result<bool, RequestError> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM automatic_decisions d
                        JOIN automatic_rules r ON r.id=d.rule_id AND r.revision=d.revision
                        WHERE d.grant_id=$1 AND d.reused=0 AND r.state='enabled')",
        )
        .bind(grant.as_str())
        .fetch_one(&self.pool)
        .await?)
    }
}
