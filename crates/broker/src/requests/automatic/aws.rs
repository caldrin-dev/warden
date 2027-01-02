//! Rules for calls to AWS: they stand only while their target is what it was when they were saved.

use warden_broker_proto::aws::ORIGIN;
use warden_broker_proto::operation::{Digest, Provider};
use warden_broker_proto::permissions::OperationPermission;
use warden_broker_proto::{Access, AgentName, TargetName};

use super::operation::{NOT_ALLOWED, launcher_policy};
use super::standing::NOT_ENROLLED;
use super::{ENABLED, OperationScope, PAUSED, Rule, RuleTarget, enrolled_key, refused};
use crate::operation::aws::{asked_at, has_call};
use crate::operation::permission::{Action, Permission, Place};
use crate::policy::{AwsTarget, PolicyError};
use crate::requests::{RequestError, Requests};

/// What `rule` covers, if that is calls to AWS.
fn aws_scope(rule: &Rule) -> Option<&OperationScope> {
    match &rule.scope.target {
        RuleTarget::Operation(saved) => {
            matches!(saved.permission.action, Action::Aws(_)).then_some(saved)
        }
        RuleTarget::Installation { .. }
        | RuleTarget::Github(_)
        | RuleTarget::Exact(_)
        | RuleTarget::Releases(_)
        | RuleTarget::Call(_) => None,
    }
}

impl Requests {
    /// The targets at AWS that `agent` with `key` is enrolled to launch at, by name. Reads no secret
    /// backend.
    ///
    /// # Errors
    /// Storage failures.
    pub(crate) async fn aws_launches(
        &self,
        agent: &AgentName,
        key: &str,
    ) -> Result<Vec<TargetName>, RequestError> {
        let names: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT p.target FROM proxy_launcher_policy p
            JOIN agent_identities a ON a.name=p.agent AND a.key_fingerprint=p.fingerprint
            WHERE a.name=$1 AND a.auth_kind IN ('ssh-key','device') AND a.revoked_at IS NULL
              AND p.fingerprint=$2 AND p.origin=$3 ORDER BY p.target",
        )
        .bind(agent.as_str())
        .bind(key)
        .bind(ORIGIN)
        .fetch_all(&self.pool)
        .await?;
        let names = names.into_iter().map(TargetName::try_from);
        names
            .collect::<Result<_, _>>()
            .map_err(|_| RequestError::Corrupt("a launcher policy names no target".to_owned()))
    }

    /// Put every enabled or paused rule for calls to `target` that was saved for something else than
    /// what it is now in review. A rule that cannot be read approves nothing, and is left as it is.
    ///
    /// # Errors
    /// Storage failures.
    pub(in crate::requests) async fn review_rules_of_aws_target(
        &self,
        target: &AwsTarget,
    ) -> Result<(), RequestError> {
        let rows = sqlx::query(rules_where!(
            "repository LIKE 'operation:%' AND state = ANY($1) ORDER BY id"
        ))
        .bind([ENABLED, PAUSED])
        .fetch_all(&self.pool)
        .await?;
        for rule in rows.iter().filter_map(|row| Rule::from_row(row).ok()) {
            let is_outdated = aws_scope(&rule).is_some_and(|saved| {
                saved.target == target.name && saved.destination.as_str() != target.destination
            });
            if is_outdated {
                self.mark_rule_for_review(rule.id, rule.generation).await?;
            }
        }
        Ok(())
    }

    /// `access` of `agent` with `key`, or with the key it is enrolled with. A permission for calls to
    /// AWS that leaves out their role or their region has them from its target: an agent knows the
    /// target by its name, which need not be listed. Everything else is as it is.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] for an agent that may not launch there, which learns nothing of the
    /// target; failures of the storage or of the secret backend.
    pub(in crate::requests) async fn with_role(
        &self,
        agent: &AgentName,
        key: Option<&str>,
        mut access: Access,
    ) -> Result<Access, RequestError> {
        let Access::Permission(wanted) = &mut access else {
            return Ok(access);
        };
        let Provider::Aws {
            account,
            role,
            region,
        } = &mut wanted.provider
        else {
            return Ok(access);
        };
        let has_role = !(account.is_empty() && role.is_empty());
        if has_role && !region.is_empty() {
            return Ok(access);
        }
        let mut conn = self.pool.acquire().await?;
        let enrolled = match key {
            Some(_) => None,
            None => enrolled_key(&mut conn, agent).await?,
        };
        let key = key.or(enrolled.as_deref());
        let key = key.ok_or(RequestError::AgentRevoked)?;
        let to = (&wanted.project, &wanted.repository, &wanted.target);
        let policy = launcher_policy(&mut conn, agent, key, to).await?;
        // One for a target of another provider can have the same name.
        if policy.is_none_or(|(_, origin)| origin != ORIGIN) {
            return Err(refused(NOT_ENROLLED));
        }
        drop(conn);
        let target = self.aws_policy_of_asked(&wanted.target).await?;
        if !has_role {
            target.role.account().clone_into(account);
            target.role.name().clone_into(role);
        }
        if region.is_empty() {
            let first = target.regions.into_iter().next();
            *region = first.ok_or(RequestError::Internal("an AWS target without a region"))?;
        }
        Ok(access)
    }

    /// The AWS target `name`, for an agent that may launch there.
    async fn aws_policy_of_asked(&self, name: &TargetName) -> Result<AwsTarget, RequestError> {
        match self.aws_policy(name).await {
            Err(PolicyError::NotFound(_)) => Err(refused(NOT_ENROLLED)),
            found => Ok(found?),
        }
    }

    /// The permission that `wanted` asks for ahead, where its calls are, and for AWS the destination
    /// of its target. For AWS the target is read, as it decides what limits the calls. So only for an
    /// agent that may launch there.
    ///
    /// # Errors
    /// [`RequestError::Misnamed`] or [`RequestError::Rejected`] if no call can need it; failures of
    /// the secret backend.
    pub(in crate::requests) async fn asked_ahead(
        &self,
        wanted: &OperationPermission,
    ) -> Result<(Permission, Place, Option<Digest>), RequestError> {
        if !matches!(wanted.provider, Provider::Aws { .. }) {
            let (permission, place) = Permission::asked(wanted).map_err(|why| refused(&why))?;
            return Ok((permission, place, None));
        }
        let target = self.aws_policy_of_asked(&wanted.target).await?;
        let (permission, place) = asked_at(wanted, &target).map_err(RequestError::Misnamed)?;
        let destination = target.destination.parse();
        let destination = destination
            .map_err(|_| RequestError::Internal("an AWS target without a destination"))?;
        Ok((permission, place, Some(destination)))
    }

    /// `rule`, which the owner is about to edit or resume. A paused one for calls to AWS is in review
    /// from now on if its target is not what it was when the rule was saved.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] if there is no such target any more, and failures of the storage or
    /// of the secret backend.
    pub(super) async fn compared_with_aws(&self, rule: Rule) -> Result<Rule, RequestError> {
        let Some(saved) = aws_scope(&rule).filter(|_| rule.state == PAUSED) else {
            return Ok(rule);
        };
        let target = match self.backend.aws_target(&saved.target).await {
            Ok(target) => target,
            Err(PolicyError::NotFound(_)) => return Err(refused(NOT_ALLOWED)),
            Err(e) => return Err(e.into()),
        };
        self.review_rules_of_aws_target(&target).await?;
        self.automatic_rule(&rule.id).await
    }

    /// The destination of the AWS target `name`, if it can have the calls of `permission` in `place`
    /// now.
    ///
    /// # Errors
    /// Failures of the secret backend.
    pub(super) async fn aws_leads_to(
        &self,
        name: &TargetName,
        place: &Place,
        permission: &Permission,
    ) -> Result<Option<Digest>, RequestError> {
        let Action::Aws(call) = &permission.action else {
            return Ok(None);
        };
        let target = match self.aws_policy(name).await {
            Ok(target) => target,
            // It can be something else by now, or gone.
            Err(PolicyError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let found = has_call(&target, place, call).then_some(target.destination);
        Ok(found.and_then(|found| found.parse().ok()))
    }
}
