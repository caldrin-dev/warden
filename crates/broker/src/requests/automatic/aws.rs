//! Rules for calls to AWS: they stand only while their target is what it was when they were saved.

use warden_broker_proto::TargetName;
use warden_broker_proto::operation::{Digest, Provider};
use warden_broker_proto::permissions::OperationPermission;

use super::operation::NOT_ALLOWED;
use super::standing::NOT_ENROLLED;
use super::{ENABLED, OperationScope, PAUSED, Rule, RuleTarget, refused};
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
        let target = match self.aws_policy(&wanted.target).await {
            Ok(target) => target,
            Err(PolicyError::NotFound(_)) => return Err(refused(NOT_ENROLLED)),
            Err(e) => return Err(e.into()),
        };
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
