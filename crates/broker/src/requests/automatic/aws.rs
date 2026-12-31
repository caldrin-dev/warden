//! Rules for calls to AWS: they stand only while their target is what it was when they were saved.

use warden_broker_proto::TargetName;
use warden_broker_proto::operation::Digest;

use super::{ENABLED, Rule, RuleTarget};
use crate::operation::aws::has_call;
use crate::operation::permission::{Action, Permission, Place};
use crate::policy::{AwsTarget, PolicyError};
use crate::requests::{RequestError, Requests};

impl Requests {
    /// Put every enabled rule for calls to `target` that was saved for something else than what it
    /// is now in review. A rule that cannot be read approves nothing, and is left as it is.
    ///
    /// # Errors
    /// Storage failures.
    pub(in crate::requests) async fn review_rules_of_aws_target(
        &self,
        target: &AwsTarget,
    ) -> Result<(), RequestError> {
        let rows = sqlx::query(rules_where!(
            "repository LIKE 'operation:%' AND state = $1 ORDER BY id"
        ))
        .bind(ENABLED)
        .fetch_all(&self.pool)
        .await?;
        for rule in rows.iter().filter_map(|row| Rule::from_row(row).ok()) {
            let is_outdated = matches!(&rule.scope.target, RuleTarget::Operation(saved)
                if saved.target == target.name
                    && matches!(saved.permission.action, Action::Aws(_))
                    && saved.destination.as_str() != target.destination);
            if is_outdated {
                self.mark_rule_for_review(rule.id, rule.generation).await?;
            }
        }
        Ok(())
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
        let target = match self.backend.aws_target(name).await {
            Ok(target) => target,
            // It can be something else by now, or gone.
            Err(PolicyError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let found = has_call(&target, place, call).then_some(target.destination);
        Ok(found.and_then(|found| found.parse().ok()))
    }
}
