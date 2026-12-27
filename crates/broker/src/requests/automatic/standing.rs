//! What the saved rules answer an agent that asks ahead of a request, found by the functions
//! that find a rule for a real one. Nothing here charges a rule or stops one. The secret
//! backend is not read, so a destination that changed since the rule was saved is found out
//! by the real request, which then asks the owner.

use serde::Deserialize as _;
use warden_broker_proto::permissions::{Answer, OperationPermission};
use warden_broker_proto::{Access, AgentName, Window};

use super::operation::{CallType, OperationScope, launcher_policy};
use super::{RuleScope, RuleTarget, refused};
use crate::operation::permission::{Action, Permission};
use crate::requests::create::OVER_PROVIDER_LIMIT;
use crate::requests::{DailyUse, RequestError, Requests};

/// Why no call can be made, whoever approves. It does not say which part is not enrolled.
const NOT_ENROLLED: &str = "this agent is not enrolled for launches of this project and \
                            repository on this target";

/// Why no call can need the permission.
const UNKNOWN_ACTION: &str = "warden does not know this action";

impl RuleScope {
    /// The answer of a rule that approves, if it does not end before `end`. Each grant that it
    /// gives can be shorter: the next request is approved in the same way.
    fn answer_until(&self, end: i64) -> Option<Answer> {
        let until = self.expires_at;
        until
            .is_none_or(|until| until >= end)
            .then_some(Answer::Allowed { until })
    }
}

impl Requests {
    /// The answer of the rule for exactly `access`, if `agent` with `key` has one that lasts
    /// until `end`. A rule for a GitHub installation is not among them: only GitHub can tell
    /// whether it covers a repository.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] if the provider allows no grant as long as `window`;
    /// storage failures, and a rule that cannot be read.
    pub(in crate::requests) async fn rule_ahead(
        &self,
        agent: &AgentName,
        key: &str,
        access: &Access,
        window: Window,
        end: i64,
    ) -> Result<Option<Answer>, RequestError> {
        let Some(rule) = self.usable_rule(agent, key, access).await? else {
            return Ok(None);
        };
        if let RuleTarget::Exact(scope) = &rule.scope.target
            && scope.provider_limit.is_some_and(|limit| window > limit)
        {
            return Err(refused(OVER_PROVIDER_LIMIT));
        }
        Ok(rule.scope.answer_until(end))
    }

    /// What calls of `agent` with `key` that need `wanted` come to until `end`: only a rule
    /// approves them without the owner.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] if no such call can be made;
    /// [`RequestError::Limited`] if its rules were used as often as they can be today;
    /// storage failures, and a rule that cannot be read.
    pub(in crate::requests) async fn calls_ahead(
        &self,
        agent: &AgentName,
        key: &str,
        wanted: &OperationPermission,
        end: i64,
    ) -> Result<Answer, RequestError> {
        let action = Action::deserialize(&wanted.action).map_err(|_| refused(UNKNOWN_ACTION))?;
        let place = action.place(&wanted.provider);
        let permission = Permission {
            action,
            resource: wanted.resource.clone(),
        };
        let call = CallType {
            target: &wanted.target,
            project: &wanted.project,
            repository: &wanted.repository,
            place: &place,
            permission: &permission,
            logs: wanted.logs,
        };
        let mut conn = self.pool.acquire().await?;
        let place = (&wanted.project, &wanted.repository, &wanted.target);
        let (policy_revision, origin) = launcher_policy(&mut conn, agent, key, place)
            .await?
            .ok_or_else(|| refused(NOT_ENROLLED))?;
        drop(conn);
        let kind = DailyUse::LaunchCall {
            target: wanted.target.clone(),
        };
        let mut is_used_up = false;
        for call in call.with_rules() {
            let Some(rule) = self.rule_for_call(agent, key, call).await? else {
                continue;
            };
            let RuleTarget::Operation(saved) = &rule.scope.target else {
                continue;
            };
            let current = OperationScope {
                policy_revision,
                origin: origin.clone(),
                logs: wanted.logs,
                ..OperationScope::clone(saved)
            };
            let Some(answer) = rule.scope.answer_until(end) else {
                continue;
            };
            if !saved.covers(current) {
                continue;
            }
            if self.has_daily_use(&rule.id, &kind).await? {
                return Ok(answer);
            }
            is_used_up = true;
        }
        if is_used_up {
            return Err(self.launch_calls_used_up());
        }
        Ok(Answer::NeedsApproval)
    }
}
