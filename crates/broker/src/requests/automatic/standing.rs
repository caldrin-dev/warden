//! What the saved rules answer an agent that asks ahead of a request, found by the functions
//! that find a rule for a real one. Nothing here charges a rule or stops one. The secret
//! backend is read only for calls to AWS, whose target decides what limits them. Else a
//! destination that changed since the rule was saved is found out by the real request, which
//! then asks the owner.

use warden_broker_proto::aws::ORIGIN;
use warden_broker_proto::commit_signing::DAILY_LIMIT;
use warden_broker_proto::operation::Provider;
use warden_broker_proto::permissions::{Answer, OperationPermission};
use warden_broker_proto::{Access, AgentName, GrantAccess, GrantView};

use super::issue::{Live, live_beside};
use super::operation::{CallType, OperationScope, Uses, launcher_policy};
use super::{RuleScope, RuleTarget, refused};
use crate::requests::{RequestError, Requests};

/// Why no call can be made, whoever approves. It does not say which part is not enrolled.
pub(super) const NOT_ENROLLED: &str = "this agent is not enrolled for launches of this project and \
                            repository on this target";

impl RuleScope {
    /// The answer of a rule that approves, if it does not end before `end`. Each grant that it
    /// gives can be shorter: the next request is approved in the same way.
    pub(super) fn answer_until(&self, end: i64) -> Option<Answer> {
        let until = self.expires_at;
        until
            .is_none_or(|until| until >= end)
            .then_some(Answer::Allowed { until })
    }
}

impl Requests {
    /// The answer of the rule for exactly `access`, if `agent` with `key` has one that lasts
    /// until `end`. A live grant can stand in its way as it does for a real request. A rule
    /// for a GitHub installation is not among them: only GitHub can tell whether it covers a
    /// repository.
    ///
    /// # Errors
    /// Storage failures, and a rule or a live grant that cannot be read.
    pub(in crate::requests) async fn rule_ahead(
        &self,
        agent: &AgentName,
        key: &str,
        access: &Access,
        end: i64,
    ) -> Result<Option<Answer>, RequestError> {
        let Some(rule) = self.usable_rule(agent, key, access).await? else {
            return Ok(None);
        };
        let mut conn = self.pool.acquire().await?;
        let live = live_beside(&mut conn, &rule.scope, false, self.clock.now()).await?;
        drop(conn);
        match live {
            Live::NeedsReview => return Ok(None),
            Live::Equivalent(grant) => {
                if let Some(answer) = self.nothing_left(agent, &grant).await? {
                    return Ok(Some(answer));
                }
            }
            Live::Vacant => {}
        }
        Ok(rule.scope.answer_until(end))
    }

    /// The answer when `grant` of `agent`, which its rule would hand out again, is of no use
    /// now.
    async fn nothing_left(
        &self,
        agent: &AgentName,
        grant: &GrantView,
    ) -> Result<Option<Answer>, RequestError> {
        Ok(match &grant.access {
            GrantAccess::CommitSigning(_) if !self.has_signature(&grant.grant_id).await? => {
                Some(Answer::Impossible {
                    reason: DAILY_LIMIT.to_owned(),
                    misnamed: false,
                })
            }
            GrantAccess::Release(held) => {
                let (repository, tag) = (&held.repository, &held.tag);
                match self.active_release(agent, repository, tag).await? {
                    // Its tag is on GitHub by now, so the rule no longer fits and the owner
                    // is asked.
                    Some(release) if !self.has_step_left(&release).await? => {
                        Some(Answer::NeedsApproval)
                    }
                    _ => None,
                }
            }
            _ => None,
        })
    }

    /// What calls of `agent` with `key` that need `wanted` come to until `end`: only a rule
    /// approves them without the owner.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] if no such call can be made;
    /// [`RequestError::Limited`] if its rules were used as often as they can be today;
    /// storage failures.
    pub(in crate::requests) async fn calls_ahead(
        &self,
        agent: &AgentName,
        key: &str,
        wanted: &OperationPermission,
        end: i64,
    ) -> Result<Answer, RequestError> {
        let mut conn = self.pool.acquire().await?;
        let to = (&wanted.project, &wanted.repository, &wanted.target);
        let is_aws = matches!(wanted.provider, Provider::Aws { .. });
        let (policy_revision, origin) = launcher_policy(&mut conn, agent, key, to)
            .await?
            // One for a target of another provider can have the name of one of AWS.
            .filter(|(_, origin)| !is_aws || origin == ORIGIN)
            .ok_or_else(|| refused(NOT_ENROLLED))?;
        drop(conn);
        let (permission, place, destination) = self.asked_ahead(wanted).await?;
        let call = CallType {
            target: &wanted.target,
            project: &wanted.project,
            repository: &wanted.repository,
            place: &place,
            permission: &permission,
            logs: wanted.logs,
        };
        let mut used_up = Vec::new();
        let mut calls = call.with_rules();
        let mut is_approved_now = false;
        while let Some(rule) = self
            .next_rule(agent, key, &mut calls, Uses::Look, &mut used_up)
            .await?
        {
            let RuleTarget::Operation(saved) = &rule.scope.target else {
                return Ok(Answer::NeedsApproval);
            };
            let current = OperationScope {
                policy_revision,
                origin: origin.clone(),
                logs: wanted.logs,
                destination: destination
                    .clone()
                    .unwrap_or_else(|| saved.destination.clone()),
                ..OperationScope::clone(saved)
            };
            // The call takes this rule and no other, and then asks the owner.
            if !saved.covers(current) {
                return Ok(Answer::NeedsApproval);
            }
            if let Some(answer) = rule.scope.answer_until(end) {
                return Ok(answer);
            }
            // Calls take the next one from when this one ends.
            is_approved_now = true;
        }
        if used_up.is_empty() || is_approved_now {
            return Ok(Answer::NeedsApproval);
        }
        Err(self.launch_calls_used_up())
    }
}
