//! Rules for the calls of `warden launch`. One covers a type of permission in one context,
//! whatever the arguments of the calls. It gives no grant: each call that it matches is
//! approved like one that the owner approves, once.

use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Row as _};
use warden_broker_proto::operation::{Digest, Provider};
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{AgentName, Id, TargetName};

use super::{PreparedRules, Rule, RuleScope, RuleTarget, enrolled_key, refused};
use crate::operation::permission::Permission;
use crate::requests::{RequestError, Requests, sha256_hex};

/// What the owner is told of a rule in review whose calls the broker would refuse now.
const NOT_ALLOWED: &str = "the launcher policy or the target of this rule no longer allows its \
                           calls, so it cannot be enabled; remove it or restore the policy";

/// What a rule for calls covers. It holds nothing of the call that it was made from but the
/// permission: no query, header, body or ID of an allocation, evaluation or deployment.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OperationScope {
    pub target: TargetName,
    pub project: Id,
    pub repository: RepoName,
    pub provider: Provider,
    pub permission: Permission,
    /// Whether a deployment can also return a log of what it started.
    pub logs: bool,
    /// The provider's address, credentials and TLS settings, as the broker digests them.
    pub destination: Digest,
    pub origin: String,
    /// The version of the launcher policy that allows the launches.
    pub policy_revision: i64,
}

impl OperationScope {
    /// Where the rule is found: a digest of what a call has to match. The destination, the
    /// origin and the policy are compared after that, as a change of those needs a review.
    pub(super) fn slot(&self) -> Result<String, RequestError> {
        let matched = (
            &self.target,
            &self.project,
            &self.repository,
            &self.provider,
            &self.permission,
            self.logs,
        );
        let digest = sha256_hex(&serde_json::to_string(&matched)?);
        Ok(format!("operation:{digest}"))
    }
}

impl Rule {
    /// The passkey that this version was saved with, if `conn` finds that the rule can
    /// approve a call at `now`: nothing changed it, and its agent has the same key.
    pub(in crate::requests) async fn standing(
        &self,
        conn: &mut PgConnection,
        now: i64,
    ) -> Result<Option<String>, RequestError> {
        let passkey = sqlx::query_scalar(
            "SELECT v.passkey_id FROM automatic_rules r
             JOIN automatic_rule_versions v ON (v.rule_id, v.revision) = (r.id, r.revision)
             WHERE r.id = $1 AND r.generation = $2 AND r.revision = $3 AND r.state = 'enabled'",
        )
        .bind(self.id.as_str())
        .bind(self.generation)
        .bind(self.revision)
        .fetch_optional(&mut *conn)
        .await?;
        let same_key = enrolled_key(conn, &self.scope.agent).await?.as_ref()
            == Some(&self.scope.key_fingerprint);
        Ok(passkey.filter(|_| same_key && !self.ended(now)))
    }

    fn ended(&self, now: i64) -> bool {
        self.scope.expires_at.is_some_and(|end| end <= now)
    }
}

impl Requests {
    /// The enabled rule that approves a call of `agent` with `key` for `wanted`. Reads the
    /// database only. A rule whose destination, origin or launcher policy changed is stopped
    /// for review, and the call then asks the owner.
    ///
    /// # Errors
    /// Storage failures, and a rule that cannot be read.
    pub(crate) async fn operation_rule(
        &self,
        agent: &AgentName,
        key: &str,
        wanted: OperationScope,
    ) -> Result<Option<Rule>, RequestError> {
        // A rule that allows a log covers a deployment without one.
        let with_logs = (!wanted.logs).then(|| OperationScope {
            logs: true,
            ..wanted.clone()
        });
        let now = self.clock.now();
        for scope in std::iter::once(wanted).chain(with_logs) {
            let target = RuleTarget::Operation(Box::new(scope));
            let Some(rule) = self.rule_in_slot(agent, target.slot()?).await? else {
                continue;
            };
            if rule.scope.key_fingerprint != key || rule.ended(now) {
                continue;
            }
            if rule.scope.target == target {
                return Ok(Some(rule));
            }
            self.mark_rule_for_review(rule).await?;
            return Ok(None);
        }
        Ok(None)
    }

    /// What the rule `saved` for the calls in `scope` leads to now, which the owner reviews.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] if the broker would refuse its launches; failures of the
    /// storage or of the secret backend.
    pub(super) async fn current_operation(
        &self,
        saved: &RuleScope,
        scope: &OperationScope,
    ) -> Result<OperationScope, RequestError> {
        let policy = sqlx::query(
            "SELECT p.revision, p.origin FROM proxy_launcher_policy p
             JOIN agent_identities a ON (a.name, a.key_fingerprint) = (p.agent, p.fingerprint)
             WHERE p.agent = $1 AND p.project = $2 AND p.repository = $3 AND p.target = $4
               AND a.revoked_at IS NULL",
        )
        .bind(saved.agent.as_str())
        .bind(scope.project.as_str())
        .bind(scope.repository.as_str())
        .bind(scope.target.as_str())
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| refused(NOT_ALLOWED))?;
        let origin: String = policy.try_get("origin")?;
        let management = self.backend.nomad_management(&scope.target).await?;
        if management.origin() != origin {
            return Err(refused(NOT_ALLOWED));
        }
        let destination = management.destination().parse();
        Ok(OperationScope {
            destination: destination.map_err(|_| refused(NOT_ALLOWED))?,
            origin,
            policy_revision: policy.try_get("revision")?,
            ..scope.clone()
        })
    }
}

impl PreparedRules<'_> {
    /// Tie `operation`, which the owner approved with this one rule, to it: removing the
    /// rule ends it too.
    pub(in crate::requests) async fn link_operation(
        &self,
        conn: &mut PgConnection,
        request: &Id,
        operation: &Id,
    ) -> Result<(), RequestError> {
        let [write] = self.writes.as_slice() else {
            return Err(RequestError::Internal(
                "approval requires one matching rule",
            ));
        };
        store_decision(conn, request, (&write.id, write.revision), operation).await
    }
}

/// Store that version `rule` of a rule stands behind `operation`, which `request` asked for.
pub(in crate::requests) async fn store_decision(
    conn: &mut PgConnection,
    request: &Id,
    rule: (&Id, i64),
    operation: &Id,
) -> Result<(), RequestError> {
    sqlx::query(
        "INSERT INTO automatic_decisions (request_id, rule_id, revision, operation, reused)
         VALUES ($1, $2, $3, $4, 0)",
    )
    .bind(request.as_str())
    .bind(rule.0.as_str())
    .bind(rule.1)
    .bind(operation.as_str())
    .execute(conn)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn slot(change: Option<(&str, Value)>) -> String {
        let mut scope = json!({
            "target": "cluster", "project": "1".repeat(32),
            "repository": "example/service",
            "provider": {"nomad": {"namespace": "default", "region": "global"}},
            "permission": {"action": {"nomad": "deploy_job"}, "resource": "web"},
            "logs": false, "destination": "0".repeat(64),
            "origin": "https://cluster.example:4646", "policy_revision": 1,
        });
        if let Some((field, value)) = change {
            scope[field] = value;
        }
        let scope: OperationScope = serde_json::from_value(scope).unwrap();
        scope.slot().unwrap()
    }

    #[test]
    fn a_rule_is_found_by_everything_that_a_call_has_to_match() {
        let permission =
            |action: &str, resource: &str| json!({"action":{"nomad":action},"resource":resource});
        for (field, value) in [
            ("target", json!("another")),
            ("project", json!("2".repeat(32))),
            ("repository", json!("example/another")),
            (
                "provider",
                json!({"nomad":{"namespace":"prod","region":"global"}}),
            ),
            (
                "provider",
                json!({"nomad":{"namespace":"default","region":"west"}}),
            ),
            ("permission", permission("deploy_job", "db")),
            ("permission", permission("purge_job", "web")),
            ("logs", json!(true)),
        ] {
            assert_ne!(slot(Some((field, value.clone()))), slot(None), "{value}");
        }
        // A change of these is found and reviewed.
        for (field, value) in [
            ("destination", json!("1".repeat(64))),
            ("origin", json!("https://other.example:4646")),
            ("policy_revision", json!(2)),
        ] {
            assert_eq!(slot(Some((field, value))), slot(None), "{field}");
        }
    }
}
