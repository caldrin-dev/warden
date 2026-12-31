//! Rules for the calls of `warden launch`. One covers a type of permission in one context,
//! whatever the arguments of the calls. It gives no grant: each call that it matches is
//! approved like one that the owner approves, once.

use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use warden_broker_proto::operation::Digest;
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{AgentName, Id, TargetName};

use super::{PreparedRules, Rule, RuleScope, RuleTarget, enrolled_key, extras_slot, refused};
use crate::approver::proof::Approver;
use crate::operation::permission::{Action, Permission, Place};
use crate::policy::PolicyError;
use crate::requests::{DailyUse, LimitRefusal, RequestError, Requests, sha256_hex};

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
    pub place: Place,
    pub permission: Permission,
    /// Whether a deployment can also return a log of what it started.
    pub logs: bool,
    /// The provider's address, credentials and TLS settings, as the broker digests them.
    pub destination: Digest,
    pub origin: String,
    /// The version of the launcher policy that allows the launches.
    pub policy_revision: i64,
}

/// What a call has to match for a rule to be found for it. All of it is known before the
/// secret backend is read.
#[derive(Clone, Copy)]
pub(crate) struct CallType<'a> {
    pub target: &'a TargetName,
    pub project: &'a Id,
    pub repository: &'a RepoName,
    pub place: &'a Place,
    pub permission: &'a Permission,
    pub logs: bool,
}

/// The revision and the origin of the launcher policy that lets `agent` with the signing key
/// or device `key` launch in `place`: a project, a repository and a target.
pub(crate) async fn launcher_policy(
    conn: &mut PgConnection,
    agent: &AgentName,
    key: &str,
    (project, repository, target): (&Id, &RepoName, &TargetName),
) -> Result<Option<(i64, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT p.revision,p.origin FROM proxy_launcher_policy p
        JOIN agent_identities a ON a.name=p.agent AND a.key_fingerprint=p.fingerprint
        WHERE a.name=$1 AND a.auth_kind IN ('ssh-key','device') AND a.revoked_at IS NULL
          AND p.fingerprint=$2 AND p.project=$3 AND p.repository=$4 AND p.target=$5",
    )
    .bind(agent.as_str())
    .bind(key)
    .bind(project.as_str())
    .bind(repository.as_str())
    .bind(target.as_str())
    .fetch_optional(conn)
    .await
}

/// What finding a rule for a call does to its uses of today.
#[derive(Clone, Copy)]
pub(super) enum Uses {
    /// One is taken, for a real call.
    Take,
    /// They are only looked at.
    Look,
}

impl CallType<'_> {
    /// The calls whose rules can cover this one: a rule that allows a log covers a
    /// deployment without one.
    pub(super) fn with_rules(self) -> impl Iterator<Item = Self> {
        let with_logs = (!self.logs).then_some(CallType { logs: true, ..self });
        std::iter::once(self).chain(with_logs)
    }

    /// Where its rule is found.
    pub(super) fn slot(self) -> Result<String, RequestError> {
        let matched = (
            self.target,
            self.project,
            self.repository,
            self.place,
            self.permission,
            self.logs,
        );
        let digest = sha256_hex(&serde_json::to_string(&matched)?);
        Ok(format!("operation:{digest}"))
    }
}

impl OperationScope {
    /// Where the rule is found: a digest of what a call has to match. The destination, the
    /// origin and the policy are compared after that, as a change of those needs a review.
    pub(super) fn slot(&self) -> Result<String, RequestError> {
        CallType {
            target: &self.target,
            project: &self.project,
            repository: &self.repository,
            place: &self.place,
            permission: &self.permission,
            logs: self.logs,
        }
        .slot()
    }

    /// Whether a rule saved for this covers all of `wanted`.
    pub(super) fn covers(&self, wanted: Self) -> bool {
        let logs = wanted.logs || self.logs;
        *self == Self { logs, ..wanted }
    }
}

impl Rule {
    /// Who saved this version, if `conn` finds that the rule can approve a call at `now`:
    /// nothing changed it, and its agent has the same key.
    pub(in crate::requests) async fn standing(
        &self,
        conn: &mut PgConnection,
        now: i64,
    ) -> Result<Option<Approver>, RequestError> {
        let saved = sqlx::query(
            "SELECT v.passkey_id, v.approver_device_id FROM automatic_rules r
             JOIN automatic_rule_versions v ON (v.rule_id, v.revision) = (r.id, r.revision)
             WHERE r.id = $1 AND r.generation = $2 AND r.revision = $3 AND r.state = 'enabled'",
        )
        .bind(self.id.as_str())
        .bind(self.generation)
        .bind(self.revision)
        .fetch_optional(&mut *conn)
        .await?;
        let same_key =
            self.scope.standing_key(conn, now).await?.as_ref() == Some(&self.scope.key_fingerprint);
        let approver = saved.as_ref().map(Approver::stored).transpose()?;
        Ok(approver.filter(|_| same_key && !self.ended(now)))
    }

    pub(super) fn ended(&self, now: i64) -> bool {
        self.scope.expires_at.is_some_and(|end| end <= now)
    }
}

impl Requests {
    /// An enabled rule for a call of `agent` with `key`, charged for it: the first with room
    /// today of the two that can cover it. Reads the database only. The charge stays whatever
    /// becomes of the call: it is what allows the call to read the secret backend without a
    /// place among the agent's requests.
    ///
    /// # Errors
    /// [`RequestError::Limited`] if there are such rules and none has room today, of which
    /// warden tries to tell the owner once a day for each; storage failures, and a rule that
    /// cannot be read.
    pub(crate) async fn charged_rule(
        &self,
        agent: &AgentName,
        key: &str,
        call: CallType<'_>,
    ) -> Result<Option<Rule>, RequestError> {
        let mut used_up = Vec::new();
        let (mut calls, uses) = (call.with_rules(), Uses::Take);
        let found = self.next_rule(agent, key, &mut calls, uses, &mut used_up);
        if let Some(rule) = found.await? {
            return Ok(Some(rule));
        }
        if used_up.is_empty() {
            return Ok(None);
        }
        let kind = DailyUse::LaunchCall {
            target: call.target.clone(),
        };
        for rule in &used_up {
            self.daily_limit_reached(agent, rule, &kind).await;
        }
        Err(self.launch_calls_used_up())
    }

    /// The rule that a call takes: the first with room today among those of `agent` with `key`
    /// for the next `calls`. Those without room before it are added to `used_up`.
    ///
    /// # Errors
    /// Storage failures, and a rule that cannot be read.
    pub(super) async fn next_rule<'a>(
        &self,
        agent: &AgentName,
        key: &str,
        calls: &mut (impl Iterator<Item = CallType<'a>> + Send),
        uses: Uses,
        used_up: &mut Vec<Id>,
    ) -> Result<Option<Rule>, RequestError> {
        for call in calls {
            let Some(rule) = self.rule_for_call(agent, key, call).await? else {
                continue;
            };
            let kind = DailyUse::LaunchCall {
                target: call.target.clone(),
            };
            let has_room = match uses {
                Uses::Take => self.take_daily_use(&rule.id, &kind).await?,
                Uses::Look => self.has_daily_use(&rule.id, &kind).await?,
            };
            if has_room {
                return Ok(Some(rule));
            }
            used_up.push(rule.id);
        }
        Ok(None)
    }

    /// The enabled rule of `agent` with `key` for exactly the type `call`, if it has not
    /// ended. One that this version cannot read matches nothing: it is stopped for review, which
    /// is audited, and the call asks the owner.
    async fn rule_for_call(
        &self,
        agent: &AgentName,
        key: &str,
        call: CallType<'_>,
    ) -> Result<Option<Rule>, RequestError> {
        let index = (call.slot()?, extras_slot(None));
        let found = match self.rule_in_slot(agent, index.clone()).await {
            Err(RequestError::Corrupt(_) | RequestError::Encoding(_)) => {
                self.stop_unreadable_rule(agent, &index).await?;
                None
            }
            read => read?,
        };
        let now = self.clock.now();
        Ok(found.filter(|rule| rule.scope.key_fingerprint == key && !rule.ended(now)))
    }

    /// Stop the enabled rule of `agent` in the slot `index` for review without reading what it
    /// covers. One with a damaged ID stays, and matches nothing either.
    async fn stop_unreadable_rule(
        &self,
        agent: &AgentName,
        index: &(String, String),
    ) -> Result<(), RequestError> {
        let found: Option<(String, i64)> = sqlx::query_as(
            "SELECT id, generation FROM automatic_rules
             WHERE agent = $1 AND repository = $2 AND extras = $3 AND state = 'enabled'",
        )
        .bind(agent.as_str())
        .bind(&index.0)
        .bind(&index.1)
        .fetch_optional(&self.pool)
        .await?;
        let Some((id, generation)) = found else {
            return Ok(());
        };
        tracing::error!(%agent, "an automatic approval rule cannot be read, and approves nothing");
        match id.parse() {
            Ok(id) => self.mark_rule_for_review(id, generation).await,
            Err(_) => Ok(()),
        }
    }

    /// The refusal of a call whose rules have no room today.
    pub(super) fn launch_calls_used_up(&self) -> RequestError {
        RequestError::Limited(LimitRefusal::LaunchCalls {
            max: self.launch_calls_per_day,
            retry_after_secs: self.secs_to_next_day(),
        })
    }

    /// `rule`, which was found for a call, if it covers all of `wanted`. One whose
    /// destination, origin or launcher policy changed is stopped for review, and the call
    /// then asks the owner.
    ///
    /// # Errors
    /// Storage failures.
    pub(crate) async fn covering_rule(
        &self,
        rule: Rule,
        wanted: OperationScope,
    ) -> Result<Option<Rule>, RequestError> {
        let covers = matches!(&rule.scope.target, RuleTarget::Operation(saved)
            if saved.covers(wanted));
        if covers {
            return Ok(Some(rule));
        }
        self.mark_rule_for_review(rule.id, rule.generation).await?;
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
        let to = (&scope.project, &scope.repository, &scope.target);
        let launches = self
            .launches_to(&saved.agent, to, &scope.place, &scope.permission)
            .await?;
        let (policy_revision, origin, destination) =
            launches.ok_or_else(|| refused(NOT_ALLOWED))?;
        Ok(OperationScope {
            destination,
            origin,
            policy_revision,
            ..scope.clone()
        })
    }

    /// Where the launches of `agent` in `to` go now: the revision and the origin of the
    /// launcher policy that lets it launch there, and the destination of the target. `None` if no
    /// policy does, or the target has another origin or cannot have the calls of `permission` in
    /// `place` any more.
    ///
    /// # Errors
    /// Failures of the storage or of the secret backend.
    pub(super) async fn launches_to(
        &self,
        agent: &AgentName,
        to: (&Id, &RepoName, &TargetName),
        place: &Place,
        permission: &Permission,
    ) -> Result<Option<(i64, String, Digest)>, RequestError> {
        let mut conn = self.pool.acquire().await?;
        let Some(key) = enrolled_key(&mut conn, agent).await? else {
            return Ok(None);
        };
        let Some((revision, origin)) = launcher_policy(&mut conn, agent, &key, to).await? else {
            return Ok(None);
        };
        drop(conn);
        if origin == warden_broker_proto::aws::ORIGIN {
            let found = self.aws_leads_to(to.2, place, permission).await?;
            return Ok(found.map(|found| (revision, origin, found)));
        }
        let (is_enrolled, destination) = if origin == crate::policy::cloudflare::ORIGIN {
            let account = self.backend.cloudflare(to.2).await?;
            (
                crate::operation::cloudflare::covers(&account.binding, &permission.action),
                account.binding.destination.parse(),
            )
        } else if matches!(
            permission.action,
            Action::Cloudflare { .. } | Action::Aws(_)
        ) {
            return Ok(None);
        } else if let Some(tailnet) = place.tailnet.as_deref() {
            let target = match self.backend.tailscale(to.2).await {
                Ok(target) => target,
                // It can be a cluster, or gone.
                Err(PolicyError::NotFound(_)) => return Ok(None),
                Err(e) => return Err(e.into()),
            };
            let found = target.origin.origin().ascii_serialization();
            (
                found == origin && target.tailnet == tailnet,
                target.destination.parse(),
            )
        } else {
            let management = self.backend.nomad_management(to.2).await?;
            (
                management.origin() == origin,
                management.destination().parse(),
            )
        };
        let destination = destination.ok().filter(|_| is_enrolled);
        Ok(destination.map(|found| (revision, origin, found)))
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
    use crate::operation::aws::tests::{Call, call, ec2, lambda, target_in, target_with};
    use crate::operation::aws::{Limit, Whole};
    use crate::policy::AwsTarget;

    fn slot(change: Option<(&str, Value)>) -> String {
        let mut scope = json!({
            "target": "cluster", "project": "1".repeat(32),
            "repository": "example/service",
            "place": {"namespace": "default", "region": "global"},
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

    /// A stored rule of any other provider is still found under these after an upgrade.
    #[test]
    fn the_slot_of_a_stored_rule_does_not_change() {
        for (place, permission, expected) in [
            (
                json!({"namespace": "default", "region": "global"}),
                json!({"action": {"nomad": "deploy_job"}, "resource": "web"}),
                "c469b562aed8446955a6899d4059d0962a67065e44b4edabcc0224bd1c6e2c4e",
            ),
            (
                json!({}),
                json!({"action": {"nomad": "list_jobs"}}),
                "b6e6ed920454c6ba7ad4e878ccbff697c5d600f996a36e8b4a60f3b17abdef5d",
            ),
            (
                json!({"tailnet": "example.ts.net"}),
                json!({"action": {"tailscale": "list_devices"}}),
                "df5c03fa13891087ed91ccdfdb8f0206358d728731a599ceb10cf76fdbcfd124",
            ),
            (
                json!({}),
                json!({"action": {"cloudflare": {
                    "method": "GET", "path": "/zones", "account": "a", "group": "g",
                }}}),
                "bb5e61564bae56d0d547bbe01fe5e1330371526026c7bacc7b2651e37ec58ff6",
            ),
        ] {
            let scope = json!({
                "target": "cluster", "project": "1".repeat(32),
                "repository": "example/service", "place": place, "permission": permission,
                "logs": false, "destination": "0".repeat(64),
                "origin": "https://cluster.example:4646", "policy_revision": 1,
            });
            let scope: OperationScope = serde_json::from_value(scope).unwrap();
            assert_eq!(scope.slot().unwrap(), format!("operation:{expected}"));
        }
    }

    #[test]
    fn a_rule_is_found_by_everything_that_a_call_has_to_match() {
        let permission =
            |action: &str, resource: &str| json!({"action":{"nomad":action},"resource":resource});
        for (field, value) in [
            ("target", json!("another")),
            ("project", json!("2".repeat(32))),
            ("repository", json!("example/another")),
            ("place", json!({"namespace":"prod","region":"global"})),
            ("place", json!({"namespace":"default","region":"west"})),
            ("place", json!({"region":"global"})),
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

    /// What a rule made from `call` to `target` covers, with the destination of that target.
    fn of_aws(call: &Call, target: &AwsTarget) -> OperationScope {
        let found = call.at_target(target).unwrap_or_else(|e| panic!("{e}"));
        OperationScope {
            target: target.name.clone(),
            project: "1".repeat(32).parse().unwrap(),
            repository: "example/service".parse().unwrap(),
            place: found.permission.action.place(&found.provider),
            permission: found.permission,
            logs: false,
            destination: "0".repeat(64).parse().unwrap(),
            origin: warden_broker_proto::aws::ORIGIN.to_owned(),
            policy_revision: 1,
        }
    }

    /// The `Version` of a query call, its other fields and its headers do not matter, and all else
    /// that tells what the call is does.
    #[test]
    fn a_rule_for_aws_covers_one_operation_in_one_place_as_one_role() {
        let target = target_in("eu-west-1 eu-central-1", "");
        let describe = |region: &str, operation: &str| {
            let host = format!("ec2.{region}.amazonaws.com");
            call("POST", &host, "/", ("ec2", region))
                .with("content-type", "application/x-www-form-urlencoded")
                .body(&format!("Action={operation}&Version=2016-11-15"))
        };
        let saved = of_aws(&describe("eu-west-1", "DescribeInstances"), &target);
        let slot = saved.slot().unwrap();
        let same = of_aws(&ec2("Action=DescribeInstances&MaxResults=5"), &target);
        assert_eq!(same.slot().unwrap(), slot);
        assert!(saved.covers(same));

        let mut other_role = saved.clone();
        other_role.place.role = Some("warden-other".to_owned());
        let mut other_account = saved.clone();
        other_account.place.account = Some("210987654321".to_owned());
        let other_region = of_aws(&describe("eu-central-1", "DescribeInstances"), &target);
        let other_operation = of_aws(&describe("eu-west-1", "DescribeImages"), &target);
        for (what, other) in [
            ("region", other_region),
            ("operation", other_operation),
            ("role", other_role),
            ("account", other_account),
        ] {
            assert_ne!(other.slot().unwrap(), slot, "{what}");
            assert!(!saved.covers(other), "{what}");
        }
    }

    /// So a new catalog, or a change of `whole_role`, puts the question to the owner again.
    #[test]
    fn a_rule_for_aws_covers_no_call_with_another_credential() {
        let call = ec2("Action=DescribeInstances");
        let saved = of_aws(&call, &target_with(""));
        let whole = of_aws(&call, &target_with("ec2:DescribeInstances"));
        let mut more = saved.clone();
        let mut unknown = whole.clone();
        let limit = |scope: &mut OperationScope, limit| match &mut scope.permission.action {
            Action::Aws(call) => call.limit = limit,
            other => panic!("{other:?}"),
        };
        let actions = ["ec2:DescribeInstances", "ec2:DescribeTags"];
        limit(
            &mut more,
            Limit::Actions(actions.map(str::to_owned).to_vec()),
        );
        limit(&mut unknown, Limit::WholeRole(Whole::Unknown));
        let all = [saved, whole, more, unknown];
        for (index, rule) in all.iter().enumerate() {
            for (other, wanted) in all.iter().enumerate() {
                let is_same = index == other;
                assert_eq!(rule.slot().unwrap() == wanted.slot().unwrap(), is_same);
                assert_eq!(rule.covers(wanted.clone()), is_same);
            }
        }
    }

    /// So the owner is asked again when warden learns that a call does more, or less, than the page
    /// of the rule said. Another reason in the same group changes nothing.
    #[test]
    fn a_rule_for_aws_covers_no_call_with_other_kinds_of_warning() {
        let saved = of_aws(&ec2("Action=CreateKeyPair"), &target_with(""));
        let with = |groups: Value| {
            let mut scope = serde_json::to_value(&saved).unwrap();
            scope["permission"]["action"]["aws"]["groups"] = groups;
            serde_json::from_value::<OperationScope>(scope).unwrap()
        };
        let change = json!({"change": {"deletes": false}});
        assert_eq!(with(json!(["secret", change])), saved);
        for groups in [
            json!(["permissions", "secret", change]),
            json!([change]),
            json!(["secret"]),
            json!(["secret", {"change": {"deletes": true}}]),
            json!(["unsigned", "secret", change]),
        ] {
            let other = with(groups.clone());
            assert_ne!(other.slot().unwrap(), saved.slot().unwrap(), "{groups}");
            assert!(!saved.covers(other.clone()), "{groups}");
            assert!(!other.covers(saved.clone()), "{groups}");
        }
    }

    #[test]
    fn a_rule_for_an_unknown_operation_of_aws_covers_only_its_exact_name() {
        let target = target_with("");
        let saved = of_aws(&lambda("PUT", "/2015-03-31/unlisted?acl=a&b"), &target);
        let slot = saved.slot().unwrap();
        // The values of the query and its order are not in the name.
        let same = of_aws(&lambda("PUT", "/2015-03-31/unlisted?b=1&acl"), &target);
        assert_eq!(same.slot().unwrap(), slot);
        for (method, uri) in [
            ("GET", "/2015-03-31/unlisted?acl&b"),
            ("PUT", "/2015-03-31/unlisted?acl"),
            ("PUT", "/2015-03-31/unlisted?acl&b&c"),
            ("PUT", "/2015-03-31/unlisted/?acl&b"),
        ] {
            let other = of_aws(&lambda(method, uri), &target);
            assert_ne!(other.slot().unwrap(), slot, "{method} {uri}");
        }
        let wire = |name: &str| of_aws(&ec2(&format!("Action={name}")), &target);
        let coffee = wire("MakeCoffee").slot().unwrap();
        assert_ne!(wire("makecoffee").slot().unwrap(), coffee);
        assert_ne!(wire("MakeTea").slot().unwrap(), coffee);
    }
}
