//! Saving the rules of a plan: what is written, and the check in its transaction.

use sqlx::PgConnection;
use warden_broker_proto::Id;

use super::{
    REVIEWED_RULE_CHANGED, Revoked, RulePlan, RuleTarget, end_rule_grants, file, refused, releases,
};
use crate::approver::proof::{Approver, Enrolled};
use crate::audit::{AuditEvent, AutomaticRuleEnabled};
use crate::requests::RequestError;

pub(super) async fn check_plan(
    conn: &mut PgConnection,
    plan: &RulePlan,
    now: i64,
) -> Result<(), RequestError> {
    if let Some(prior) = &plan.replacement {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM automatic_rules
                     WHERE id = $1 AND generation = $2 AND state != 'deleted')",
        )
        .bind(prior.id.as_str())
        .bind(prior.generation)
        .fetch_one(&mut *conn)
        .await?;
        if !exists {
            return Err(refused(REVIEWED_RULE_CHANGED));
        }
        // A release that the rule approved since would be given back.
        if matches!(prior.scope.target, RuleTarget::Releases(_))
            && releases::given(conn, &prior.id, prior.revision).await? != prior.releases_given
        {
            return Err(refused(REVIEWED_RULE_CHANGED));
        }
    }
    for scope in &plan.scopes {
        scope.validate(now)?;
        if scope.current_key(conn).await?.as_ref() != Some(&scope.key_fingerprint) {
            return Err(RequestError::AgentRevoked);
        }
        let (slot, extras) = scope.target.slot()?;
        let other: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM automatic_rules
                     WHERE CASE WHEN $5::text IS NULL THEN agent = $1 ELSE launcher_app = $5 END
                     AND repository = $2 AND extras = $3 AND state != 'deleted'
                     AND id != $4)",
        )
        .bind(scope.agent.as_str())
        .bind(slot)
        .bind(extras)
        .bind(
            plan.replacement
                .as_ref()
                .map_or("", |prior| prior.id.as_str()),
        )
        .bind(scope.app().map(Id::as_str))
        .fetch_one(&mut *conn)
        .await?;
        if other {
            return Err(refused(super::RULE_ALREADY_EXISTS));
        }
    }
    Ok(())
}

pub(super) struct RuleWrite {
    pub(super) id: Id,
    pub(super) revision: i64,
    scope: String,
}

pub(in crate::requests) struct PreparedRules<'a> {
    plan: &'a RulePlan,
    pub(super) writes: Vec<RuleWrite>,
}

impl<'a> PreparedRules<'a> {
    pub(in crate::requests) fn new(plan: &'a RulePlan) -> Result<Self, RequestError> {
        Ok(Self {
            plan,
            writes: prepare_writes(plan)?,
        })
    }

    /// The ID of the one rule that this saves.
    pub(in crate::requests) fn rule(&self) -> Result<Id, RequestError> {
        match self.writes.as_slice() {
            [write] => Ok(write.id.clone()),
            _ => Err(RequestError::Internal("an approval saves one rule")),
        }
    }

    pub(in crate::requests) async fn link_grant(
        &self,
        conn: &mut PgConnection,
        request_id: &Id,
        grant_id: &Id,
    ) -> Result<(), RequestError> {
        let [write] = self.writes.as_slice() else {
            return Err(RequestError::Internal(
                "approval requires one matching rule",
            ));
        };
        sqlx::query(
            "INSERT INTO automatic_decisions (request_id,rule_id,revision,grant_id,reused)
                         VALUES ($1, $2, $3, $4, 0)",
        )
        .bind(request_id.as_str())
        .bind(write.id.as_str())
        .bind(write.revision)
        .bind(grant_id.as_str())
        .execute(conn)
        .await?;
        Ok(())
    }

    /// The entries for enabling the rules with passkey `passkey_id`.
    pub(in crate::requests) fn events(
        &self,
        approver: &Approver,
    ) -> impl Iterator<Item = AuditEvent> {
        self.writes.iter().map(move |write| {
            AuditEvent::AutomaticRuleEnabled(AutomaticRuleEnabled {
                rule_id: write.id.clone(),
                revision: write.revision,
                passkey_id: approver.passkey_id().map(str::to_owned),
                approver_device_id: approver.device_id().cloned(),
                scope: write.scope.clone(),
            })
        })
    }

    pub(in crate::requests) async fn store(
        &self,
        conn: &mut PgConnection,
        enrolled: &Enrolled,
        now: i64,
    ) -> Result<(), RequestError> {
        check_plan(conn, self.plan, now).await?;
        store_versions(conn, self.plan, &self.writes, enrolled, now).await
    }

    /// As [`Self::store`], and end what the version that this replaces approved, with an entry
    /// in `events` for each. The caller passes what this returns to
    /// [`Requests::end_rule_activity`] once it committed.
    ///
    /// [`Requests::end_rule_activity`]: crate::requests::Requests::end_rule_activity
    pub(in crate::requests) async fn replace(
        &self,
        conn: &mut PgConnection,
        enrolled: &Enrolled,
        now: i64,
        events: &mut Vec<AuditEvent>,
    ) -> Result<Vec<Revoked>, RequestError> {
        check_plan(conn, self.plan, now).await?;
        let affected = match &self.plan.replacement {
            Some(previous) => end_rule_grants(conn, &previous.id, now, events).await?,
            None => Vec::new(),
        };
        store_versions(conn, self.plan, &self.writes, enrolled, now).await?;
        Ok(affected)
    }
}

fn prepare_writes(plan: &RulePlan) -> Result<Vec<RuleWrite>, RequestError> {
    plan.scopes
        .iter()
        .map(|scope| {
            let (id, revision) = match &plan.replacement {
                Some(previous) => (
                    previous.id.clone(),
                    previous
                        .revision
                        .checked_add(1)
                        .ok_or(RequestError::Internal("automatic rule revision exhausted"))?,
                ),
                None => (Id::random(), 1),
            };
            let scope = serde_json::to_string(scope)?;
            Ok(RuleWrite {
                id,
                revision,
                scope,
            })
        })
        .collect()
}

/// Every version of a rule is stored here, and enables the rule. One that was stopped is enabled
/// again only by a passkey, and one for releases is stored only by a passkey, whatever was checked
/// before.
async fn store_versions(
    conn: &mut PgConnection,
    plan: &RulePlan,
    prepared: &[RuleWrite],
    enrolled: &Enrolled,
    now: i64,
) -> Result<(), RequestError> {
    let is_by_passkey = enrolled.approver().passkey_id().is_some();
    for (scope, write) in plan.scopes.iter().zip(prepared) {
        if scope.target.keeps_passkey() && !is_by_passkey {
            return Err(RequestError::PasskeyOnly);
        }
        let (slot, extras) = scope.target.slot()?;
        let enabled = sqlx::query(
            "INSERT INTO automatic_rules (id, agent, repository, extras, revision, generation, state, file_limit, launcher_app)
                         VALUES ($1, $2, $3, $4, $5, 1, 'enabled', $6, $8)
                         ON CONFLICT(id) DO UPDATE SET agent = excluded.agent, repository = excluded.repository,
                            extras = excluded.extras, revision = excluded.revision,
                            file_limit = excluded.file_limit,
                            generation = automatic_rules.generation + 1, state = 'enabled'
                         WHERE $7 OR automatic_rules.state = 'enabled'",
        )
        .bind(write.id.as_str())
        .bind(scope.holder())
        .bind(slot)
        .bind(extras)
        .bind(write.revision)
        .bind(file::initial_limit(scope)?)
        .bind(is_by_passkey)
        .bind(scope.app().map(Id::as_str))
        .execute(&mut *conn)
        .await?;
        if enabled.rows_affected() != 1 {
            return Err(RequestError::PasskeyOnly);
        }
        sqlx::query(
            "INSERT INTO automatic_rule_versions
                 (rule_id, revision, scope, passkey_id, approver_device_id, created_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(write.id.as_str())
        .bind(write.revision)
        .bind(&write.scope)
        .bind(enrolled.approver().passkey_id())
        .bind(enrolled.approver().device_id().map(Id::as_str))
        .bind(now)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

#[cfg(all(test, feature = "testkit"))]
mod tests {
    use warden_broker_proto::Window;

    use super::*;
    use crate::approval::passkeys::Assertion;
    use crate::approver::{DeviceProof, Proof};
    use crate::requests::Clock as _;
    use crate::requests::automatic::{page_fixture, releases_example};
    use crate::testkit::TestBroker;

    /// Whoever calls it, and whatever they checked: a new rule and an edit of one.
    #[tokio::test]
    async fn an_approver_device_stores_no_rule_for_releases() {
        let broker = TestBroker::new().await;
        broker.add_agent("build-agent").await;
        let request = TestBroker::pi_request("Check disks", Window::M15);
        let (created, _) = broker.create_request("build-agent", request).await;
        let (requests, pool) = (&broker.state().requests, &broker.state().pool);
        let now = broker.clock.now();
        // Never committed.
        let by_device = async |plan: &RulePlan| {
            let device = DeviceProof::by_test_device(pool, &Id::random(), &created.id).await;
            let (mut tx, enrolled, mut events) = Proof::from(device)
                .begin_recorded((&requests.audit, pool), &*requests.clock, |_| Vec::new())
                .await
                .unwrap();
            let prepared = PreparedRules::new(plan).unwrap();
            let replaced = prepared.replace(&mut tx, &enrolled, now, &mut events);
            replaced.await.map(drop)
        };

        let mut scope = page_fixture().0.scope;
        scope.key_fingerprint = sqlx::query_scalar("SELECT rule_identity FROM agent_identities")
            .fetch_one(pool)
            .await
            .unwrap();
        let mut plan = RulePlan {
            scopes: vec![scope],
            replacement: None,
            current: None,
        };
        // It can store another kind of rule, so what refuses below is the target.
        by_device(&plan).await.unwrap();

        plan.scopes[0].target = RuleTarget::Releases(releases_example(2));
        plan.scopes[0].expires_at = Some(now + 86_400);
        let refused = by_device(&plan).await.unwrap_err();
        assert!(matches!(refused, RequestError::PasskeyOnly), "{refused}");

        let passkey = Assertion::by_test_passkey(pool, "passkey").await;
        let saved = requests.enable_automatic_rules(plan.clone(), passkey);
        saved.await.unwrap();
        let id: String = sqlx::query_scalar("SELECT id FROM automatic_rules")
            .fetch_one(pool)
            .await
            .unwrap();
        let rule = requests.automatic_rule(&id.parse().unwrap()).await;
        plan.replacement = Some(rule.unwrap().into());
        plan.scopes[0].target = RuleTarget::Releases(releases_example(3));
        let refused = by_device(&plan).await.unwrap_err();
        assert!(matches!(refused, RequestError::PasskeyOnly), "{refused}");
    }
}
