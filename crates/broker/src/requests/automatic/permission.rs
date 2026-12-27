//! A permission for the calls of `warden launch` that an agent asks for before it makes one.
//! There is no call to approve once, so approving the request saves an ordinary rule for such
//! calls, with an end or without. The request gives no grant.

use sqlx::{PgConnection, Row as _, postgres::PgRow};
use warden_broker_proto::permissions::{Answer, OperationPermission};
use warden_broker_proto::{Access, AgentName, Id, RequestStatus, Window};

use super::operation::CallType;
use super::standing::NOT_ENROLLED;
use super::{
    ENABLED, OperationScope, PreparedRules, Rule, RulePlan, RuleTarget, enrolled_key, refused,
};
use crate::approval::passkeys::{Assertion, Enrolled};
use crate::audit::AuditEvent;
use crate::operation::permission::Permission;
use crate::requests::ahead::must_last_until;
use crate::requests::approve::approve_row;
use crate::requests::transition::detached;
use crate::requests::{RequestError, Requests, WriteTx, commit_recorded, sha256_hex};

/// Why there is nothing to ask the owner.
const ALREADY_ALLOWED: &str = "a rule of the owner allows this already for all of the time you \
                               asked, so there is nothing to approve: `warden check` says until \
                               when";

/// SQL for whether the request `r` asks for a permission: whether [`permission_slot`] made its
/// slot.
macro_rules! asks_permission {
    () => {
        "(starts_with(r.dedupe_key, r.agent || '|permission|') IS TRUE)"
    };
}
pub(super) use asks_permission;

/// Refuse the request for `access` in `row` if its decision gives neither a grant nor an
/// operation, which `gives_neither` says, and it does not ask for a permission.
///
/// # Errors
/// [`RequestError::Corrupt`] then, and storage failures.
pub(in crate::requests) fn check_neither(row: &PgRow, access: &Access) -> Result<(), RequestError> {
    if row.try_get("gives_neither")? && !matches!(access, Access::Permission(_)) {
        return Err(RequestError::Corrupt(
            "a decision gives neither a grant nor an operation".to_owned(),
        ));
    }
    Ok(())
}

/// What approving a permission asked for ahead saves.
#[derive(Debug, Clone)]
pub struct PermissionTerms {
    /// What the rule covers, with the destination and the launcher policy as they are now.
    pub(crate) scope: OperationScope,
    /// The rule for the same calls that the new version replaces, whatever its state: there
    /// can be only one.
    pub(crate) replaces: Option<Rule>,
    digest: String,
}

impl PermissionTerms {
    fn new(scope: OperationScope, replaces: Option<Rule>) -> Result<Self, RequestError> {
        let replaced = replaces.as_ref().map(|rule| {
            let end = rule.scope.expires_at;
            (&rule.id, rule.generation, rule.revision, &rule.state, end)
        });
        let digest = sha256_hex(&serde_json::to_string(&(&scope, replaced))?);
        Ok(Self {
            scope,
            replaces,
            digest,
        })
    }

    /// Of everything that the owner is shown, for the passkey to commit to.
    pub(crate) fn digest(&self) -> &str {
        &self.digest
    }

    #[cfg(test)]
    pub(crate) fn for_page(scope: OperationScope, replaces: Option<Rule>) -> Self {
        Self::new(scope, replaces).unwrap()
    }
}

/// The slot of a pending request of `agent` for `wanted`, or `None` if no call can need it.
pub(in crate::requests) fn permission_slot(
    agent: &AgentName,
    wanted: &OperationPermission,
) -> Option<String> {
    let permission = Permission::asked(wanted).ok()?;
    let call = CallType {
        target: &wanted.target,
        project: &wanted.project,
        repository: &wanted.repository,
        place: &permission.action.place(&wanted.provider),
        permission: &permission,
        logs: wanted.logs,
    };
    Some(format!("{agent}|permission|{}", call.slot().ok()?))
}

/// The approval of a permission that was checked, and that no transaction has applied yet.
pub(in crate::requests) struct PreparedPermission<'a> {
    id: Id,
    /// Of the token whose link the owner decides on.
    hash: &'a str,
    /// How long the rule lasts, or `None` without an end.
    secs: Option<u32>,
    rules: PreparedRules<'a>,
}

impl<'a> PreparedPermission<'a> {
    /// The approval of request `id` at `now`, which saves the one rule of `plan`.
    ///
    /// # Errors
    /// [`RequestError::Internal`] for a plan of another kind.
    pub(in crate::requests) fn new(
        id: Id,
        hash: &'a str,
        plan: &'a RulePlan,
        now: i64,
    ) -> Result<Self, RequestError> {
        let [scope] = plan.scopes.as_slice() else {
            return Err(RequestError::Internal("a permission needs one rule"));
        };
        if !matches!(scope.target, RuleTarget::Operation(_)) {
            return Err(RequestError::Internal("a rule for another kind of access"));
        }
        let secs = scope
            .expires_at
            .map(|end| u32::try_from(end.saturating_sub(now)))
            .transpose()
            .map_err(|_| refused("choose an end date in the future"))?;
        Ok(Self {
            id,
            hash,
            secs,
            rules: PreparedRules::new(plan)?,
        })
    }

    pub(in crate::requests) const fn id(&self) -> &Id {
        &self.id
    }

    /// The entries of this approval by passkey `passkey_id`. Its `approved` entry names the rule
    /// where one for a grant names that, and 0 seconds for a rule without an end: 0.37.0, which
    /// can be started again on this database, reads no entry of a kind that it does not know.
    pub(in crate::requests) fn entries(&self, passkey_id: &str) -> Vec<AuditEvent> {
        let approved = self.rules.writes.iter().map(|write| AuditEvent::Approved {
            id: self.id.clone(),
            grant_id: write.id.clone(),
            window_secs: self.secs.unwrap_or(0),
            passkey_id: passkey_id.to_owned(),
            permissions: None,
            repository_ids: None,
            asked_permissions: None,
            asked_repository_ids: None,
            methods: None,
            asked_methods: None,
        });
        approved.chain(self.rules.events(passkey_id)).collect()
    }

    /// Mark the request approved and save its rule in `tx`, authorised by `passkey`.
    ///
    /// # Errors
    /// [`RequestError::AlreadyDecided`] if it is no longer pending, and
    /// [`RequestError::Rejected`] if the rule can no longer be saved. The caller must not commit
    /// `tx` then.
    pub(in crate::requests) async fn apply(
        &self,
        tx: &mut WriteTx,
        passkey: &Enrolled,
        now: i64,
    ) -> Result<(), RequestError> {
        approve_row(tx, &self.id, self.hash, now).await?;
        self.rules.store(tx, passkey, now).await?;
        self.rules.link_request(tx, &self.id).await
    }
}

impl PreparedRules<'_> {
    /// Tie `request`, which asked for this one rule and gives nothing else, to it.
    async fn link_request(
        &self,
        conn: &mut PgConnection,
        request: &Id,
    ) -> Result<(), RequestError> {
        for write in &self.writes {
            let linked = sqlx::query(concat!(
                "INSERT INTO automatic_decisions (request_id, rule_id, revision, reused)
                 SELECT r.id, $2, $3, 0 FROM requests r WHERE r.id = $1 AND ",
                asks_permission!()
            ))
            .bind(request.as_str())
            .bind(write.id.as_str())
            .bind(write.revision)
            .execute(&mut *conn)
            .await?;
            if linked.rows_affected() != 1 {
                return Err(RequestError::Internal(
                    "only a permission is approved by a rule alone",
                ));
            }
        }
        Ok(())
    }
}

impl RulePlan {
    /// This plan for a rule that ends at `end`, which storing it checks.
    pub(crate) fn until(mut self, end: i64) -> Self {
        for scope in &mut self.scopes {
            scope.expires_at = Some(end);
        }
        self
    }
}

impl Requests {
    /// Check that the owner can be asked for `wanted` for `window`.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] if no approval could give it, or if a rule of `agent` allows
    /// it already for that time or can approve no more calls today; failures of the storage or
    /// of the secret backend.
    pub(in crate::requests) async fn check_permission(
        &self,
        agent: &AgentName,
        wanted: &OperationPermission,
        window: Window,
    ) -> Result<(), RequestError> {
        let key = enrolled_key(&mut *self.pool.acquire().await?, agent)
            .await?
            .ok_or(RequestError::AgentRevoked)?;
        let secs = u32::try_from(window.secs())
            .map_err(|_| RequestError::Internal("window length out of range"))?;
        let end = must_last_until(self.clock.now(), secs);
        match self.calls_ahead(agent, &key, wanted, end).await {
            Ok(Answer::Allowed { .. }) => return Err(refused(ALREADY_ALLOWED)),
            Err(limited @ RequestError::Limited(_)) => return Err(refused(&limited.to_string())),
            answer => answer?,
        };
        self.permission_terms(agent, wanted).await.map(drop)
    }

    /// What approving `wanted` for `agent` saves now.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] if the launcher policy does not cover it, or its target no
    /// longer is the enrolled one; failures of the storage or of the secret backend.
    pub(in crate::requests) async fn permission_terms(
        &self,
        agent: &AgentName,
        wanted: &OperationPermission,
    ) -> Result<PermissionTerms, RequestError> {
        let permission = Permission::asked(wanted).map_err(refused)?;
        let place = (&wanted.project, &wanted.repository, &wanted.target);
        let launches = self.launches_to(agent, place).await?;
        let (policy_revision, origin, destination) =
            launches.ok_or_else(|| refused(NOT_ENROLLED))?;
        let scope = OperationScope {
            target: wanted.target.clone(),
            project: wanted.project.clone(),
            repository: wanted.repository.clone(),
            place: permission.action.place(&wanted.provider),
            permission,
            logs: wanted.logs,
            destination,
            origin,
            policy_revision,
        };
        let replaces = self.rule_for_slot_of(agent, &scope).await?;
        PermissionTerms::new(scope, replaces)
    }

    /// Approve the pending request `id` behind `token`, for a permission, by saving the rule
    /// of `plan`: the request, the rule and the audit entries are one commit, made only if the
    /// passkey of `assertion` is still enrolled.
    ///
    /// # Errors
    /// Those of [`Requests::mark_approved`]. Nothing changes then.
    pub(crate) async fn approve_permission(
        &self,
        token: &str,
        id: &Id,
        plan: RulePlan,
        assertion: Assertion,
    ) -> Result<(), RequestError> {
        let this = self.clone();
        let (hash, id) = (sha256_hex(token), id.clone());
        detached(&self.background, async move {
            let _change = this.recorded_change.lock().await;
            let now = this.clock.now();
            // Checked here so an approval that cannot apply writes nothing.
            let (found, _) = this.approvable(&hash, now).await?;
            if found != id {
                return Err(RequestError::Internal("a token changed its request"));
            }
            let prepared = PreparedPermission::new(id, &hash, &plan, now)?;
            let (mut tx, passkey, events) = assertion
                .begin_recorded(&this.audit, &this.pool, |passkey| prepared.entries(passkey))
                .await?;
            prepared.apply(&mut tx, &passkey, this.clock.now()).await?;
            commit_recorded(&this.audit, tx, events).await?;
            this.bus.publish(prepared.id());
            Ok(())
        })
        .await
    }

    /// The state of the approved request `id` for a permission, as its agent is told it: that
    /// of the rule which the approval saved, as it is now.
    ///
    /// # Errors
    /// Storage failures, and [`RequestError::Corrupt`] if the approval has no rule.
    pub(in crate::requests) async fn approved_permission(
        &self,
        id: &Id,
    ) -> Result<RequestStatus, RequestError> {
        let rule: Option<String> = sqlx::query_scalar(
            "SELECT rule_id FROM automatic_decisions
                 WHERE request_id = $1 AND grant_id IS NULL AND operation IS NULL",
        )
        .bind(id.as_str())
        .fetch_optional(&self.pool)
        .await?;
        let rule = rule.and_then(|rule| rule.parse().ok()).ok_or_else(|| {
            RequestError::Corrupt("an approved permission has no rule".to_owned())
        })?;
        let rule = match self.automatic_rule(&rule).await {
            Ok(rule) => rule,
            // The owner removed it.
            Err(RequestError::NotFound) => return Ok(RequestStatus::Revoked),
            Err(error) => return Err(error),
        };
        Ok(if rule.state != ENABLED {
            RequestStatus::Revoked
        } else if rule.ended(self.clock.now()) {
            RequestStatus::Expired
        } else {
            RequestStatus::Allowed {
                until: rule.scope.expires_at,
            }
        })
    }
}
