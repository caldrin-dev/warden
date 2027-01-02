//! A permission for the calls of `warden launch` that an agent asks for before it makes one.
//! There is no call to approve once, so approving the request saves an ordinary rule for such
//! calls, with an end or without. The request gives no grant.

use sqlx::{PgConnection, Row as _, postgres::PgRow};
use warden_broker_proto::permissions::{Answer, OperationPermission};
use warden_broker_proto::{Access, AgentName, Id, RequestStatus, Window};

use super::operation::CallType;
use super::standing::NOT_ENROLLED;
use super::{
    ENABLED, OperationScope, PreparedRules, Revoked, Rule, RulePlan, RuleScope, RuleTarget,
    enrolled_key, refused,
};
use crate::approver::display::new_rule_in_words;
use crate::approver::proof::{Approver, Enrolled, Proof};
use crate::audit::{AuditError, AuditEvent, PermissionApproved};
use crate::notify::Doorbell;
use crate::operation::permission::Permission;
use crate::requests::ahead::must_last_until;
use crate::requests::approve::approve_row;
use crate::requests::transition::detached;
use crate::requests::{LinkHash, RequestError, Requests, WriteTx, commit_recorded, sha256_hex};

/// Why there is nothing to ask the owner.
pub(super) const ALREADY_ALLOWED: &str = "a rule of the owner allows this already for all of the time you \
                               asked, so there is nothing to approve: `warden check` says until \
                               when";

/// What is wrong with an approved permission without the rule that its approval saved.
pub(in crate::requests) const NO_RULE: &str = "an approved permission has no rule";

/// What the owner is told of a rule that an approver device saved, before the words of the rule.
struct Notice {
    title: &'static str,
    advice: &'static str,
}

const SAVED: Notice = Notice {
    title: "warden: a phone saved a rule",
    advice: "If this was not you, pause the rule, remove the phone, then look at Access again.",
};

/// After a commit that the database did not confirm.
const MAY_BE_SAVED: Notice = Notice {
    title: "warden: a phone may have saved a rule",
    advice: "warden cannot tell whether the rule was saved: look under Saved rules on Access. If \
             this was not you, pause the rule if it is there, remove the phone, then look at \
             Access again.",
};

/// Refuse the request for `access` in `row` if its decision gives neither a grant nor an
/// operation, which `gives_neither` says, and it does not ask for a permission.
///
/// # Errors
/// [`RequestError::Corrupt`] then, and storage failures.
pub(in crate::requests) fn check_neither(row: &PgRow, access: &Access) -> Result<(), RequestError> {
    if row.try_get("gives_neither")? && !access.asks_ahead() {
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
    pub(crate) fn new(scope: OperationScope, replaces: Option<Rule>) -> Result<Self, RequestError> {
        let earlier = replaces.as_ref().map(|rule| {
            let end = rule.scope.expires_at;
            (&rule.id, rule.generation, rule.revision, &rule.state, end)
        });
        let digest = sha256_hex(&serde_json::to_string(&(&scope, earlier))?);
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
}

/// The calls that the version of a rule with the `stored` scope approves, or `None` if that is not a
/// readable scope for calls of `warden launch`.
pub(in crate::requests) fn approved_calls(stored: &str) -> Option<Box<OperationScope>> {
    match RuleScope::decode(stored).ok()?.target {
        RuleTarget::Operation(scope) => Some(scope),
        RuleTarget::Installation { .. }
        | RuleTarget::Github(_)
        | RuleTarget::Exact(_)
        | RuleTarget::Releases(_)
        | RuleTarget::Call(_) => None,
    }
}

/// The slot of a pending request of `agent` for `wanted`, or `None` if no call can need it.
pub(in crate::requests) fn permission_slot(
    agent: &AgentName,
    wanted: &OperationPermission,
) -> Option<String> {
    let (permission, place) = Permission::asked(wanted).ok()?;
    let call = CallType {
        target: &wanted.target,
        project: &wanted.project,
        repository: &wanted.repository,
        place: &place,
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
    /// When the rule ends, or `None` without an end.
    until: Option<i64>,
    rules: PreparedRules<'a>,
}

impl<'a> PreparedPermission<'a> {
    /// The approval of request `id`, which saves the one rule of `plan`.
    ///
    /// # Errors
    /// [`RequestError::Internal`] for a plan of another kind.
    pub(in crate::requests) fn new(
        id: Id,
        hash: &'a str,
        plan: &'a RulePlan,
    ) -> Result<Self, RequestError> {
        let [scope] = plan.scopes.as_slice() else {
            return Err(RequestError::Internal("a permission needs one rule"));
        };
        match scope.target {
            RuleTarget::Operation(_) | RuleTarget::Releases(_) => {}
            RuleTarget::Exact(_)
            | RuleTarget::Github(_)
            | RuleTarget::Installation { .. }
            | RuleTarget::Call(_) => {
                return Err(RequestError::Internal("a rule for another kind of access"));
            }
        }
        Ok(Self {
            id,
            hash,
            until: scope.expires_at,
            rules: PreparedRules::new(plan)?,
        })
    }

    pub(in crate::requests) const fn id(&self) -> &Id {
        &self.id
    }

    /// The entries of this approval by passkey `passkey_id`: which request was approved, and the
    /// rule that this saved.
    pub(in crate::requests) fn entries(&self, approver: &Approver) -> Vec<AuditEvent> {
        let writes = self.rules.writes.iter();
        let permissions = writes.map(|write| {
            AuditEvent::PermissionApproved(PermissionApproved {
                id: self.id.clone(),
                rule_id: write.id.clone(),
                revision: write.revision,
                until: self.until,
                passkey_id: approver.passkey_id().map(str::to_owned),
                approver_device_id: approver.device_id().cloned(),
            })
        });
        permissions.chain(self.rules.events(approver)).collect()
    }

    /// Mark the request approved and save its rule in `tx`, authorised by `passkey`. As an edit
    /// does, this ends what an earlier version of the rule approved, with entries in `events`.
    /// The caller passes what this returns to [`Requests::end_rule_activity`] once it committed.
    ///
    /// # Errors
    /// [`RequestError::AlreadyDecided`] if it is no longer pending, and
    /// [`RequestError::Rejected`] if the rule can no longer be saved. The caller must not commit
    /// `tx` then.
    pub(in crate::requests) async fn apply(
        &self,
        tx: &mut WriteTx,
        enrolled: &Enrolled,
        now: i64,
        events: &mut Vec<AuditEvent>,
    ) -> Result<Vec<Revoked>, RequestError> {
        approve_row(
            tx,
            &self.id,
            self.hash,
            enrolled.approver().device_id(),
            now,
        )
        .await?;
        let affected = self.rules.replace(tx, enrolled, now, events).await?;
        self.rules.link_request(tx, &self.id).await?;
        Ok(affected)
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

impl Requests {
    /// Check that the owner can be asked for `wanted` for `window`, and give what approving it saves
    /// now.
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
    ) -> Result<PermissionTerms, RequestError> {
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
        self.permission_terms(agent, wanted).await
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
        let asked = self.asked_ahead(wanted).await.map_err(|e| match e {
            // The names were right when the agent asked, and the target changed.
            RequestError::Misnamed(why) => RequestError::Rejected(why),
            e => e,
        });
        let (permission, place, _) = asked?;
        let to = (&wanted.project, &wanted.repository, &wanted.target);
        let launches = self.launches_to(agent, to, &place, &permission).await?;
        let (policy_revision, origin, destination) =
            launches.ok_or_else(|| refused(NOT_ENROLLED))?;
        let scope = OperationScope {
            target: wanted.target.clone(),
            project: wanted.project.clone(),
            repository: wanted.repository.clone(),
            place,
            permission,
            logs: wanted.logs,
            destination,
            origin,
            policy_revision,
        };
        let replaces = self.rule_for_slot_of(agent, &scope).await?;
        PermissionTerms::new(scope, replaces)
    }

    /// Approve the pending request `id` behind `link`, for a permission, by saving the rule
    /// of `plan`: the request, the rule and the audit entries are one commit, made only if the
    /// passkey of `assertion` is still enrolled. Returns the id of the rule.
    ///
    /// # Errors
    /// Those of [`Requests::mark_approved`]. Nothing changes then.
    pub(crate) async fn approve_permission(
        &self,
        link: &LinkHash,
        id: &Id,
        plan: RulePlan,
        proof: impl Into<Proof>,
    ) -> Result<Id, RequestError> {
        let (this, proof) = (self.clone(), proof.into());
        let (link, id) = (link.clone(), id.clone());
        detached(&self.background, async move {
            let hash = link.as_str();
            let _change = this.recorded_change.lock().await;
            // Checked here so an approval that cannot apply writes nothing.
            let (found, _) = this.approvable(hash, this.clock.now()).await?;
            if found != id {
                return Err(RequestError::Internal("a token changed its request"));
            }
            proof.check_device(&id, || {
                plan.scopes.iter().any(|scope| scope.target.keeps_passkey())
            })?;
            let prepared = PreparedPermission::new(id, hash, &plan)?;
            let rule = prepared.rules.rule()?;
            let (mut tx, enrolled, mut events) = proof
                .begin_recorded((&this.audit, &this.pool), &*this.clock, |approver| {
                    prepared.entries(approver)
                })
                .await?;
            let affected = prepared
                .apply(&mut tx, &enrolled, this.clock.now(), &mut events)
                .await?;
            let committed = commit_recorded(&this.audit, tx, events).await;
            // Here and not where the decision is answered: an app that hangs up does not stop it.
            this.tell_owner_of_saving(&plan, enrolled.approver(), &committed);
            committed?;
            this.end_rule_activity(affected);
            this.bus.publish(prepared.id());
            Ok(rule)
        })
        .await
    }

    /// Tell the owner of the rule of `plan` if `approver` is an approver device, unless `committed`
    /// says that it was not saved.
    pub(in crate::requests) fn tell_owner_of_saving(
        &self,
        plan: &RulePlan,
        approver: &Approver,
        committed: &Result<(), AuditError>,
    ) {
        if approver.device_id().is_none() {
            return;
        }
        match committed {
            Ok(()) => self.tell_owner_of_rule(plan, &SAVED),
            Err(e) if e.is_unconfirmed() => self.tell_owner_of_rule(plan, &MAY_BE_SAVED),
            Err(_) => {}
        }
    }

    /// Tell the owner, in the background and as `notice` says, that an approver device saved the
    /// rule of `plan`, or may have: it lasts, and whoever has the approver device could have saved
    /// it.
    fn tell_owner_of_rule(&self, plan: &RulePlan, notice: &'static Notice) {
        let this = self.clone();
        let scopes = plan.scopes.clone();
        self.background.spawn(async move {
            let mut rules = Vec::new();
            for scope in &scopes {
                let label = this.label_of(scope).await;
                rules.push(new_rule_in_words(scope, label.as_deref()));
            }
            // What to do comes first: the words of a rule end in a name that its agent chose.
            let message = format!("{} {}", notice.advice, rules.join(". "));
            let mut url = this.public_url.clone();
            if let Ok(mut path) = url.path_segments_mut() {
                path.pop_if_empty().push("grants");
            }
            let bell = Doorbell {
                title: notice.title.to_owned(),
                message,
                url,
            };
            if let Err(e) = this.notifier.ring(&bell).await {
                tracing::error!(error = %e, notice = notice.title,
                    "could not tell the owner of the rule of a phone");
            }
        });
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
            "SELECT a.id FROM automatic_decisions d JOIN automatic_rules a ON a.id = d.rule_id
                 JOIN automatic_rule_versions v ON v.rule_id = a.id AND v.revision = d.revision
                 WHERE d.request_id = $1 AND d.grant_id IS NULL AND d.operation IS NULL",
        )
        .bind(id.as_str())
        .fetch_optional(&self.pool)
        .await?;
        let rule = rule
            .and_then(|rule| rule.parse().ok())
            .ok_or_else(|| RequestError::Corrupt(NO_RULE.to_owned()))?;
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
