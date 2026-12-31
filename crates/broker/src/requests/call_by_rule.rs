//! The calls of trusted apps that an automatic rule approves, and saving such a rule with the
//! approval of a call. A rule takes the place of the owner's answer and of nothing else: the launch,
//! the role of the app and what its project is enrolled for are read again in the transaction that
//! approves, as when the owner does it.

use sqlx::Row as _;
use sqlx::postgres::PgRow;
use warden_broker_proto::launch::call::{CallAccess, Decided};
use warden_broker_proto::operation::{Digest, Operation};
use warden_broker_proto::{Access, CreateRequest, Id, fingerprint};

use super::automatic::{CallScope, Rule, RuleInput, RulePlan, RuleTarget, store_decision};
use super::call::Named;
use super::call_approval::{NOT_ENROLLED, destination_of, end_overtaken, standing};
use super::insert::created_event;
use super::operation::slot;
use super::transition::detached;
use super::{
    ActingApp, Destination, PendingView, RequestError, Requests, WriteTx, begin_recorded,
    commit_recorded,
};
use crate::AppState;
use crate::launcher::enrolment::{self, Enrolment};
use crate::launcher::words::summary;
use crate::operation::{Ledger, Origin, approved_by_rule, principal};

fn refused(why: &str) -> RequestError {
    RequestError::Rejected(why.to_owned())
}

/// A call that a rule covers, and that goes where the rule says.
pub(super) struct Covered {
    pub(super) rule: Rule,
    pub(super) app: ActingApp,
    pub(super) named: Named,
    pub(super) access: CallAccess,
    pub(super) request: CreateRequest,
    pub(super) op: Operation,
}

/// The request of a call that never waits, as something approves it when the app asks.
pub(super) struct ApprovedAtOnce<'a> {
    pub(super) id: &'a Id,
    /// In place of the hash of a link's token, as nobody gets a link.
    pub(super) hash: &'a str,
    /// The approver device that answered for it, for History.
    pub(super) device: Option<&'a Id>,
    pub(super) app: &'a ActingApp,
    pub(super) named: &'a Named,
    pub(super) request: &'a CreateRequest,
    pub(super) op: &'a Operation,
}

impl ApprovedAtOnce<'_> {
    /// Store it in `tx`, at `now`.
    pub(super) async fn insert(&self, tx: &mut WriteTx, now: i64) -> Result<(), RequestError> {
        let scope = self.op.scope();
        let who = principal(&scope.principal);
        sqlx::query(
            "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, approval_token_hash, \
                                   status, created_at, decided_at, expires_at, launcher_app, \
                                   call_nonce, call_description, approver_device_id) \
             VALUES ($1, $2, $3, $4, $5, $6, 'approved', $7, $7, $8, $9, $10, $11, $12)",
        )
        .bind(self.id.as_str())
        .bind(&who)
        .bind(fingerprint(&self.app.name.signer(), self.request).as_str())
        .bind(slot(&who, &scope.operation))
        .bind(serde_json::to_string(self.request)?)
        .bind(self.hash)
        .bind(now)
        .bind(scope.end_before)
        .bind(self.app.id.as_str())
        .bind(self.named.nonce.as_str())
        .bind(self.named.description.as_str())
        .bind(self.device.map(Id::as_str))
        .execute(&mut **tx)
        .await?;
        Ok(())
    }
}

impl Requests {
    /// Store the call and approve it by its rule, in one commit with the entries for both. Nobody is
    /// asked or told. `None`, with nothing stored, if the rule stands no more.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] if what let the app ask does not hold any more; storage failures.
    pub(super) async fn approve_covered(
        &self,
        state: &AppState,
        call: Covered,
    ) -> Result<Option<Decided>, RequestError> {
        let (this, state) = (self.clone(), state.clone());
        detached(&self.background, async move {
            this.approve_covered_now(&state, &call).await
        })
        .await
    }

    async fn approve_covered_now(
        &self,
        state: &AppState,
        call: &Covered,
    ) -> Result<Option<Decided>, RequestError> {
        let Covered {
            rule,
            app,
            named,
            access,
            request,
            op,
        } = call;
        let id = Id::random();
        let (scope, signer) = (op.scope(), app.name.signer());
        let (version, fp) = ((&rule.id, rule.revision), fingerprint(&signer, request));
        let subject = summary(access);
        let mut events = vec![
            created_event(&id, &signer, Some(app), &fp, &subject, request, false),
            approved_by_rule(op, &id, version),
        ];
        let _change = self.recorded_change.lock().await;
        let mut tx = begin_recorded(&self.audit, &self.pool, &events).await?;
        let now = self.clock.now();
        let Some(approver) = rule.standing(&mut tx, now).await? else {
            return Ok(None);
        };
        let saved = match &rule.scope.target {
            RuleTarget::Call(saved) if saved.covers(access.into()) => saved,
            RuleTarget::Call(_)
            | RuleTarget::Installation { .. }
            | RuleTarget::Github(_)
            | RuleTarget::Exact(_)
            | RuleTarget::Releases(_)
            | RuleTarget::Operation(_) => {
                return Err(RequestError::Internal("a rule for another call"));
            }
        };
        // The digest that the operation is bound to was made of the one that the rule names.
        let revision = standing(&mut tx, (op, access), &saved.destination, now).await?;
        // A rule for fetching rests on another permission than the list before a push does.
        let enrolment = enrolment::read(&mut tx, &access.app, &access.project).await?;
        if !enrolment.is_some_and(|enrolment| saved.is_enrolled(&enrolment, access.into())) {
            return Ok(None);
        }
        ApprovedAtOnce {
            id: &id,
            // History and the limits tell by this that a rule decided. No link has it as its token.
            hash: &format!("automatic:{id}"),
            device: None,
            app,
            named,
            request,
            op,
        }
        .insert(&mut tx, now)
        .await?;
        let origin = Origin::Call {
            request: &id,
            revision,
        };
        let use_before = Ledger::new(state)
            .approve_call_in(&mut tx, op, origin, &approver)
            .await?;
        store_decision(&mut tx, &id, version, &scope.operation).await?;
        let overtaken = end_overtaken(&mut tx, &scope.nonce, now).await?;
        events.extend(overtaken.events);
        commit_recorded(&self.audit, tx, events).await?;
        for ended in &overtaken.requests {
            self.publish_ended(ended);
        }
        tracing::info!(request = %id, rule = %rule.id, "the call of an app approved by a rule");
        Ok(Some(Decided::Approved {
            operation: scope.operation.clone(),
            request: id,
            rule: Some(rule.id.clone()),
            use_before,
        }))
    }

    /// The plan of the rule that the owner makes of the waiting call in `view`, as `input` says. A
    /// rule that covers the same is replaced, whatever its state is.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] if the call could not be approved now, or the rule is not on offer
    /// for it; failures of the backend and of storage.
    pub(crate) async fn prepare_call_rule(
        &self,
        state: &AppState,
        input: &RuleInput,
        view: &PendingView,
    ) -> Result<RulePlan, RequestError> {
        let (Access::Call(access), Destination::Call(held)) =
            (&view.request.access, &view.destination)
        else {
            return Err(refused("choose how far a rule reaches only for a launcher"));
        };
        let reach = input.reach;
        let reach = reach.ok_or_else(|| refused("choose how far the rule reaches"))?;
        let destination = destination_of(state, held, access).await?;
        let now = self.clock.now();
        let (enrolment, newest) = self
            .enrolled_for((&held.op, access), &destination, now)
            .await?;
        let covered = CallScope::of(access, reach, (&enrolment, newest), destination)
            .ok_or_else(|| refused("a rule for this call cannot reach that far"))?;
        self.plan_for_app(covered, view.agent.clone(), input.expires_at, now)
            .await
    }

    /// What the project of the waiting call `op`, which its request stores as `access`, is enrolled
    /// for at `now`, and the newest revision of its app from before that was read.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] if the call could not be approved now for `destination`; storage
    /// failures.
    pub(super) async fn enrolled_for(
        &self,
        (op, access): (&Operation, &CallAccess),
        destination: &Digest,
        now: i64,
    ) -> Result<(Enrolment, i64), RequestError> {
        let mut conn = self.pool.acquire().await?;
        standing(&mut conn, (op, access), destination, now).await?;
        // First, so that what is enrolled between the two reads is not in a rule within one
        // repository.
        let newest = enrolment::newest(&mut conn, &access.app).await?;
        let enrolment = enrolment::read(&mut conn, &access.app, &access.project).await?;
        enrolment.zip(newest).ok_or_else(|| refused(NOT_ENROLLED))
    }
}

/// SQL for the ID of the rule that approved the request `r`, or null if the owner decided about it,
/// also if that saved a rule.
macro_rules! rule_of_call {
    () => {
        "(SELECT d.rule_id FROM automatic_decisions d
          WHERE d.request_id = r.id AND starts_with(r.approval_token_hash, 'automatic:'))"
    };
}
pub(super) use rule_of_call;

/// What [`rule_of_call`] found in the column `rule_id` of `row`.
///
/// # Errors
/// Storage failures, and an ID that cannot be read.
pub(super) fn rule_of(row: &PgRow) -> Result<Option<Id>, RequestError> {
    let rule: Option<String> = row.try_get("rule_id")?;
    let rule = rule.map(|rule| rule.parse()).transpose();
    rule.map_err(|_| RequestError::Corrupt("the ID of a rule cannot be read".to_owned()))
}
