//! A call through `warden launch` as an ordinary request. Its bytes are held in memory only,
//! under the id of the request, until the request ends or the call is over: the database
//! keeps what [`OperationAccess`] holds and the digest that commits to the rest.

use std::fmt::Display;
use std::sync::Arc;

use sqlx::Row as _;
use warden_broker_proto::launch;
use warden_broker_proto::launch::call::CallAccess;
use warden_broker_proto::operation::{Operation, OperationAccess, Principal};
use warden_broker_proto::{
    Access, AgentName, AutomaticApproval, CreateRequest, CreatedResponse, Goal, Id, RequestStatus,
    Window, fingerprint,
};

use super::approve::approve_row;
use super::automatic::{PreparedRules, Rule, RulePlan, store_decision};
use super::insert::{Attached, Call};
use super::limits::Place;
use super::revocation::{commit_ending, end_access};
use super::transition::detached;
use super::{
    LinkHash, MAX_PENDING_SECS, RequestError, Requests, Scope, approval_token, begin,
    begin_recorded, commit_recorded, over_by, parse,
};
use crate::AppState;
use crate::api::launch::Review;
use crate::approver::Proof;
use crate::audit::{AuditEvent, Log};
use crate::notify::doorbell;
use crate::operation::permission::summary;
use crate::operation::{
    EndedBy, Ledger, Status, approved_by_rule, approved_event, principal, status_of_request,
};

/// What the owner is told of a call whose bytes are gone.
const NOT_HELD: &str = "The broker does not hold this call any more, so it cannot be approved. \
                        The agent can ask again.";

/// Whether a request was refused for `why` because the broker does not hold its call.
pub(crate) fn is_not_held(why: &str) -> bool {
    [NOT_HELD, super::app_call::NOT_HELD].contains(&why)
}

/// What whoever asked for a call is told once it was approved. It gets no grant, so the status
/// `approved`, which has one, cannot say it.
pub(super) struct Told {
    /// While the call can still be sent.
    waits: &'static str,
    /// Once the approval was used, which comes just before the call is sent. What became of it
    /// follows, in the words of History.
    used: &'static str,
}

/// For the agent whose `warden launch` asked.
pub(super) const TOLD_AGENT: Told = Told {
    waits: "this call was approved, which gives no grant: only the `warden launch` that asked for \
            it can use the approval",
    used: "this call was approved, which gives no grant, and `warden launch` used the approval.",
};

/// For the trusted app that asked.
pub(super) const TOLD_APP: Told = Told {
    waits: "this call was approved, which gives no grant: only the trusted app that asked for it \
            can use the approval",
    used: "this call was approved, which gives no grant, and the trusted app used the approval.",
};

/// SQL for whether a row of `requests` is for a call: whether [`slot`] made its slot.
macro_rules! is_operation {
    () => {
        "(starts_with(dedupe_key, agent || '|operation|') IS TRUE)"
    };
}
pub(super) use is_operation;

/// SQL for whether a row of `requests` is for a call that a rule approved, of which there can be
/// a million. The index `requests_counted` holds the rows for which this `IS NOT TRUE`, and
/// PostgreSQL uses it only for a query with the same words.
macro_rules! is_call_of_rule {
    () => {
        "(starts_with(approval_token_hash, 'automatic:') \
          AND starts_with(dedupe_key, agent || '|operation|'))"
    };
}
pub(super) use is_call_of_rule;

/// The request of agent `$1` in slot `$3`, which is for operation `$4` and was made after `$2`.
/// An approved one is found by its row in the ledger, and any other among the requests that no
/// rule approved, so that this reads none of the calls of rules.
pub(super) const REQUEST_OF_OPERATION: &str = concat!(
    "SELECT id, status, expires_at, body FROM requests \
     WHERE id = (SELECT request_id FROM proxy_operations WHERE operation = $4) \
       AND dedupe_key = $3 \
     UNION ALL \
     SELECT id, status, expires_at, body FROM requests \
     WHERE ",
    is_call_of_rule!(),
    " IS NOT TRUE AND agent = $1 AND created_at > $2 AND dedupe_key = $3 \
     LIMIT 1"
);

/// What let a call read the secret backend, before which one of these is taken.
pub(crate) enum Admission {
    /// A rule that was charged for it, and approves it.
    Rule(Box<Rule>),
    /// A place among the agent's requests: it asks the owner.
    Place(Place),
}

/// The slot of the request for operation `id` of `asker`, as the column `agent` has it: the name of
/// an agent, or how the ledger names a trusted app. Each operation has its own, and
/// [`is_operation`] tells it from the slots of other requests.
pub(super) fn slot(asker: &impl Display, id: &Id) -> String {
    format!("{asker}|operation|{id}")
}

/// What a launcher is told of a request for a call whose stored `status` is not `approved`: from
/// then on the ledger says it. `None` for a status that no request has.
pub(crate) fn status_unless_approved(status: &str) -> Option<launch::Status> {
    match status {
        "pending" => Some(launch::Status::Pending),
        "denied" => Some(launch::Status::Denied),
        "expired" => Some(launch::Status::Expired),
        // Also when the owner could not be told of it.
        "cancelled" | "error" => Some(launch::Status::Cancelled),
        "revoked" => Some(launch::Status::Revoked),
        _ => None,
    }
}

/// Whether `call`, which a request of a trusted app stores, is the one that `op` is for: the same
/// bytes, for the same launch. Its digest is of those bytes and not of the operation, unlike that
/// of an [`OperationAccess`].
fn is_call_of(call: &CallAccess, op: &Operation) -> bool {
    let scope = op.scope();
    call.digest == *op.request()
        && scope.principal == Principal::Launcher(call.app.clone())
        && scope.generation == call.generation
        && scope.session == call.session
        && scope.project == call.project
        && scope.repository == call.repository
}

impl Requests {
    /// Store a request of `agent` for the call in `review`, which `access` describes. A rule
    /// that let it in approves it at once if it still stands. Else the owner is notified in
    /// the background.
    ///
    /// # Errors
    /// [`RequestError::Limited`]; [`RequestError::Rejected`] if the launch ended or has a
    /// deployment already; storage failures. The review is not kept then.
    pub(crate) async fn create_operation(
        &self,
        state: &AppState,
        agent: &AgentName,
        access: OperationAccess,
        goal: &Goal,
        review: Review,
        admission: Admission,
    ) -> Result<CreatedResponse, RequestError> {
        let (this, state) = (self.clone(), state.clone());
        let agent = agent.clone();
        let subject = summary(&access);
        let request = CreateRequest {
            goal: goal.clone(),
            access: Access::Operation(Box::new(access)),
            // Every request has a window. This one's has no meaning and is never shown.
            window: Window::M15,
            session: None,
            link: None,
        };
        // Insert and ring as one detached unit, as for any other request.
        detached(&self.background, async move {
            let id = Id::random();
            this.reviews.insert(&id, review)?;
            let stored = this
                .decide_or_ask(&state, &agent, &request, &subject, &id, admission)
                .await;
            if let Err(e) = &stored {
                this.reviews.end(&id);
                if let RequestError::Limited(refusal) = e {
                    this.record_refusal(&agent, *refusal).await;
                }
            }
            stored
        })
        .await
    }

    /// Store the request `id` for a held call: approved by the rule that let it in, or waiting
    /// for the owner.
    async fn decide_or_ask(
        &self,
        state: &AppState,
        agent: &AgentName,
        request: &CreateRequest,
        subject: &str,
        id: &Id,
        admission: Admission,
    ) -> Result<CreatedResponse, RequestError> {
        let place = match admission {
            Admission::Place(place) => place,
            Admission::Rule(rule) => {
                let approved = self.approve_by_rule(state, &rule, request, subject, id);
                if let Some(approved) = approved.await? {
                    return Ok(approved);
                }
                // The rule was stopped meanwhile, so this counts like any request that asks
                // the owner.
                self.reserve_place(agent).await?
            }
        };
        self.store_operation(agent, request, subject, id, place)
            .await
    }

    /// Store the request `id` for a held call and approve it by `rule`, in one commit with
    /// the entries for both, as an approval of the owner does it. `None`, with nothing
    /// stored, if the rule stands no more. It takes no place among the agent's requests, as
    /// nobody is asked: the rule was charged for it.
    async fn approve_by_rule(
        &self,
        state: &AppState,
        rule: &Rule,
        request: &CreateRequest,
        subject: &str,
        id: &Id,
    ) -> Result<Option<CreatedResponse>, RequestError> {
        let agent = &rule.scope.agent;
        let review = self.held(id)?;
        let scope = review.op.scope();
        let slot = slot(agent, &scope.operation);
        let fp = fingerprint(agent, request);
        let version = (&rule.id, rule.revision);
        let events = vec![
            AuditEvent::RequestCreated {
                id: id.clone(),
                agent: agent.clone(),
                app_id: None,
                fingerprint: fp.clone(),
                summary: format!("{subject} once: {}", request.goal),
                session: None,
                by: None,
            },
            approved_by_rule(&review.op, id, version),
        ];
        let _change = self.recorded_change.lock().await;
        let mut tx = begin_recorded(&self.audit, &self.pool, &events).await?;
        let now = self.clock.now();
        let Some(approver) = rule.standing(&mut tx, now).await? else {
            return Ok(None);
        };
        // History and the request limits tell by this that a rule decided. No link has it as
        // its token.
        let hash = format!("automatic:{id}");
        sqlx::query(
            "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, \
                                   approval_token_hash, status, created_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7, $8)",
        )
        .bind(id.as_str())
        .bind(agent.as_str())
        .bind(fp.as_str())
        .bind(&slot)
        .bind(serde_json::to_string(request)?)
        .bind(&hash)
        .bind(now)
        .bind(review.waits_until)
        .execute(&mut *tx)
        .await?;
        approve_row(&mut tx, id, &hash, None, now).await?;
        let live_until = Ledger::new(state)
            .approve_in(&mut tx, id, &review, &approver, rule.scope.expires_at)
            .await?;
        store_decision(&mut tx, id, version, &scope.operation).await?;
        commit_recorded(&self.audit, tx, events).await?;
        review.approved_until(live_until);
        Ok(Some(CreatedResponse {
            id: id.clone(),
            fingerprint: fp,
            created: Some(true),
            automatic: Some(AutomaticApproval::Granted),
            expires_at: None,
        }))
    }

    /// The call that is held for request `id`, which is being stored.
    fn held(&self, id: &Id) -> Result<Arc<Review>, RequestError> {
        let review = self.reviews.get(id);
        review.ok_or(RequestError::Internal("a call was not held"))
    }

    async fn store_operation(
        &self,
        agent: &AgentName,
        request: &CreateRequest,
        subject: &str,
        id: &Id,
        place: Place,
    ) -> Result<CreatedResponse, RequestError> {
        let token = approval_token()?;
        let link = self.approval_link(&token)?;
        let review = self.held(id)?;
        let scope = review.op.scope();
        let attached = Attached {
            place: Some(place),
            call: Some(Call {
                request: id,
                generation: &scope.generation,
                waits_until: review.waits_until,
            }),
            ..Attached::default()
        };
        let slot = slot(agent, &scope.operation);
        let change = self.recorded_change.lock().await;
        let created = self
            .insert(agent, request, subject, &slot, &token, attached)
            .await?;
        drop(change);
        self.spawn_notify(vec![id.clone()], doorbell(agent, subject, request, link));
        Ok(created)
    }

    /// The call that request `id` asks for as `access`.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] if its bytes are not held any more, and
    /// [`RequestError::Corrupt`] if they are not the ones of the request.
    pub(super) fn call_of(
        &self,
        id: &Id,
        access: &OperationAccess,
    ) -> Result<Arc<Review>, RequestError> {
        let review = self
            .reviews
            .get(id)
            .ok_or_else(|| RequestError::Rejected(NOT_HELD.to_owned()))?;
        if review.op.digest() != access.digest {
            return Err(RequestError::Corrupt(
                "a request does not match its call".to_owned(),
            ));
        }
        Ok(review)
    }

    /// The request for exactly `op` and its stored status, or `None` if there is none, as
    /// for a step of a deployment.
    ///
    /// # Errors
    /// Storage failures.
    pub(crate) async fn operation_request(
        &self,
        op: &Operation,
    ) -> Result<Option<(Id, String)>, RequestError> {
        let Some((id, status, expires_at)) = self.operation_row(op).await? else {
            return Ok(None);
        };
        if status == "pending" && expires_at <= self.clock.now() {
            self.expire_due(Scope::Request(id)).await?;
            let row = self.operation_row(op).await?;
            return Ok(row.map(|(id, status, _)| (id, status)));
        }
        Ok(Some((id, status)))
    }

    async fn operation_row(
        &self,
        op: &Operation,
    ) -> Result<Option<(Id, String, i64)>, RequestError> {
        let scope = op.scope();
        let asker = match &scope.principal {
            Principal::Agent(agent) => agent.to_string(),
            Principal::Delegate(_) => return Ok(None),
            Principal::Launcher(_) => principal(&scope.principal),
        };
        // The bound on the time keeps the lookup short. It allows for a clock set back.
        let row = sqlx::query(REQUEST_OF_OPERATION)
            .bind(&asker)
            .bind(scope.issued.saturating_sub(i64::from(MAX_PENDING_SECS)))
            .bind(slot(&asker, &scope.operation))
            .bind(scope.operation.as_str())
            .fetch_optional(&self.pool)
            .await?;
        let Some(row) = row else { return Ok(None) };
        let request: CreateRequest = serde_json::from_str(row.try_get("body")?)?;
        let is_its_own = match &request.access {
            Access::Operation(access) => access.digest == op.digest(),
            Access::Call(call) => is_call_of(call, op),
            _ => false,
        };
        if !is_its_own {
            return Ok(None);
        }
        Ok(Some((
            parse(&row, "id")?,
            row.try_get("status")?,
            row.try_get("expires_at")?,
        )))
    }

    /// Approve the pending request `id` behind `link` for the one call in `review`: the
    /// request, its row in the ledger and the audit entry are one commit, made only if the
    /// passkey of `assertion` is still enrolled. With `rules` that commit saves its one rule
    /// too, which then stands behind the call.
    ///
    /// # Errors
    /// Those of [`Requests::mark_approved`]; [`RequestError::Rejected`] if the launch ended
    /// or the call can no longer be sent. Nothing changes then.
    pub(crate) async fn approve_operation(
        &self,
        state: &AppState,
        link: &LinkHash,
        id: &Id,
        review: Arc<Review>,
        proof: impl Into<Proof>,
        rules: Option<RulePlan>,
    ) -> Result<(), RequestError> {
        let (this, state, proof) = (self.clone(), state.clone(), proof.into());
        let (link, id) = (link.clone(), id.clone());
        detached(&self.background, async move {
            let hash = link.as_str();
            let _change = this.recorded_change.lock().await;
            // Checked here so an approval that cannot apply writes nothing.
            let (found, _) = this.approvable(hash, this.clock.now()).await?;
            if found != id {
                return Err(RequestError::Internal("a token changed its request"));
            }
            proof.check_device(&id, || false)?;
            let prepared = rules.as_ref().map(PreparedRules::new).transpose()?;
            let (mut tx, enrolled, events) = proof
                .begin_recorded((&this.audit, &this.pool), &*this.clock, |approver| {
                    let rules = prepared.iter().flat_map(|rules| rules.events(approver));
                    std::iter::once(approved_event(&review.op, &id, approver))
                        .chain(rules)
                        .collect()
                })
                .await?;
            let now = this.clock.now();
            approve_row(&mut tx, &id, hash, enrolled.approver().device_id(), now).await?;
            let live_until = Ledger::new(&state)
                .approve_in(&mut tx, &id, &review, enrolled.approver(), None)
                .await?;
            if let Some(prepared) = &prepared {
                prepared.store(&mut tx, &enrolled, now).await?;
                let operation = &review.op.scope().operation;
                prepared.link_operation(&mut tx, &id, operation).await?;
            }
            commit_recorded(&this.audit, tx, events).await?;
            review.approved_until(live_until);
            this.bus.publish(&id);
            Ok(())
        })
        .await
    }

    /// The state of request `id` for a call, which the owner approved, as whoever asked is `told`
    /// it. A call that was not sent and can no longer be is `expired` or `revoked`. A deployment
    /// that the owner or a restart ended after its plan was answered is `revoked` too. The rest
    /// is an `error` whose message says it: `approved` has a grant, and an earlier client knows
    /// no other word.
    ///
    /// # Errors
    /// Storage failures, and [`RequestError::Corrupt`] if the approval has no record.
    pub(super) async fn approved_call(
        &self,
        id: &Id,
        told: &Told,
    ) -> Result<RequestStatus, RequestError> {
        let no_record = || RequestError::Corrupt("an approved call has no record".to_owned());
        let status = status_of_request(&self.pool, &*self.clock, id).await?;
        Ok(match status.ok_or_else(no_record)? {
            Status::Approved => RequestStatus::Error {
                message: told.waits.to_owned(),
            },
            Status::Uncertain | Status::Completed | Status::NeverSent(_) => {
                let became = self.call_words(id).await?.ok_or_else(no_record)?;
                RequestStatus::Error {
                    message: format!("{} {became}", told.used),
                }
            }
            Status::Expired => RequestStatus::Expired,
            Status::Revoked => RequestStatus::Revoked,
        })
    }

    /// End `op`, which request `id` is for, as its command stopped waiting: see
    /// [`Ledger::abandon`]. Does nothing to one that was sent or is over.
    ///
    /// # Errors
    /// Storage failures.
    pub(crate) async fn abandon_operation(
        &self,
        state: &AppState,
        id: &Id,
        op: &Operation,
    ) -> Result<(), RequestError> {
        let (this, state) = (self.clone(), state.clone());
        let (id, op) = (id.clone(), op.clone());
        detached(&self.background, async move {
            if Ledger::new(&state).abandon(&id, &op).await? {
                this.publish_ended(&id);
            }
            Ok(())
        })
        .await
    }

    /// Cancel, as the broker starts, every request for a call: its bytes are gone, so nobody
    /// could review it. Returns how many there were. Part of [`Ledger::end_lost_calls`].
    ///
    /// # Errors
    /// Storage failures.
    pub(crate) async fn cancel_lost_operations(&self) -> Result<usize, RequestError> {
        // One that is over already says so.
        self.expire_due(Scope::All).await?;
        end_access(&self.audit, |log| self.cancel_lost_once(log)).await
    }

    async fn cancel_lost_once(&self, log: Log) -> Result<usize, RequestError> {
        let by = EndedBy::BrokerRestarted.as_str();
        let now = self.clock.now();
        let mut tx = begin(&self.pool).await?;
        let rows = sqlx::query(concat!(
            "UPDATE requests SET status = 'cancelled', ended_by = $1, decided_at = $2 \
             WHERE status = 'pending' AND expires_at > $3 AND ",
            is_operation!(),
            " RETURNING id"
        ))
        .bind(by)
        .bind(now)
        .bind(over_by(now))
        .fetch_all(&mut *tx)
        .await?;
        if rows.is_empty() {
            return Ok(0);
        }
        let events = rows
            .iter()
            .map(|row| {
                parse(row, "id").map_or_else(
                    |_| AuditEvent::Error {
                        context: "start".to_owned(),
                        message: "a request for a call was cancelled, but its id is damaged"
                            .to_owned(),
                    },
                    |id| AuditEvent::RequestEnded {
                        id,
                        by: by.to_owned(),
                    },
                )
            })
            .collect();
        let entries = commit_ending(&log, tx, events, now).await?;
        self.settle_entries(&entries).await;
        Ok(rows.len())
    }
}
