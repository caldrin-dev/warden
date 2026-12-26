//! A call through `warden launch` as an ordinary request. Its bytes are held in memory only,
//! under the id of the request, until the request ends or the call is over: the database
//! keeps what [`OperationAccess`] holds and the digest that commits to the rest.

use std::sync::Arc;

use sqlx::Row as _;
use warden_broker_proto::operation::{Operation, OperationAccess, Principal};
use warden_broker_proto::{
    Access, AgentName, AutomaticApproval, CreateRequest, CreatedResponse, Goal, Id, RequestStatus,
    Window, fingerprint,
};

use super::automatic::{PreparedRules, Rule, RulePlan, store_decision};
use super::decide::approve_row;
use super::insert::{Attached, Call};
use super::limits::{self, Place};
use super::revocation::{commit_ending, end_access};
use super::transition::detached;
use super::{
    MAX_PENDING_SECS, RequestError, Requests, Scope, WriteTx, approval_token, begin,
    begin_recorded, commit_recorded, parse, sha256_hex,
};
use crate::AppState;
use crate::api::launch::Review;
use crate::approval::passkeys::Assertion;
use crate::audit::{AuditEvent, Log};
use crate::notify::doorbell;
use crate::operation::{Ledger, Status, approved_by_rule, approved_event, status_of_request};

/// Why the requests of a closed launch are cancelled.
const LAUNCH_ENDED: &str = "the launch ended";

/// Why the requests for calls that wait when the broker starts are cancelled.
const RESTARTED: &str = "the broker restarted";

/// What the owner is told of a call whose bytes are gone.
const NOT_HELD: &str = "the broker does not hold this call any more, so it cannot be approved. \
                        The agent can ask again";

/// What an agent is told of an approved call that can still be sent. It gets no grant, so the
/// status `approved`, which has one, cannot say it.
const APPROVED: &str = "the owner approved this call, which gives no grant: only the \
                        `warden launch` that asked for it can use the approval";

/// What an agent is told of a call whose approval was used, which comes just before it is
/// sent, and that has no answer: it is under way, never left the broker or lost its reply.
const UNKNOWN: &str = "the owner approved this call and `warden launch` used the approval, but \
                       its outcome is not known: it may have been carried out. It gave no grant";

/// What an agent is told of a call that the provider answered.
const ANSWERED: &str = "the owner approved this call, it was sent and the provider answered the \
                        `warden launch` that asked for it. It gave no grant";

/// SQL for whether a row of `requests` is for a call: whether [`slot`] made its slot.
macro_rules! is_operation {
    () => {
        "(starts_with(dedupe_key, agent || '|operation|') IS TRUE)"
    };
}
pub(super) use is_operation;

/// The slot of `agent`'s request for operation `id`. Each operation has its own, and
/// [`is_operation`] tells it from the slots of other requests.
fn slot(agent: &AgentName, id: &Id) -> String {
    format!("{agent}|operation|{id}")
}

impl Requests {
    /// Store a request of `agent` for the call in `review`, which `access` describes. The rule
    /// in `by_rule` approves it at once if it still stands. Else the owner is notified in the
    /// background. `place` was taken before the backend was read.
    ///
    /// # Errors
    /// [`RequestError::Limited`]; [`RequestError::Rejected`] if the launch ended or has a
    /// deployment already; storage failures. The review is not kept then.
    pub(crate) async fn create_operation(
        &self,
        agent: &AgentName,
        access: OperationAccess,
        goal: &Goal,
        review: Review,
        place: Place,
        by_rule: Option<(AppState, Rule)>,
    ) -> Result<CreatedResponse, RequestError> {
        let this = self.clone();
        let agent = agent.clone();
        let subject = access.summary();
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
            let approved = match &by_rule {
                Some(by_rule) => {
                    this.approve_by_rule(by_rule, &request, &subject, &id, place)
                        .await
                }
                None => Ok(None),
            };
            let stored = match approved {
                Ok(Some(approved)) => Ok(approved),
                Ok(None) => {
                    this.store_operation(&agent, &request, &subject, &id, place)
                        .await
                }
                Err(e) => Err(e),
            };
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

    /// Store the request `id` for a held call and approve it by the rule in `by_rule`, in one
    /// commit with the entries for both, as an approval of the owner does it. `None`, with
    /// nothing stored, if the rule stands no more.
    async fn approve_by_rule(
        &self,
        by_rule: &(AppState, Rule),
        request: &CreateRequest,
        subject: &str,
        id: &Id,
        place: Place,
    ) -> Result<Option<CreatedResponse>, RequestError> {
        let (state, rule) = by_rule;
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
        let Some(passkey) = rule.standing(&mut tx, now).await? else {
            return Ok(None);
        };
        let asker = limits::Asker::Agent(Some(place));
        limits::check(&mut tx, &self.limits, agent, asker, &slot, now).await?;
        limits::give_up(&mut tx, agent, Some(place)).await?;
        // History tells by this that a rule decided. No link has it as its token.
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
        .bind(self.pending_until(now).min(scope.dispatch_before))
        .execute(&mut *tx)
        .await?;
        approve_row(&mut tx, id, &hash, now).await?;
        Ledger::new(state)
            .approve_in(&mut tx, id, &review, &passkey, rule.scope.expires_at)
            .await?;
        store_decision(&mut tx, id, version, &scope.operation).await?;
        commit_recorded(&self.audit, tx, events).await?;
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
                ends: scope.dispatch_before,
            }),
            ..Attached::default()
        };
        let slot = slot(agent, &scope.operation);
        let change = self.recorded_change.lock().await;
        let created = self
            .insert(agent, request, subject, &slot, &token, attached)
            .await?;
        drop(change);
        self.spawn_notify(id.clone(), doorbell(agent, subject, request, link));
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
        let Principal::Agent(agent) = &scope.principal else {
            return Ok(None);
        };
        // The bound on the time lets the index find it. It allows for a clock set back.
        let row = sqlx::query(
            "SELECT id, status, expires_at, body FROM requests \
             WHERE agent = $1 AND created_at > $2 AND dedupe_key = $3",
        )
        .bind(agent.as_str())
        .bind(scope.issued.saturating_sub(i64::from(MAX_PENDING_SECS)))
        .bind(slot(agent, &scope.operation))
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else { return Ok(None) };
        let request: CreateRequest = serde_json::from_str(row.try_get("body")?)?;
        match request.access {
            Access::Operation(access) if access.digest == op.digest() => Ok(Some((
                parse(&row, "id")?,
                row.try_get("status")?,
                row.try_get("expires_at")?,
            ))),
            _ => Ok(None),
        }
    }

    /// Approve the pending request `id` behind `token` for the one call in `review`: the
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
        token: &str,
        id: &Id,
        review: Arc<Review>,
        assertion: Assertion,
        rules: Option<RulePlan>,
    ) -> Result<(), RequestError> {
        let (this, state) = (self.clone(), state.clone());
        let (hash, id) = (sha256_hex(token), id.clone());
        detached(&self.background, async move {
            let _change = this.recorded_change.lock().await;
            // Checked here so an approval that cannot apply writes nothing.
            let (found, _) = this.approvable(&hash, this.clock.now()).await?;
            if found != id {
                return Err(RequestError::Internal("a token changed its request"));
            }
            let prepared = rules.as_ref().map(PreparedRules::new).transpose()?;
            let (mut tx, passkey, events) = assertion
                .begin_recorded(&this.audit, &this.pool, |passkey| {
                    let rules = prepared.iter().flat_map(|rules| rules.events(passkey));
                    std::iter::once(approved_event(&review.op, &id, passkey))
                        .chain(rules)
                        .collect()
                })
                .await?;
            let now = this.clock.now();
            approve_row(&mut tx, &id, &hash, now).await?;
            Ledger::new(&state)
                .approve_in(&mut tx, &id, &review, passkey.id(), None)
                .await?;
            if let Some(prepared) = &prepared {
                prepared.store(&mut tx, &passkey, now).await?;
                let operation = &review.op.scope().operation;
                prepared.link_operation(&mut tx, &id, operation).await?;
            }
            commit_recorded(&this.audit, tx, events).await?;
            this.bus.publish(&id);
            Ok(())
        })
        .await
    }

    /// The state of request `id` for a call, which the owner approved, as its agent is told
    /// it. A call that was not sent and can no longer be is `expired` or `revoked`. A deployment
    /// that the owner revoked after its plan was answered is `revoked` too. The rest is an
    /// `error` whose message says it: `approved` has a grant, and an earlier client knows no
    /// other word.
    ///
    /// # Errors
    /// Storage failures, and [`RequestError::Corrupt`] if the approval has no record.
    pub(super) async fn approved_call(&self, id: &Id) -> Result<RequestStatus, RequestError> {
        let says = |message: &str| RequestStatus::Error {
            message: message.to_owned(),
        };
        match status_of_request(&self.pool, &*self.clock, id).await? {
            Some(Status::Approved) => Ok(says(APPROVED)),
            Some(Status::Uncertain) => Ok(says(UNKNOWN)),
            Some(Status::Completed) => Ok(says(ANSWERED)),
            Some(Status::Expired) => Ok(RequestStatus::Expired),
            Some(Status::Revoked) => Ok(RequestStatus::Revoked),
            None => Err(RequestError::Corrupt(
                "an approved call has no record".to_owned(),
            )),
        }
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
        let now = self.clock.now();
        let mut tx = begin(&self.pool).await?;
        let rows = sqlx::query(concat!(
            "UPDATE requests SET status = 'cancelled', error = $1, decided_at = $2 \
             WHERE status = 'pending' AND ",
            is_operation!(),
            " RETURNING id"
        ))
        .bind(RESTARTED)
        .bind(now)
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
                    |id| AuditEvent::OperationLost { id },
                )
            })
            .collect();
        let entries = commit_ending(&log, tx, events, now).await?;
        self.settle_entries(&entries).await;
        Ok(rows.len())
    }
}

/// Cancel in `tx` the pending requests of `agent`'s launch `generation`. Returns them.
///
/// # Errors
/// Storage failures.
pub(crate) async fn cancel_launch(
    tx: &mut WriteTx,
    agent: &AgentName,
    generation: &Id,
    now: i64,
) -> Result<Vec<Id>, RequestError> {
    let rows = sqlx::query(concat!(
        "UPDATE requests SET status = 'cancelled', error = $1, decided_at = $2 \
         WHERE agent = $3 AND status = 'pending' AND ",
        is_operation!(),
        " AND ",
        super::grants::access_field!("body", "generation"),
        " = $4 RETURNING id"
    ))
    .bind(LAUNCH_ENDED)
    .bind(now)
    .bind(agent.as_str())
    .bind(generation.as_str())
    .fetch_all(&mut **tx)
    .await?;
    // Nobody waits for a request whose id is damaged.
    Ok(rows
        .iter()
        .filter_map(|row| parse(row, "id").ok())
        .collect())
}
