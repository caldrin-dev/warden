//! A call that a trusted app asks for, as a request that waits for the owner. The app names each
//! call by a nonce, so that asking again for the same one asks nobody twice.
//!
//! All that the request says of the launch, its project and its labels is what the broker stored
//! when the app registered it. A rule that the owner saved for such calls can approve one in their
//! place, and then nobody is asked.

use sqlx::Row as _;
use warden_broker_proto::launch::call::{
    Call as CallShown, CallAccess, CreateCall, Decided, RefusedCall, WithoutRule,
};
use warden_broker_proto::operation::{Digest, Operation, Principal, Scope as CallScope};
use warden_broker_proto::{Access, CreateRequest, Goal, Id, Window};

use super::automatic::{AskedCall, Purpose, Rule};
use super::call_by_rule::{Covered, rule_of, rule_of_call};
use super::call_decision::{Judged, Judging, Known};
use super::call_limits::{Admitted, CallLimit, Refused};
use super::insert::{AskedBy, Attached, Call};
use super::operation::slot;
use super::passes::{Passing, pass_kind};
use super::transition::detached;
use super::{ActingApp, RequestError, Requests, Scope, approval_token, parse};
use crate::AppState;
use crate::api::launch::{AppCall, AppLaunch};
use crate::audit::AuditError;
use crate::launcher::call::Bound;
use crate::launcher::call::destination::{NoDestination, Place, Sent, destination_to_ask};
use crate::launcher::enrolment::{self, Enrolled, Enrolment};
use crate::launcher::words::summary;
use crate::load::AppLookups;
use crate::notify::doorbell;
use crate::operation::{Status, principal, status_of_request};
use crate::proxy::Refusal;
use warden_broker_proto::launch::LIVE_SECS;

/// Why there is no answer to an app that asks for a call.
#[derive(Debug, thiserror::Error)]
pub(crate) enum NotAsked {
    /// Its nonce names another call of the app, or one of anybody that was approved.
    #[error("this nonce names another call: use a new one")]
    Conflict,
    /// Its nonce names this very call, which does not wait any more.
    #[error("the call with this nonce {0}: to ask again, use a new nonce")]
    Over(String),
    /// The broker has no GitHub App to make it with.
    #[error("{}", warden_broker_proto::github_token::NOT_CONFIGURED)]
    NotConfigured,
    /// The broker has no service of that name, or it has a provider of AWS or Nomad by it.
    #[error(
        "warden has no service of this name that a launcher can call: asking again does not help"
    )]
    NoService,
    /// The broker has no SSH target of that name, or none where it can log in as that user.
    #[error(
        "warden has no SSH target of this name where it can log in as this user: asking again does \
         not help"
    )]
    NoTarget,
    /// The broker has no key that signs commits, or none that it can use.
    #[error("warden has no key that it can sign commits with: asking again does not help")]
    NoKey,
    /// The service does not take the call, whoever approves it.
    #[error("{0}")]
    NotTaken(Refusal),
    #[error(transparent)]
    Failed(#[from] RequestError),
}

impl From<NoDestination> for NotAsked {
    fn from(why: NoDestination) -> Self {
        match why {
            NoDestination::NoApp => Self::NotConfigured,
            NoDestination::NoService => Self::NoService,
            NoDestination::NoTarget => Self::NoTarget,
            NoDestination::NoKey => Self::NoKey,
            NoDestination::Refused(why) => Self::NotTaken(why),
            NoDestination::Failed(e) => RequestError::from(e).into(),
        }
    }
}

/// A call that its project may ask for by `row`, at `now`.
#[derive(Clone, Copy)]
struct Asking<'a> {
    state: &'a AppState,
    launch: &'a AppLaunch,
    /// The row of the enrolment that the ledger names.
    row: &'a Enrolled,
    call: &'a CallShown,
    access: &'a CallAccess,
    named: &'a Named,
    now: i64,
}

impl Asking<'_> {
    /// The operation that an approval of the call is of. It goes to `destination`, and nothing can
    /// be done by it after `ends`.
    fn bind(self, destination: Digest, ends: i64) -> Result<Operation, RequestError> {
        let access = self.access;
        let bound = Bound::at(destination, self.row, &access.action);
        let no_call = |_| RequestError::Internal("a call that no operation can be made of");
        let scope = CallScope {
            audience: self.state.audience.clone(),
            principal: Principal::Launcher(access.app.clone()),
            session: access.session.clone(),
            generation: access.generation.clone(),
            project: access.project.clone(),
            repository: access.repository.clone(),
            target: None,
            provider: None,
            call: Some(access.commitment(self.call).map_err(no_call)?),
            destination: bound.destination,
            authority: bound.authority,
            deployment: None,
            output: bound.output,
            operation: Id::random(),
            nonce: self.named.nonce.clone(),
            issued: self.now,
            dispatch_before: ends,
            end_before: ends,
        };
        Operation::bind_bytes(&scope, &access.digest, self.now).map_err(no_call)
    }

    /// The request for the call.
    fn request(self) -> Result<CreateRequest, RequestError> {
        let goal: Goal = self.launch.session_label().as_str().parse().map_err(|_| {
            RequestError::Corrupt("the session label of a launch is no reason".to_owned())
        })?;
        Ok(CreateRequest {
            goal,
            access: Access::Call(Box::new(self.access.clone())),
            // Every request has a window. This one's has no meaning and is never shown.
            window: Window::M15,
            session: None,
            link: None,
        })
    }
}

/// How an app names a call, and what it says of it.
#[derive(Clone)]
pub(super) struct Named {
    pub(super) nonce: Id,
    /// The SHA-256 of all of it, which tells whether a repeated nonce is for the same call.
    pub(super) description: Digest,
    /// How many bytes all of it has.
    size: usize,
}

impl Named {
    fn new(asked: &CreateCall) -> Result<Self, RequestError> {
        let all = serde_json::to_vec(asked)?;
        Ok(Self {
            nonce: asked.nonce.clone(),
            description: Digest::of(&all),
            size: all.len(),
        })
    }
}

/// A call to store.
struct NewCall {
    app: ActingApp,
    named: Named,
    admitted: Admitted,
    access: CallAccess,
    request: CreateRequest,
    held: AppCall,
}

/// Whether the database did not say that it stored what it was given, which it may have.
fn is_unconfirmed(e: &RequestError) -> bool {
    matches!(e, RequestError::Audit(cause) if AuditError::is_unconfirmed(cause))
}

/// Whether the ledger has a call with `nonce`, whoever asked for it. It takes no second one, so no
/// other call by that nonce can be approved.
pub(super) async fn is_used(
    db: impl sqlx::PgExecutor<'_>,
    nonce: &Id,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM proxy_operations WHERE nonce = $1)")
        .bind(nonce.as_str())
        .fetch_one(db)
        .await
}

impl Requests {
    /// Ask the owner for the call that `asked` describes, for the live `launch`, unless the app did
    /// so before: then this is what became of it. The caller has checked the form of `asked`, and
    /// that it is of this launch. `lookups` count what this has the backend read.
    ///
    /// # Errors
    /// [`NotAsked::Conflict`] and [`NotAsked::Over`]; [`RequestError::CallLimited`];
    /// [`RequestError::Rejected`] if the launch ended or its enrolment changed meanwhile; failures
    /// of the backend and of storage. Nobody is asked then.
    pub(crate) async fn create_call(
        &self,
        state: &AppState,
        launch: &AppLaunch,
        lookups: &AppLookups,
        asked: CreateCall,
    ) -> Result<Decided, NotAsked> {
        let app = launch.app();
        let named = Named::new(&asked)?;
        if let Some(found) = self.asked_before(&app.id, &named).await? {
            return Ok(found);
        }
        let mut conn = self.pool.acquire().await.map_err(RequestError::from)?;
        let enrolment = enrolment::read(&mut conn, &app.id, launch.project()).await?;
        drop(conn);
        let again = named.clone();
        let failure = match self
            .ask_for_call(state, launch, lookups, enrolment.as_ref(), asked, named)
            .await
        {
            Err(NotAsked::Failed(e)) => e,
            Ok(Decided::Refused { reason }) => {
                // The same call may have been asked for at the same time and have taken the last use
                // of the rule, or the nonce may name another one by now.
                let found = match reason {
                    RefusedCall::NoRule => self.asked_before(&app.id, &again).await?,
                    RefusedCall::NotEnrolled => None,
                };
                if let Some(found) = found {
                    return Ok(found);
                }
                self.record_refused_call(&app, Refused::because(reason))
                    .await;
                return Ok(Decided::Refused { reason });
            }
            done => return done,
        };
        // The same call may have been asked for at the same time, and this one was then refused for
        // its nonce or for the place that the other took.
        if !is_unconfirmed(&failure)
            && let Some(found) = self.asked_before(&app.id, &again).await?
        {
            return Ok(found);
        }
        if let RequestError::CallLimited(limit) = &failure {
            self.record_refused_call(&app, Refused::by(*limit)).await;
        }
        Err(failure.into())
    }

    /// The call of `app` with the nonce of `named`, if there is one.
    async fn asked_before(&self, app: &Id, named: &Named) -> Result<Option<Decided>, NotAsked> {
        let read = async || {
            sqlx::query(concat!(
                "SELECT r.id, r.dedupe_key, r.fingerprint, r.status, r.expires_at, \
                        r.call_description, o.live_until, ",
                rule_of_call!(),
                " AS rule_id, \
                        CASE r.status WHEN 'cancelled' THEN r.ended_by = 'nonce used' \
                            ELSE EXISTS (SELECT 1 FROM proxy_operations other \
                                         WHERE other.nonce = r.call_nonce \
                                           AND other.request_id IS DISTINCT FROM r.id) \
                            END AS is_overtaken \
                 FROM requests r LEFT JOIN proxy_operations o ON o.request_id = r.id \
                 WHERE r.launcher_app = $1 AND r.call_nonce = $2",
            ))
            .bind(app.as_str())
            .bind(named.nonce.as_str())
            .fetch_optional(&self.pool)
            .await
            .map_err(RequestError::from)
        };
        let get = |e: sqlx::Error| NotAsked::Failed(e.into());
        let mut row = match read().await? {
            Some(row) => row,
            None if is_used(&self.pool, &named.nonce).await.map_err(get)? => {
                // By a call of the app only if that was asked for and approved in between.
                read().await?.ok_or(NotAsked::Conflict)?
            }
            None => return Ok(None),
        };
        let request: Id = parse(&row, "id")?;
        let expires_at: i64 = row.try_get("expires_at").map_err(get)?;
        if expires_at <= self.clock.now() {
            self.expire_due(Scope::Request(request.clone())).await?;
            row = read().await?.ok_or(RequestError::NotFound)?;
        }
        // Looked at once: a call that is dropped after this was held when its app asked.
        let is_held = self.reviews.app_call(&request).is_some();
        // The broker drops the call right after what decided it was stored, which can be since the
        // row was read.
        if row.try_get::<&str, _>("status").map_err(get)? == "pending" && !is_held {
            row = read().await?.ok_or(RequestError::NotFound)?;
        }
        if row.try_get::<&str, _>("call_description").map_err(get)? != named.description.as_str() {
            return Err(NotAsked::Conflict);
        }
        let operation = || {
            let key: &str = row.try_get("dedupe_key").map_err(get)?;
            let operation = key.rsplit('|').next().unwrap_or_default();
            operation.parse().map_err(|_| {
                let what = "the slot of a call names no operation".to_owned();
                NotAsked::from(RequestError::Corrupt(what))
            })
        };
        match row.try_get::<&str, _>("status").map_err(get)? {
            // One that is not held was never handed out: the database did not confirm it.
            "pending" if !is_held => Err(NotAsked::Over("was not handed out".to_owned())),
            "pending" | "cancelled" if row.try_get("is_overtaken").map_err(get)? => {
                let why = "cannot be approved, as another call with it was";
                Err(NotAsked::Over(why.to_owned()))
            }
            "pending" => Ok(Some(Decided::Waiting {
                operation: operation()?,
                fingerprint: parse(&row, "fingerprint")?,
                expires_at,
                request,
            })),
            "approved" => {
                let status = status_of_request(&self.pool, &*self.clock, &request).await;
                let use_before: Option<i64> = row.try_get("live_until").map_err(get)?;
                match (status.map_err(RequestError::from)?, use_before) {
                    (Some(Status::Approved), Some(use_before)) => Ok(Some(Decided::Approved {
                        operation: operation()?,
                        request,
                        rule: rule_of(&row)?,
                        use_before,
                    })),
                    _ => Err(NotAsked::Over("cannot be sent any more".to_owned())),
                }
            }
            status => Err(NotAsked::Over(format!("does not wait any more ({status})"))),
        }
    }

    /// Have a rule approve `asked` if one covers it, and ask the owner if not, unless the app wants it
    /// refused then or its project may not ask for it by `enrolment`.
    async fn ask_for_call(
        &self,
        state: &AppState,
        launch: &AppLaunch,
        lookups: &AppLookups,
        enrolment: Option<&Enrolment>,
        asked: CreateCall,
        named: Named,
    ) -> Result<Decided, NotAsked> {
        let refused = |reason| Ok(Decided::Refused { reason });
        let app = launch.app();
        let now = self.clock.usable_now();
        let now = now.ok_or(RequestError::Internal("no clock for a call"))?;
        let judging = Judging {
            state,
            lookups,
            enrolment,
            now,
            purpose: Purpose::Ask,
        };
        let action = asked.call.action();
        let to_judge = AskedCall {
            app: &app.id,
            project: launch.project(),
            session: Some(launch.session()),
            repository: &asked.repository,
            repository_id: None,
            action: &action,
        };
        let (mut known, sent) = (Known::default(), Sent::of(&asked.call));
        let judged = self.judge(judging, &mut known, to_judge, sent).await?;
        let (row, by_rule) = match judged {
            Judged::NotEnrolled => return refused(RefusedCall::NotEnrolled),
            Judged::NoRule(row) => (row, None),
            Judged::Covered {
                by,
                rule,
                destination,
            } => (by, Some((*rule, destination))),
        };
        let access = CallAccess {
            app: app.id.clone(),
            project: launch.project().clone(),
            project_label: launch.project_label().clone(),
            repository: asked.repository,
            repository_id: row.repository_id,
            session: launch.session().clone(),
            generation: launch.generation().clone(),
            action,
            digest: asked.digest,
        };
        let asking = Asking {
            state,
            launch,
            row,
            call: &asked.call,
            access: &access,
            named: &named,
            now,
        };
        if let Some(approved) = self.by_pass(asking, judging, &mut known).await? {
            return Ok(approved);
        }
        if let Some((rule, destination)) = by_rule
            && let Some(approved) = self.by_rule(asking, rule, destination).await?
        {
            return Ok(approved);
        }
        match asked.without_rule {
            WithoutRule::Ask => self.ask_the_owner(asking, lookups).await,
            WithoutRule::Refuse => refused(RefusedCall::NoRule),
        }
    }

    /// Have the call wait for the owner, and ring, or leave that to the sweep while an approval screen
    /// reads the asks of its app. The limits come first, then the backend is read.
    async fn ask_the_owner(
        &self,
        asking: Asking<'_>,
        lookups: &AppLookups,
    ) -> Result<Decided, NotAsked> {
        let Asking {
            state,
            launch,
            row,
            call,
            access,
            named,
            now,
        } = asking;
        let app = launch.app();
        let capacity = self.reviews.reserve_app(&app.id, now, named.size);
        let capacity = capacity.ok_or(RequestError::CallLimited(CallLimit::Held))?;
        let admitted = self
            .admit_call((&app.id, launch.generation()), row.revision)
            .await?;
        let lookup = match lookups.begin(&app.id, now) {
            Ok(lookup) => lookup,
            Err(full) => {
                // Nothing was done for it, so asking again soon costs the app nothing.
                admitted.give_up();
                return Err(RequestError::CallLimited(CallLimit::Lookups(full)).into());
            }
        };
        let (action, sent) = (&access.action, Sent::of(call));
        let destination = destination_to_ask(state, &access.repository, action, sent).await;
        drop(lookup);
        let destination = destination?;
        // Nobody waits for it once its launch is over.
        let waits_until = self.pending_until(now).min(launch.end_before());
        // Even one approved at the last moment has its whole time.
        let op = asking.bind(destination.digest, waits_until.saturating_add(LIVE_SECS))?;
        let new = NewCall {
            request: asking.request()?,
            held: AppCall::new(
                op,
                call.clone(),
                destination.address,
                destination.signer,
                waits_until,
                capacity,
            ),
            app,
            named: named.clone(),
            admitted,
            access: access.clone(),
        };
        let this = self.clone();
        // Insert and ring as one detached unit, as for any other request.
        Ok(detached(&self.background, async move { this.store_call(new).await }).await?)
    }

    /// Have the owner's earlier answer approve the call, if a pass covers it. It goes before the rules,
    /// also if the app wants nobody asked. The backend is read only for a call that has a pass.
    async fn by_pass(
        &self,
        asking: Asking<'_>,
        judging: Judging<'_>,
        known: &mut Known,
    ) -> Result<Option<Decided>, NotAsked> {
        let (access, now) = (asking.access, asking.now);
        let Some(kind) = pass_kind(access, asking.call) else {
            return Ok(None);
        };
        let whose = (&access.app, &access.session);
        if !self.has_pass(whose, &kind, now).await? {
            return Ok(None);
        }
        let place = Place::of(&access.repository, &access.action);
        let found = known.at(judging, &access.app, place).await?;
        let sent = Sent::of(asking.call);
        let destination = found.destination(asking.state, &access.action, sent)?;
        let passing = Passing {
            op: asking.bind(destination.digest, now.saturating_add(LIVE_SECS))?,
            app: asking.launch.app(),
            named: asking.named.clone(),
            access: access.clone(),
            kind,
            request: asking.request()?,
        };
        Ok(self.approve_passed(asking.state, passing).await?)
    }

    /// Have `rule`, which covers the call and is for its `destination`, approve it. `None`, with
    /// nothing stored, if the rule was stopped meanwhile.
    async fn by_rule(
        &self,
        asking: Asking<'_>,
        rule: Rule,
        destination: Digest,
    ) -> Result<Option<Decided>, RequestError> {
        let ends = asking.now.saturating_add(LIVE_SECS);
        let ends = ends.min(rule.scope.expires_at.unwrap_or(i64::MAX));
        let covered = Covered {
            op: asking.bind(destination, ends)?,
            app: asking.launch.app(),
            named: asking.named.clone(),
            access: asking.access.clone(),
            request: asking.request()?,
            rule,
        };
        self.approve_covered(asking.state, covered).await
    }

    async fn store_call(&self, new: NewCall) -> Result<Decided, RequestError> {
        let id = Id::random();
        // First, so that the end of its launch finds it, or refuses to store it.
        let NewCall {
            app,
            named,
            admitted,
            access,
            request,
            held,
        } = new;
        self.reviews.insert_app(&id, held)?;
        let by = AskedBy {
            app: &app,
            nonce: &named.nonce,
            description: &named.description,
            admitted: Some(&admitted),
        };
        let stored = self.store_held_call(&id, by, &access, &request).await;
        if stored.is_ok() {
            admitted.give_up();
        } else {
            self.reviews.end(&id);
        }
        stored
    }

    async fn store_held_call(
        &self,
        id: &Id,
        by: AskedBy<'_>,
        access: &CallAccess,
        request: &CreateRequest,
    ) -> Result<Decided, RequestError> {
        let held = self.reviews.app_call(id);
        let held = held.filter(|held| held.is_stored_as(access));
        let held = held.ok_or(RequestError::Internal("a call was not held"))?;
        let scope = held.op.scope();
        let secret = approval_token()?;
        let link = self.approval_link(&secret)?;
        let is_screened = self.is_screened(&by.app.id, held.waits_until).await?;
        let attached = Attached {
            app: Some(by),
            call: Some(Call {
                request: id,
                generation: &scope.generation,
                waits_until: held.waits_until,
                is_screened,
            }),
            ..Attached::default()
        };
        let (signer, subject) = (by.app.name.signer(), summary(access));
        let slot = slot(&principal(&scope.principal), &scope.operation);
        let bell = doorbell(&signer, &subject, request, link);
        // Kept before the row is stored, as the sweep can find it from then on.
        let bell_now = if is_screened {
            held.ring_later(bell);
            None
        } else {
            Some(bell)
        };
        let change = self.recorded_change.lock().await;
        let created = self
            .insert(&signer, request, &subject, &slot, &secret, attached)
            .await?;
        drop(change);
        self.bus.publish(id);
        if let Some(bell) = bell_now {
            self.spawn_notify(vec![id.clone()], bell);
        }
        Ok(Decided::Waiting {
            operation: scope.operation.clone(),
            request: created.id,
            fingerprint: created.fingerprint,
            expires_at: created.expires_at.unwrap_or(held.waits_until),
        })
    }
}
