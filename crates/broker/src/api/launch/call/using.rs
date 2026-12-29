//! `POST /v1/launch/use/{operation}`: an app hands over the exact bytes of a call that the owner
//! approved, and the broker sends the call once.
//!
//! Until the approval is spent, every refusal leaves it as it is and sends nothing. From then on it
//! is worth nothing more, and the app is told one of three things: GitHub's answer, that the call
//! was never sent, or that nobody knows.

use std::sync::Arc;

use axum::extract::Path;
use serde_json::Value;
use sqlx::PgConnection;
use warden_broker_proto::launch::call::{CallAccess, CallAction};
use warden_broker_proto::launch::not_sent;
use warden_broker_proto::operation::{Operation, Principal, Scope};
use warden_broker_proto::{Id, launch::LIVE_SECS};

use super::super::auth::{launch_over, usable_now};
use super::{
    AppBodies, AppLaunch, AppLookups, AppState, DESCRIBE_LIMIT, Digest, Extension, Json, NamedCall,
    Refused, Request, RequestError, State, StatusCode, Told, no_call, not_now, not_told,
    unavailable,
};
use crate::launcher::call::verify::{Verified, verify};
use crate::launcher::call::{Bound, destination};
use crate::launcher::enrolment::{self, Enrolled};
use crate::launcher::lookups::in_time;
use crate::operation::{Budget, Error, Ledger, Status, Unspent, live_app_lease};
use crate::policy::PolicyError;
use crate::requests::call_outcome::NOT_PREPARED;
use crate::upstream::{app_for, send_github};

/// The longest payload that is handed over: the longest that is described.
const USE_LIMIT: usize = DESCRIBE_LIMIT;

/// The bytes of payloads that are handed over at once.
const USED_AT_ONCE: usize = 8 * USE_LIMIT;

/// The room for payloads until their calls are answered: one app has four of its own at a time.
/// Each takes the room of the longest, however short it is, as this is also what limits how many
/// calls are sent at once, and so how often the backend is read for them.
pub(in crate::api) fn used_bodies() -> AppBodies {
    AppBodies::new(USED_AT_ONCE, 4 * USE_LIMIT)
}

/// Of the bytes of an approved call.
const HANDED_OVER: Told = Told {
    invalid: "these bytes do not make the call that was approved, or they did not arrive in 15 \
              seconds: nothing was sent, and the approval can still be used",
    denied: "warden does not take this call",
};

/// The answer to an app whose call was not sent because of `why`. Its approval was not spent by
/// this.
fn not_spent(why: Unspent) -> Refused {
    let (status, code, told) = match why {
        Unspent::NotThisLaunch => return no_call(),
        Unspent::LaunchOver => return launch_over(),
        Unspent::NotApproved => (
            StatusCode::CONFLICT,
            "not_approved",
            "the owner has not approved this call: its status says where it stands".to_owned(),
        ),
        Unspent::Used => (
            StatusCode::CONFLICT,
            "conflict",
            "the approval of this call was used before, and is worth one use: its status says what \
             became of it"
                .to_owned(),
        ),
        Unspent::Ended => (
            StatusCode::CONFLICT,
            "ended",
            "the approval of this call was taken back, or the device or passkey that gave it was \
                         removed, so nothing was sent: the status of the call says which"
                            .to_owned(),
        ),
        Unspent::Late => (
            StatusCode::GONE,
            "expired",
            format!(
                "an approved call has to be used within {LIVE_SECS} seconds, so nothing was sent: \
                 to ask again, use a new nonce"
            ),
        ),
        Unspent::NotEnrolled => (
            StatusCode::FORBIDDEN,
            "not_enrolled",
            "what the project may ask for changed since this call was approved, so nothing was sent \
                         and nothing will be: to ask again, use a new nonce"
                .to_owned(),
        ),
        // The bytes were found to make the call before.
        Unspent::Changed => (
            StatusCode::CONFLICT,
            "changed",
            "the GitHub App that would make this call, or what it permits, is not what it was when \
             the call was asked for, so nothing was sent"
                .to_owned(),
        ),
        Unspent::Busy => (
            StatusCode::TOO_MANY_REQUESTS,
            "busy",
            "this launcher used as many calls of GitHub as it may in an hour: the approval can \
             still be used while it lasts"
                .to_owned(),
        ),
    };
    Refused::Coded(status, code, told)
}

/// The answer to an app whose approval the ledger did not give for sending, because of `e`.
fn not_begun(e: &Error) -> Refused {
    if let Error::Unspent(why) = e {
        return not_spent(*why);
    }
    tracing::error!(error = %e, "the use of a launcher's call was not stored");
    let why = "nothing was sent, but warden does not know whether the approval was used: the status \
               of the call says so";
    Refused::Coded(
        StatusCode::SERVICE_UNAVAILABLE,
        "unconfirmed",
        why.to_owned(),
    )
}

/// The answer to an app whose approval was spent and whose call has no answer, because of `e`.
fn not_answered(e: &Error) -> Refused {
    let (code, why) = match e {
        Error::NeverSent(status) => ("not_sent", not_sent("GitHub", *status)),
        Error::NotPrepared => ("not_sent", NOT_PREPARED.to_owned()),
        _ => (
            "uncertain",
            "warden does not know what became of this call: it may have been carried out. Never \
             send it again: look at GitHub first"
                .to_owned(),
        ),
    };
    Refused::Coded(StatusCode::BAD_GATEWAY, code, why)
}

/// The call that `named` is, if its approval can be used now. The ledger judges that again when it
/// is spent, so this only saves the work for one that cannot be.
async fn approved(state: &AppState, named: &NamedCall) -> Result<(Operation, CallAccess), Refused> {
    let found = state.requests.operation_of_call(named).await;
    let (op, access) = found
        .map_err(not_told)?
        .ok_or_else(|| not_spent(Unspent::NotApproved))?;
    let status = Ledger::new(state).status(&op).await.map_err(|e| {
        tracing::error!(error = %e, "where a launcher's call stands was not read");
        not_now()
    })?;
    let why = match status {
        Some(Status::Approved) => return Ok((op, access)),
        Some(Status::Expired) => Unspent::Late,
        Some(Status::Revoked) => Unspent::Ended,
        Some(Status::Uncertain | Status::Completed | Status::NeverSent(_)) => Unspent::Used,
        None => return Err(not_now()),
    };
    Err(not_spent(why))
}

/// What the scope of an approved call is made of again: the launch whose credential was shown, and
/// the call that the bytes make.
struct Live<'a> {
    state: &'a AppState,
    launch: &'a AppLaunch,
    app: Id,
    approved: &'a Operation,
    action: CallAction,
    call: Digest,
}

impl Live<'_> {
    /// The scope for what lets the project ask for the call now, if anything does.
    async fn at(
        &self,
        conn: &mut PgConnection,
        destination: Digest,
    ) -> Result<Option<Scope>, RequestError> {
        let enrolment = enrolment::read(conn, &self.app, self.launch.project()).await?;
        let repository = &self.approved.scope().repository;
        let row = enrolment
            .as_ref()
            .and_then(|enrolment| enrolment.covers(repository, &self.action).ok());
        Ok(row.map(|row| self.scope(row, destination)))
    }

    fn scope(&self, row: &Enrolled, destination: Digest) -> Scope {
        let bound = Bound::at(destination, row, &self.action);
        let approved = self.approved.scope();
        Scope {
            audience: self.state.audience.clone(),
            principal: Principal::Launcher(self.app.clone()),
            session: self.launch.session().clone(),
            generation: self.launch.generation().clone(),
            project: self.launch.project().clone(),
            repository: row.repository.clone(),
            target: None,
            provider: None,
            call: Some(self.call.clone()),
            destination: bound.destination,
            authority: bound.authority,
            deployment: None,
            output: bound.output,
            // These only name the approval, and say how long it may last.
            operation: approved.operation.clone(),
            nonce: approved.nonce.clone(),
            issued: approved.issued,
            dispatch_before: approved.dispatch_before,
            end_before: approved.end_before,
        }
    }

    /// The scope while the call is sent, or `None` once its launch or its enrolment is over. This is
    /// asked several times a second, so it reads the database alone and takes the destination as it
    /// was approved. That is compared with the backend right before each request.
    async fn now(&self) -> Option<Scope> {
        let mut conn = self.state.pool.acquire().await.ok()?;
        let now = self.state.clock.usable_now()?;
        let generation = self.launch.generation();
        let lease = live_app_lease(&mut conn, &self.app, generation, now).await;
        lease.ok()??;
        let destination = self.approved.scope().destination.clone();
        self.at(&mut conn, destination).await.ok()?
    }
}

/// Where the call `access` of `app` goes, and as which GitHub App, by what the backend has now.
async fn current_destination(
    state: &AppState,
    lookups: &AppLookups,
    app: &Id,
    access: &CallAccess,
) -> Result<Digest, Refused> {
    let lookup = lookups.begin(app, usable_now(state)?).map_err(|full| {
        let why =
            format!("nothing was sent, and the approval can still be used while it lasts: {full}");
        Refused::Coded(StatusCode::TOO_MANY_REQUESTS, "busy", why)
    })?;
    let CallAction::Github { right, .. } = &access.action;
    let github = in_time(app_for(state, &access.repository, right)).await;
    drop(lookup);
    match github {
        Ok(Some((github, _))) => {
            let github = github.policy().destination_digest();
            Ok(destination(state.github.base(), &github))
        }
        Ok(None) | Err(PolicyError::NoGithubApp) => Err(not_spent(Unspent::Changed)),
        Err(e) => Err(unavailable(e)),
    }
}

/// Send the call that the body makes, once, if the owner approved it as `operation` of this launch.
pub(in crate::api) async fn use_call(
    State(state): State<AppState>,
    launch: AppLaunch,
    Path(operation): Path<String>,
    Extension(bodies): Extension<AppBodies>,
    Extension(lookups): Extension<AppLookups>,
    request: Request,
) -> Result<Json<Value>, Refused> {
    let operation = operation.parse().map_err(|_| no_call())?;
    let (op, access) = approved(&state, &launch.call(operation)).await?;
    let read = HANDED_OVER.body(&bodies, &launch, request, USE_LIMIT);
    let (bytes, _room) = read.await?;
    let Verified {
        call,
        shown,
        commitment,
    } = verify(&access, op.scope().call.as_ref(), &bytes).map_err(|e| {
        // Its app described another call than these bytes make, or hands over others.
        tracing::warn!(
            app = %access.app,
            operation = %op.scope().operation,
            "the bytes that a launcher handed over do not make the call that was approved"
        );
        HANDED_OVER.refused(&e)
    })?;
    let live = Live {
        state: &state,
        launch: &launch,
        app: launch.app().id,
        approved: &op,
        action: shown.action(),
        call: commitment,
    };
    let destination = current_destination(&state, &lookups, &live.app, &access).await?;
    let mut conn = state.pool.acquire().await.map_err(unavailable)?;
    let scope = live.at(&mut conn, destination).await.map_err(unavailable)?;
    drop(conn);
    let scope = scope.ok_or_else(|| not_spent(Unspent::NotEnrolled))?;
    let spent = Ledger::new(&state).consume_bytes(&op, &scope, &bytes, Budget::Github);
    let dispatch = spent.await.map_err(|e| not_begun(&e))?;
    let access = Arc::new(access);
    let send = async |guard: crate::operation::Guard<'_>| send_github(guard, access, call).await;
    let outcome = dispatch.run(|| live.now(), send).await;
    Ok(Json(outcome.map_err(|e| not_answered(&e))?.answer))
}
