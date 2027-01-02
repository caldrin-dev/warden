//! `POST /v1/launch/use/{operation}`: an app hands over the exact bytes of a call that the owner
//! approved, and the broker sends the call once.
//!
//! Until the approval is spent, every refusal leaves it as it is and sends nothing. From then on it
//! is worth nothing more, and the app is told one of three things: GitHub's answer, that the call
//! was never sent, or that nobody knows.

use std::sync::Arc;

use axum::extract::Path;
use axum::http::header;
use axum::response::IntoResponse as _;
use serde_json::Value;
use warden_broker_proto::launch::call::{CallAccess, CallAction};

use warden_broker_proto::operation::{Operation, Scope};
use warden_broker_proto::{Id, launch::LIVE_SECS};

use super::super::auth::{launch_over, usable_now};
use super::commit::use_commit;
use super::git::{GitBodies, git_bodies, use_git};
use super::service::use_service;
use super::ssh::use_command;
use super::{
    AppBodies, AppCommands, AppLaunch, AppLookups, AppState, DESCRIBE_LIMIT, Digest, Extension,
    NamedCall, Refused, Request, Response, State, StatusCode, Told, no_call, not_now, not_told,
    unavailable,
};
use crate::launcher::call::destination::destination_now;
use crate::launcher::call::live::LiveCall;
use crate::launcher::call::verify::{Verified, verify};
use crate::launcher::lookups::in_time;
use crate::launcher::words;
use crate::operation::{Budget, Dispatch, Error, Guard, Ledger, Status, Unspent, live_app_lease};
use crate::policy::PolicyError;
use crate::upstream::failure::Failure;
use crate::upstream::send_github;

#[cfg(test)]
mod tests;

/// The longest payload that is handed over: the longest that is described.
pub(super) const USE_LIMIT: usize = DESCRIBE_LIMIT;

/// The bytes of payloads that are handed over at once.
const USED_AT_ONCE: usize = 8 * USE_LIMIT;

/// What the calls that apps use at once have together.
#[derive(Clone)]
pub(in crate::api) struct UsePlaces {
    /// The room for payloads until their calls are answered, or until a command starts: one app has
    /// four of its own at a time. Each takes the room of the longest, however short it is, as this
    /// is also what limits how many calls are sent at once, and so how often the backend is read for
    /// them.
    bodies: AppBodies,
    of_git: GitBodies,
    /// The commands that run, which can take minutes.
    commands: AppCommands,
}

impl UsePlaces {
    pub(in crate::api) fn new() -> Self {
        Self {
            bodies: AppBodies::new(USED_AT_ONCE, 4 * USE_LIMIT),
            of_git: git_bodies(),
            commands: AppCommands::default(),
        }
    }
}

/// What an app is told of the bytes of an approved call, of which `$nothing` was done.
macro_rules! told_of_bytes {
    ($nothing:literal) => {
        Told {
            invalid: concat!(
                "these bytes do not make the call that was approved, or they did not arrive in 15 \
                 seconds: ",
                $nothing,
                ", and the approval can still be used"
            ),
            denied: "warden does not take this call",
            busy: concat!(
                "as many calls of this launcher, or of all, are being read or sent as there may \
                 be: ",
                $nothing,
                ", and the approval can still be used while it lasts. Try again in a moment"
            ),
        }
    };
}

/// Of the bytes of an approved call that is sent.
pub(super) const HANDED_OVER: Told = told_of_bytes!("nothing was sent");

/// Of those of a command.
pub(super) const TO_RUN: Told = told_of_bytes!("nothing was run");

/// Of a commit.
pub(super) const TO_SIGN: Told = told_of_bytes!("nothing was signed");

/// What is told of the bytes of an approved call that does `action`.
const fn handed_over(action: &CallAction) -> &'static Told {
    match action {
        CallAction::Github { .. }
        | CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Push { .. }
        | CallAction::Api { .. } => &HANDED_OVER,
        CallAction::Ssh { .. } => &TO_RUN,
        CallAction::Commit {} => &TO_SIGN,
    }
}

/// The answer to an app whose call waits for the owner, or never had an approval.
fn not_approved() -> Refused {
    let why = "the owner has not approved this call: its status says where it stands";
    Refused::Coded(StatusCode::CONFLICT, "not_approved", why.to_owned())
}

/// The answer to an app whose call was not sent because of `why`. Its approval was not spent by
/// this.
fn not_spent(why: Unspent, action: &CallAction) -> Refused {
    let nothing = words::nothing(action);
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
            "the approval of this call was used before, and is worth one use: its status says \
             what became of it"
                .to_owned(),
        ),
        Unspent::Ended => (
            StatusCode::CONFLICT,
            "ended",
            format!(
                "the approval of this call was taken back, or the device or passkey that gave it \
                 was removed, so {nothing}: the status of the call says which"
            ),
        ),
        Unspent::Late => (
            StatusCode::GONE,
            "expired",
            format!(
                "an approved call has to be used within {LIVE_SECS} seconds, so {nothing}: to ask \
                 again, use a new nonce"
            ),
        ),
        Unspent::NotEnrolled => (
            StatusCode::FORBIDDEN,
            "not_enrolled",
            format!(
                "what the project may ask for changed since this call was approved, so {nothing} \
                 and nothing will be: to ask again, use a new nonce"
            ),
        ),
        // The bytes were found to make the call before.
        Unspent::Changed => (
            StatusCode::CONFLICT,
            "changed",
            format!(
                "the GitHub App, the service, the SSH target or the signing key of this call, or \
                 what it permits, is not what it was when the call was asked for, so {nothing}"
            ),
        ),
        Unspent::Busy => (
            StatusCode::TOO_MANY_REQUESTS,
            "busy",
            "this launcher used as many calls of GitHub as it may in an hour, or of services, \
             commands or signatures in a day: the approval can still be used while it lasts"
                .to_owned(),
        ),
    };
    Refused::Coded(status, code, told)
}

/// The answer to an app whose approval the ledger did not give for sending, because of `e`.
fn not_begun(e: &Error, action: &CallAction) -> Refused {
    if let Error::Unspent(why) = e {
        return not_spent(*why, action);
    }
    tracing::error!(error = %e, "the use of a launcher's call was not stored");
    let nothing = words::nothing(action);
    let why = format!(
        "{nothing}, but warden does not know whether the approval was used: the status of the \
           call says so"
    );
    Refused::Coded(StatusCode::SERVICE_UNAVAILABLE, "unconfirmed", why)
}

/// The answer to an app whose approval was spent and whose call has no answer, because of `e`.
/// The call was to do `action`.
pub(super) fn not_answered(e: &Error, action: &CallAction) -> Refused {
    let (code, why) = match e {
        Error::NeverSent(status) => {
            let said = words::not_sent(action, *status);
            ("not_sent", words::and_ask_again(action, &said))
        }
        Error::NotPrepared => {
            let said = words::not_prepared(action);
            ("not_sent", words::and_ask_again(action, said))
        }
        _ => ("uncertain", words::uncertain(action).to_owned()),
    };
    Refused::Coded(StatusCode::BAD_GATEWAY, code, why)
}

/// The limit that a call which does `action` counts for.
const fn budget(action: &CallAction) -> Budget {
    match action {
        CallAction::Github { .. }
        | CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Push { .. } => Budget::Github,
        CallAction::Api { .. } => Budget::Api,
        CallAction::Ssh { .. } => Budget::Ssh,
        CallAction::Commit {} => Budget::Commit,
    }
}

/// A call that the owner approved, and the launch that asked for it and now uses it.
pub(super) struct Approved {
    pub(super) launch: AppLaunch,
    app: Id,
    pub(super) op: Operation,
    pub(super) access: Arc<CallAccess>,
}

impl Approved {
    /// What the scope of the call is made of again. The bytes were found to do `action`, and to be
    /// what `commitment` is to.
    pub(super) fn live<'a>(
        &'a self,
        state: &'a AppState,
        action: CallAction,
        commitment: Digest,
    ) -> LiveCall<'a> {
        LiveCall {
            audience: &state.audience,
            app: &self.app,
            session: self.launch.session(),
            generation: self.launch.generation(),
            project: self.launch.project(),
            approved: &self.op,
            action,
            call: commitment,
        }
    }
}

/// The call that `named` is, if its approval can be used now. The ledger judges that again when it
/// is spent, so this only saves the work for one that cannot be.
async fn approved(state: &AppState, named: &NamedCall) -> Result<(Operation, CallAccess), Refused> {
    let found = state.requests.operation_of_call(named).await;
    let (op, access) = found.map_err(not_told)?.ok_or_else(not_approved)?;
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
    Err(not_spent(why, &access.action))
}

/// The scope while the call is sent, or `None` once its launch or its enrolment is over. This is
/// asked several times a second, so it reads the database alone and takes the destination as it was
/// approved. That is compared with the backend right before each request.
pub(super) async fn still_live(state: &AppState, live: &LiveCall<'_>) -> Option<Scope> {
    let mut conn = state.pool.acquire().await.ok()?;
    let now = state.clock.usable_now()?;
    let lease = live_app_lease(&mut conn, live.app, live.generation, now).await;
    lease.ok()??;
    let destination = live.approved.scope().destination.clone();
    live.at(&mut conn, destination).await.ok()?
}

/// Where the call `access` of `app` goes, and as which GitHub App, by what the backend has now.
pub(super) async fn current_destination(
    state: &AppState,
    lookups: &AppLookups,
    approved: &Approved,
) -> Result<Digest, Refused> {
    let Approved { app, access, .. } = approved;
    let lookup = lookups.begin(app, usable_now(state)?).map_err(|full| {
        let why = {
            let nothing = words::nothing(&access.action);
            format!("{nothing}, and the approval can still be used while it lasts: {full}")
        };
        Refused::Coded(StatusCode::TOO_MANY_REQUESTS, "busy", why)
    })?;
    let destination = in_time(destination_now(state, &access.repository, &access.action)).await;
    drop(lookup);
    match destination {
        Ok(Some(destination)) => Ok(destination),
        Ok(None) | Err(PolicyError::NoGithubApp) => {
            Err(not_spent(Unspent::Changed, &access.action))
        }
        Err(e) => Err(unavailable(e)),
    }
}

/// `answer`, which can have megabytes. The code that writes it is the one in the library of
/// [`Value`], which the test profile optimizes. That of [`Json`] is built here, where it does not.
///
/// [`Json`]: axum::Json
fn as_json(answer: &Value) -> Response {
    let json = (header::CONTENT_TYPE, "application/json");
    ([json], answer.to_string()).into_response()
}

/// Send the call that the body makes, once, if the owner approved it as `operation` of this launch.
pub(in crate::api) async fn use_call(
    State(state): State<AppState>,
    launch: AppLaunch,
    Path(operation): Path<String>,
    Extension(places): Extension<UsePlaces>,
    Extension(lookups): Extension<AppLookups>,
    request: Request,
) -> Result<Response, Refused> {
    let UsePlaces {
        bodies,
        of_git,
        commands,
    } = places;
    let operation = operation.parse().map_err(|_| no_call())?;
    let (op, access) = approved(&state, &launch.call(operation)).await?;
    let approved = Approved {
        app: launch.app().id,
        launch,
        op,
        access: Arc::new(access),
    };
    match approved.access.action {
        CallAction::Github { .. } => {
            let answer = use_github(&state, &approved, &bodies, &lookups, request).await?;
            Ok(as_json(&answer))
        }
        CallAction::Fetch {} | CallAction::PushRefs {} | CallAction::Push { .. } => {
            use_git(state, approved, (&bodies, &of_git), &lookups, request).await
        }
        CallAction::Api { .. } => {
            let answer = use_service(&state, &approved, &bodies, &lookups, request).await?;
            Ok(as_json(&answer))
        }
        CallAction::Ssh { .. } => {
            let places = (&bodies, &commands);
            let answer = use_command(&state, &approved, places, &lookups, request).await?;
            Ok(as_json(&answer))
        }
        CallAction::Commit {} => {
            let answer = use_commit(&state, &approved, &bodies, &lookups, request).await?;
            Ok(as_json(&answer))
        }
    }
}

/// The answer to an app whose bytes are not those of the `approved` call, because of `e`. The app
/// described another call than they make, or hands over others.
pub(super) async fn not_the_call(state: &AppState, approved: &Approved, e: &Failure) -> Refused {
    let app = approved.launch.app();
    if state.requests.record_mismatched_call(&app).await {
        tracing::warn!(
            app = %approved.app,
            operation = %approved.op.scope().operation,
            "the bytes that a launcher handed over do not make the call that was approved"
        );
    }
    handed_over(&approved.access.action).refused(e)
}

/// Spend the approval of the call `live`, which `bytes` make and which goes to `destination` now.
pub(super) async fn spend<'a>(
    state: &'a AppState,
    live: &LiveCall<'_>,
    destination: Digest,
    bytes: &[u8],
) -> Result<Dispatch<'a>, Refused> {
    let mut conn = state.pool.acquire().await.map_err(unavailable)?;
    let scope = live.at(&mut conn, destination).await.map_err(unavailable)?;
    drop(conn);
    let scope = scope.ok_or_else(|| not_spent(Unspent::NotEnrolled, &live.action))?;
    let budget = budget(&live.action);
    let spent = Ledger::new(state).consume_bytes(live.approved, &scope, bytes, budget);
    spent.await.map_err(|e| not_begun(&e, &live.action))
}

/// Send the call of GitHub that the body of `request` makes, once, if it is the `approved` one.
async fn use_github(
    state: &AppState,
    approved: &Approved,
    bodies: &AppBodies,
    lookups: &AppLookups,
    request: Request,
) -> Result<Value, Refused> {
    let read = HANDED_OVER.body(bodies, &approved.launch, request, USE_LIMIT);
    let (bytes, _room) = read.await?;
    let access = approved.access.clone();
    let verified = verify(&access, approved.op.scope().call.as_ref(), &bytes);
    let Verified {
        call,
        shown,
        commitment,
    } = match verified {
        Ok(verified) => verified,
        Err(e) => return Err(not_the_call(state, approved, &e).await),
    };
    let destination = current_destination(state, lookups, approved).await?;
    let live = approved.live(state, shown.action(), commitment);
    let dispatch = spend(state, &live, destination, &bytes).await?;
    let send = async |guard: Guard<'_>| send_github(guard, access, call).await;
    let outcome = dispatch.run(|| still_live(state, &live), send).await;
    Ok(outcome
        .map_err(|e| not_answered(&e, &approved.access.action))?
        .answer)
}
