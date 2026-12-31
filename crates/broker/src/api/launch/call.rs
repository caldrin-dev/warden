//! What a trusted app asks for by one of its launches: a call that the broker makes. The broker
//! describes it from its bytes, and then asks the owner about what it described. [`use_call`] sends
//! an approved one.

use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::handler::Handler;
use axum::http::StatusCode;
use axum::response::Response;
use axum::{Extension, Json};
use serde::Serialize;
use warden_broker_proto::launch::call::{Call, CallReference, CallStatus, CreateCall, Decided};
use warden_broker_proto::operation::Digest;
use warden_broker_proto::release::RepoName;

use super::app::failed;
use super::auth::{AnyLaunch, AppLaunch, KnownLaunch, not_now, unavailable};
use super::{is_by_launch, operation};
use crate::AppState;
use crate::api::PROXY_BODY_LIMIT;
use crate::api::coded::{CodedJson, Refused, invalid};
use crate::delegate::api::read_body;
use crate::identity::clock_wrong;
use crate::launcher::call::{self, NotDescribed};
use crate::load::{AppBodies, AppBody, AppCommands, AppLookups, LaunchWaits, WaitSlots};
use crate::requests::{NamedCall, NotAsked, RequestError};
use crate::upstream::failure::Failure;

mod check;
mod commit;
mod git;
mod service;
mod ssh;
mod using;

pub(in crate::api) use check::check;
pub(in crate::api) use using::{UsePlaces, use_call};

/// The longest payload that is described, as for a delegate.
const DESCRIBE_LIMIT: usize = PROXY_BODY_LIMIT;

/// The longest description of a call that is asked for: a body is shown up to 8 KiB.
pub(in crate::api) const CREATE_LIMIT: usize = 64 * 1024;

/// The bytes of payloads that are described at once, as of those that delegates have classified.
const DESCRIBED_AT_ONCE: usize = 8 * 1024 * 1024;

/// The bytes of descriptions that are asked for at once.
const ASKED_AT_ONCE: usize = 8 * 1024 * 1024;

/// The room for payloads to describe: one app has two of its own at a time.
pub(in crate::api) fn described_bodies() -> AppBodies {
    AppBodies::new(DESCRIBED_AT_ONCE, 2 * DESCRIBE_LIMIT)
}

/// The room for descriptions that are asked for: one app has 16 of its own at a time.
pub(in crate::api) fn asked_bodies() -> AppBodies {
    AppBodies::new(ASKED_AT_ONCE, 16 * CREATE_LIMIT)
}

/// A call as its app must describe it to ask for it.
#[derive(Serialize)]
pub(in crate::api) struct Described {
    repository: RepoName,
    call: Call,
    /// Of the exact bytes that were sent.
    digest: Digest,
}

/// What an app is told of a body that is not taken.
struct Told {
    invalid: &'static str,
    denied: &'static str,
    /// That there is no room for it.
    busy: &'static str,
}

/// Of a body that belongs to no approval yet.
const BEING_READ: &str = "too many bodies of this launcher, or of all, are being read: try again in \
                          a moment";

/// Of the bytes of a call.
const PAYLOAD: Told = Told {
    invalid: "the payload is not a call of GitHub in the form that warden reads, or too large",
    denied: "warden does not classify this call, so nobody can approve it",
    busy: BEING_READ,
};

/// Of the description of one that is asked for.
const DESCRIPTION: Told = Told {
    invalid: "this is not a call as warden describes it (the branch of a push has at most 120 \
              characters, a command at most 32 KiB of text in which each character shows as \
              itself, and a commit object 1 byte to 256 KiB), or longer than 64 KiB, or it did \
              not arrive in 15 seconds",
    denied: "warden describes no call like this: have the bytes of the call described, and ask \
             for that",
    busy: BEING_READ,
};

/// Of the description of a push that nobody can approve.
const NOT_PUSHED: &str = "a push creates or moves one branch to another commit, with a pack of at \
                          least 32 bytes that fits into 16 MiB together with the command before \
                          it. It deletes none, and warden takes none to main, master, \
                          trunk, production, release, releases or stable, or below these";

impl Told {
    /// The answer to a body that is refused by `failure`: the status is that of a delegate's, and
    /// the reason its code.
    fn refused(&self, failure: &Failure) -> Refused {
        match failure {
            Failure::Invalid => invalid(self.invalid.to_owned()),
            Failure::Denied => {
                Refused::Coded(StatusCode::FORBIDDEN, "denied", self.denied.to_owned())
            }
            _ => not_now(),
        }
    }

    /// The answer to a call that is not described, or not as the app says.
    fn not_described(&self, e: &NotDescribed) -> Refused {
        match e {
            NotDescribed::MediaType => {
                let why = "warden asks GitHub for JSON only: leave out `accept`";
                Refused::Coded(StatusCode::BAD_REQUEST, "media_type", why.to_owned())
            }
            NotDescribed::Push => invalid(NOT_PUSHED.to_owned()),
            NotDescribed::Service => {
                let why = "a call to a service has a path without an empty or a dot segment, and \
                           at most 1.5 MiB of body, whose size and SHA-256 are its own";
                invalid(why.to_owned())
            }
            NotDescribed::Command => {
                let why = "a command and its input, whose size and SHA-256 are its own, fit \
                           into 2 MiB together as the JSON that is handed over, in which the input \
                           is base64";
                invalid(why.to_owned())
            }
            NotDescribed::Commit => {
                let why = "warden signs one commit object as git writes it, without a signature \
                           and in no other encoding than UTF-8: no tag and nothing else";
                invalid(why.to_owned())
            }
            NotDescribed::Failed(failure) => self.refused(failure),
        }
    }

    /// The body of `request` by `launch`, of at most `limit` bytes that `bodies` have room for. The
    /// room is held until the [`AppBody`] is dropped.
    async fn body(
        &self,
        bodies: &AppBodies,
        launch: &AppLaunch,
        request: Request,
        limit: usize,
    ) -> Result<(Bytes, AppBody), Refused> {
        let room = self.reserve(bodies, launch, limit)?;
        let read = read_body(request, limit).await;
        Ok((read.map_err(|failure| self.refused(&failure))?, room))
    }

    /// Room in `bodies` for `bytes` of `launch`.
    fn reserve(
        &self,
        bodies: &AppBodies,
        launch: &AppLaunch,
        bytes: usize,
    ) -> Result<AppBody, Refused> {
        bodies
            .try_reserve(&launch.app().name, bytes)
            .ok_or_else(|| {
                Refused::Coded(StatusCode::TOO_MANY_REQUESTS, "busy", self.busy.to_owned())
            })
    }
}

/// `POST /v1/launch/describe`, by the credential: the call that the body makes, read as for a
/// delegate. It stores nothing, asks nobody and gives nothing, so the launch need not be confirmed.
pub(in crate::api) async fn describe(
    launch: AppLaunch,
    Extension(bodies): Extension<AppBodies>,
    request: Request,
) -> Result<Json<Described>, Refused> {
    let read = PAYLOAD.body(&bodies, &launch, request, DESCRIBE_LIMIT);
    let (bytes, _room) = read.await?;
    let described = call::describe(&bytes);
    let (repository, call) = described.map_err(|e| PAYLOAD.not_described(&e))?;
    Ok(Json(Described {
        repository,
        call,
        digest: Digest::of(&bytes),
    }))
}

/// Answer `request` as `handler` does for an agent, if the clock is usable. An app is told of the
/// clock by its extractors, with a code.
async fn by_agent<T>(
    handler: impl Handler<T, AppState>,
    request: Request,
    state: AppState,
) -> Response {
    if state.clock.usable_now().is_none() {
        return clock_wrong();
    }
    handler.call(request, state).await
}

/// `POST /v1/launch/create`: by the credential of an app's launch, or by an agent.
pub(in crate::api) async fn create(State(state): State<AppState>, request: Request) -> Response {
    if is_by_launch(&request) {
        create_by_launch.call(request, state).await
    } else {
        by_agent(operation::create, request, state).await
    }
}

/// Ask the owner for the call that the body describes. Asking again with the same nonce asks nobody
/// twice.
async fn create_by_launch(
    State(state): State<AppState>,
    launch: AppLaunch,
    Extension(bodies): Extension<AppBodies>,
    Extension(lookups): Extension<AppLookups>,
    request: Request,
) -> Result<Json<Decided>, Refused> {
    let read = DESCRIPTION.body(&bodies, &launch, request, CREATE_LIMIT);
    let (bytes, _room) = read.await?;
    // What serde says can have a part of the call in it.
    let asked: CreateCall =
        serde_json::from_slice(&bytes).map_err(|_| DESCRIPTION.refused(&Failure::Invalid))?;
    if asked.generation != *launch.generation() {
        let why = "no such launch".to_owned();
        return Err(Refused::Coded(StatusCode::NOT_FOUND, "not_found", why));
    }
    if [launch.generation(), launch.session(), launch.project()].contains(&&asked.nonce) {
        let why = "the nonce must be random, and not the ID of something else";
        return Err(invalid(why.to_owned()));
    }
    call::check(&asked.repository, &asked.call).map_err(|e| DESCRIPTION.not_described(&e))?;
    match state
        .requests
        .create_call(&state, &launch, &lookups, asked)
        .await
    {
        Ok(decided) => Ok(Json(decided)),
        // The launch, its role or its enrolment changed meanwhile. If it did not end, the same call
        // can be asked for again.
        Err(NotAsked::Failed(RequestError::Rejected(_))) => {
            launch.confirm(&state).await?;
            Err(not_now())
        }
        Err(e) => Err(not_asked(e)),
    }
}

/// `POST /v1/launch/status`: by the credential of an app's launch, or by an agent.
pub(in crate::api) async fn status(State(state): State<AppState>, request: Request) -> Response {
    if is_by_launch(&request) {
        status_by_launch.call(request, state).await
    } else {
        by_agent(operation::status, request, state).await
    }
}

/// Where a call of the launch stands, after a change or once the wait is over. As an agent is, its
/// app is told also when the launch has ended meanwhile, or its project is not enrolled any more.
async fn status_by_launch(
    State(state): State<AppState>,
    Extension(waits): Extension<WaitSlots>,
    Extension(of_launches): Extension<LaunchWaits>,
    KnownLaunch(launch): KnownLaunch,
    CodedJson(asked): CodedJson<CallReference>,
) -> Result<Json<CallStatus>, Refused> {
    let wait = Duration::from_secs(asked.wait.into());
    let call = named(&launch, asked)?;
    let requests = &state.requests;
    let request = requests.request_of_call(&call).await.map_err(not_told)?;
    // Only one that may wait holds a place, as for the requests of an agent.
    let _places = if wait.is_zero() {
        None
    } else {
        let of_launch = of_launches.try_acquire(&call.app, &call.generation);
        // No agent can have the name of an app.
        let of_app = waits.try_acquire(&launch.name().signer());
        Some(of_launch.zip(of_app).ok_or_else(|| {
            requests.refused_wait(&request);
            let why = "too many status calls of this launch or launcher wait: try again";
            Refused::Coded(StatusCode::TOO_MANY_REQUESTS, "busy", why.to_owned())
        })?)
    };
    let status = requests.call_status(&call, wait).await.map_err(not_told)?;
    Ok(Json(status))
}

/// `POST /v1/launch/cancel`: by the credential of an app's launch, or by an agent. For both it works
/// without a usable clock and once the launch is over.
pub(in crate::api) async fn cancel(State(state): State<AppState>, request: Request) -> Response {
    if is_by_launch(&request) {
        cancel_by_launch.call(request, state).await
    } else {
        operation::cancel.call(request, state).await
    }
}

/// Withdraw a call that the launch asked for, if it waits or if it was approved and not sent, and
/// tell its app where it stands. This only ends something, so it works as closing the launch does:
/// without a usable clock, the audit log, the enrolment or the role, and once the launch is over.
async fn cancel_by_launch(
    State(state): State<AppState>,
    launch: AnyLaunch,
    CodedJson(asked): CodedJson<CallReference>,
) -> Result<Json<CallStatus>, Refused> {
    let call = named(&launch, asked)?;
    let done = state.requests.withdraw_call(&call, launch.app()).await;
    given_up(&state, &call, done).await
}

/// `POST /v1/launch/abandon`: by the credential of an app's launch, or by an agent.
pub(in crate::api) async fn abandon(State(state): State<AppState>, request: Request) -> Response {
    if is_by_launch(&request) {
        abandon_by_launch.call(request, state).await
    } else {
        operation::abandon.call(request, state).await
    }
}

/// Take note that the command behind a call of the launch stopped waiting, and tell its app where the
/// call stands. The owner can still answer one that waits. An approval that was not sent ends, and one
/// that the owner gave for one time is kept as a pass for the next same call. This works whenever
/// [`cancel_by_launch`] does, also while the audit log takes no entries: a pass gives nothing by
/// itself, and the call that uses one is approved only with its entries in the log. The entry that
/// the pass was given can then come after those.
async fn abandon_by_launch(
    State(state): State<AppState>,
    launch: AnyLaunch,
    CodedJson(asked): CodedJson<CallReference>,
) -> Result<Json<CallStatus>, Refused> {
    let call = named(&launch, asked)?;
    let done = state.requests.leave_call(&call, launch.app()).await;
    given_up(&state, &call, done).await
}

/// Where `call` stands once its app gave it up, which is `done`.
async fn given_up(
    state: &AppState,
    call: &NamedCall,
    done: Result<(), RequestError>,
) -> Result<Json<CallStatus>, Refused> {
    match done {
        Ok(()) => {}
        Err(RequestError::NotFound) => return Err(no_call()),
        Err(e) => return Err(failed(e, "Its status says whether it was cancelled")),
    }
    let status = state.requests.call_status(call, Duration::ZERO).await;
    Ok(Json(status.map_err(not_told)?))
}

/// The call that `asked` names, if it can be one of `launch`.
fn named(launch: &AnyLaunch, asked: CallReference) -> Result<NamedCall, Refused> {
    if asked.generation == *launch.generation() {
        Ok(launch.call(asked.operation))
    } else {
        Err(no_call())
    }
}

/// The one answer for a call that is not of the launch, whoever else may have it.
fn no_call() -> Refused {
    let why = "this launch asked for no such call".to_owned();
    Refused::Coded(StatusCode::NOT_FOUND, "not_found", why)
}

/// The answer to an app that is not told what became of a call, because of `e`.
fn not_told(e: RequestError) -> Refused {
    match e {
        RequestError::NotFound => no_call(),
        e => unavailable(e),
    }
}

/// The answer to an app whose call the owner is not asked about because of `e`.
fn not_asked(e: NotAsked) -> Refused {
    let why = e.to_string();
    match e {
        // As an agent is told that asks for a GitHub token. Asking again changes nothing.
        NotAsked::NotConfigured | NotAsked::NoService | NotAsked::NoTarget | NotAsked::NoKey => {
            Refused::Coded(StatusCode::BAD_REQUEST, "not_configured", why)
        }
        NotAsked::NotTaken(_) => Refused::Coded(StatusCode::FORBIDDEN, "denied", why),
        NotAsked::Conflict => Refused::Coded(StatusCode::CONFLICT, "conflict", why),
        NotAsked::Over(_) => Refused::Coded(StatusCode::CONFLICT, "decided", why),
        NotAsked::Failed(RequestError::CallLimited(_)) => {
            Refused::Coded(StatusCode::TOO_MANY_REQUESTS, "busy", why)
        }
        NotAsked::Failed(RequestError::Audit(cause)) if cause.is_unconfirmed() => {
            let why = format!("{cause}. Ask again with a new nonce");
            Refused::Coded(StatusCode::SERVICE_UNAVAILABLE, "unconfirmed", why)
        }
        NotAsked::Failed(e) => unavailable(e),
    }
}
