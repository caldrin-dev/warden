//! What a trusted app asks for by one of its launches: a call that the broker makes. The broker
//! describes it from its bytes, and then asks the owner about what it described. Nobody can approve
//! one yet, so none is made.

use std::time::Duration;

use axum::extract::{Request, State};
use axum::handler::Handler as _;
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
use crate::delegate::api::body;
use crate::launcher::call::{self, NotDescribed};
use crate::load::{AppLookups, BodyBudget, WaitSlots};
use crate::requests::{NamedCall, NotAsked, RequestError};
use crate::upstream::failure::Failure;

/// The longest description of a call that is asked for: a body is shown up to 8 KiB.
const CREATE_LIMIT: usize = 64 * 1024;

/// A call as its app must describe it to ask for it.
#[derive(Serialize)]
pub(in crate::api) struct Described {
    repository: RepoName,
    call: Call,
    /// Of the exact bytes that were sent.
    digest: Digest,
}

/// Why a payload was not described: the status is that of a delegate's, and the reason its code.
fn refused(failure: &Failure) -> Refused {
    match failure {
        Failure::Invalid => invalid(
            "the payload is not a call of GitHub in the form that warden reads, or too large"
                .to_owned(),
        ),
        Failure::Denied => {
            let why = "warden does not classify this call, so nobody can approve it";
            Refused::Coded(StatusCode::FORBIDDEN, "denied", why.to_owned())
        }
        Failure::Busy => {
            let why = "too many payloads are being read: try again in a moment";
            Refused::Coded(StatusCode::TOO_MANY_REQUESTS, "busy", why.to_owned())
        }
        _ => not_now(),
    }
}

/// Why a call was not described, or not taken as it is described.
fn not_described(e: &NotDescribed) -> Refused {
    match e {
        NotDescribed::MediaType => {
            let why = "warden asks GitHub for JSON only: leave out `accept`";
            Refused::Coded(StatusCode::BAD_REQUEST, "media_type", why.to_owned())
        }
        NotDescribed::Failed(failure) => refused(failure),
    }
}

/// `POST /v1/launch/describe`, by the credential: the call that the body makes, read as for a
/// delegate. It stores nothing, asks nobody and gives nothing, so the launch need not be confirmed.
pub(in crate::api) async fn describe(
    _: AppLaunch,
    Extension(room): Extension<BodyBudget>,
    request: Request,
) -> Result<Json<Described>, Refused> {
    let read = body(&room, request, PROXY_BODY_LIMIT).await;
    let (bytes, _held) = read.map_err(|failure| refused(&failure))?;
    let (repository, call) = call::describe(&bytes).map_err(|e| not_described(&e))?;
    Ok(Json(Described {
        repository,
        call,
        digest: Digest::of(&bytes),
    }))
}

/// `POST /v1/launch/create`: by the credential of an app's launch, or by an agent.
pub(in crate::api) async fn create(State(state): State<AppState>, request: Request) -> Response {
    if is_by_launch(&request) {
        create_by_launch.call(request, state).await
    } else {
        operation::create.call(request, state).await
    }
}

/// Ask the owner for the call that the body describes. Asking again with the same nonce asks nobody
/// twice.
async fn create_by_launch(
    State(state): State<AppState>,
    launch: AppLaunch,
    Extension(room): Extension<BodyBudget>,
    Extension(lookups): Extension<AppLookups>,
    request: Request,
) -> Result<Json<Decided>, Refused> {
    let read = body(&room, request, CREATE_LIMIT).await;
    let (bytes, _held) = read.map_err(|failure| refused(&failure))?;
    // What serde says can have a part of the call in it.
    let asked: CreateCall = serde_json::from_slice(&bytes)
        .map_err(|_| invalid("this is not a call as warden describes it".to_owned()))?;
    if asked.generation != *launch.generation() {
        let why = "no such launch".to_owned();
        return Err(Refused::Coded(StatusCode::NOT_FOUND, "not_found", why));
    }
    if [launch.generation(), launch.session(), launch.project()].contains(&&asked.nonce) {
        let why = "the nonce must be random, and not the ID of something else";
        return Err(invalid(why.to_owned()));
    }
    call::check(&asked.repository, &asked.call).map_err(|e| not_described(&e))?;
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
        operation::status.call(request, state).await
    }
}

/// Where a call of the launch stands, after a change or once the wait is over. As an agent is, its
/// app is told also when the launch has ended meanwhile, or its project is not enrolled any more.
async fn status_by_launch(
    State(state): State<AppState>,
    Extension(waits): Extension<WaitSlots>,
    KnownLaunch(launch): KnownLaunch,
    CodedJson(asked): CodedJson<CallReference>,
) -> Result<Json<CallStatus>, Refused> {
    let wait = Duration::from_secs(asked.wait.into());
    let call = named(&launch, asked)?;
    let requests = &state.requests;
    let request = requests.request_of_call(&call).await.map_err(not_told)?;
    // Only one that may wait holds a place, as for the requests of an agent.
    let _slot = if wait.is_zero() {
        None
    } else {
        // No agent can have the name of an app.
        Some(waits.try_acquire(&launch.name().signer()).ok_or_else(|| {
            requests.refused_wait(&request);
            let why = "too many status calls of this launcher wait: try again";
            Refused::Coded(StatusCode::TOO_MANY_REQUESTS, "busy", why.to_owned())
        })?)
    };
    let status = requests.call_status(&call, wait).await.map_err(not_told)?;
    Ok(Json(status))
}

/// `POST /v1/launch/cancel`: by the credential of an app's launch, or by an agent.
pub(in crate::api) async fn cancel(State(state): State<AppState>, request: Request) -> Response {
    if is_by_launch(&request) {
        cancel_by_launch.call(request, state).await
    } else {
        operation::cancel.call(request, state).await
    }
}

/// Withdraw a call that the launch asked for, if it waits, and tell its app where it stands. This
/// only ends something, so it works as closing the launch does: without a usable clock, the audit
/// log, the enrolment or the role, and once the launch is over.
async fn cancel_by_launch(
    State(state): State<AppState>,
    launch: AnyLaunch,
    CodedJson(asked): CodedJson<CallReference>,
) -> Result<Json<CallStatus>, Refused> {
    let call = named(&launch, asked)?;
    let requests = &state.requests;
    match requests.withdraw_call(&call, launch.app()).await {
        Ok(()) => {}
        Err(RequestError::NotFound) => return Err(no_call()),
        Err(e) => return Err(failed(e, "Its status says whether it was cancelled")),
    }
    let status = requests.call_status(&call, Duration::ZERO).await;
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
        NotAsked::NotConfigured => Refused::Coded(StatusCode::BAD_REQUEST, "not_configured", why),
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
