//! What a trusted app asks for by one of its launches: a call that the broker makes. For now the
//! broker only describes one, and nobody can ask for it yet.

use axum::extract::Request;
use axum::http::StatusCode;
use axum::{Extension, Json};
use serde::Serialize;
use warden_broker_proto::launch::call::Call;
use warden_broker_proto::operation::Digest;
use warden_broker_proto::release::RepoName;

use super::auth::{AppLaunch, not_now};
use crate::api::PROXY_BODY_LIMIT;
use crate::api::coded::{Refused, invalid};
use crate::delegate::api::body;
use crate::launcher::call;
use crate::load::BodyBudget;
use crate::upstream::failure::Failure;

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

/// `POST /v1/launch/describe`, by the credential: the call that the body makes, read as for a
/// delegate. It stores nothing, asks nobody and gives nothing, so the launch need not be confirmed.
pub(in crate::api) async fn describe(
    _: AppLaunch,
    Extension(room): Extension<BodyBudget>,
    request: Request,
) -> Result<Json<Described>, Refused> {
    let read = body(&room, request, PROXY_BODY_LIMIT).await;
    let (bytes, _held) = read.map_err(|failure| refused(&failure))?;
    let (repository, call) = call::describe(&bytes).map_err(|failure| refused(&failure))?;
    Ok(Json(Described {
        repository,
        call,
        digest: Digest::of(&bytes),
    }))
}
