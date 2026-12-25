//! Owner listener only. The private notification link locates a review.
//! A WebAuthn ceremony commits to that review's full operation digest.
use super::{CeremonyStarted, FinishApproval, done, json_error, pages, passkey_error};
use crate::{
    AppState,
    operation::{Error, Ledger},
};
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use warden_broker_proto::operation::Digest;

fn refused() -> Response {
    json_error(
        StatusCode::CONFLICT,
        "Operation unavailable or changed. No new access confirmed.",
    )
}

fn failed(error: Error) -> Response {
    match error {
        Error::Authentication(e) => passkey_error(&e),
        Error::Unavailable => super::backend_unavailable(&error),
        _ => refused(),
    }
}

pub(super) async fn page(State(state): State<AppState>, Path(token): Path<String>) -> Response {
    let Some(review) = state.requests.reviews.owner(&token) else {
        return (StatusCode::NOT_FOUND, pages::not_found()).into_response();
    };
    let Ok(status) = Ledger::new(&state).status(&review.op).await else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            pages::unavailable("Operation state unavailable."),
        )
            .into_response();
    };
    let view = pages::operation::View {
        deployment_log: review.deployment_log(),
        agent: review.agent(),
        goal: review.goal(),
        origin: review.origin(),
        op: &review.op,
        effects: &review.effects,
        disclosure: &review.disclosure,
        line: &review.line,
        details: &review.details,
    };
    pages::operation::render(&view, status, state.clock.now()).into_response()
}

#[derive(Deserialize)]
pub(super) struct Begin {
    target: Digest,
}

pub(super) async fn begin(
    State(state): State<AppState>,
    Path(token): Path<String>,
    Json(body): Json<Begin>,
) -> Response {
    let Some(review) = state.requests.reviews.owner(&token) else {
        return refused();
    };
    if body.target != review.op.digest() || review.live(&state).await.is_none() {
        return refused();
    }
    match Ledger::new(&state).begin(&review.op).await {
        Ok((ceremony, options)) => Json(CeremonyStarted { ceremony, options }).into_response(),
        Err(e) => failed(e),
    }
}

pub(super) async fn finish(
    State(state): State<AppState>,
    Path(token): Path<String>,
    Json(body): Json<FinishApproval>,
) -> Response {
    let Some(review) = state.requests.reviews.owner(&token) else {
        return refused();
    };
    if review.live(&state).await.is_none() {
        return refused();
    }
    match Ledger::new(&state)
        .approve(&review.op, &body.ceremony, &body.credential)
        .await
    {
        Ok(()) if review.deployment() => {
            done("Deployment approved. Return to this link to revoke remaining steps.")
        }
        Ok(()) => done("Approved for one operation."),
        Err(e) => failed(e),
    }
}

pub(super) async fn deny(State(state): State<AppState>, Path(token): Path<String>) -> Response {
    let Some(review) = state.requests.reviews.owner(&token) else {
        return refused();
    };
    match Ledger::new(&state).deny(&review.op).await {
        Ok(()) => done("Denied."),
        Err(e) => failed(e),
    }
}

pub(super) async fn revoke(State(state): State<AppState>, Path(token): Path<String>) -> Response {
    let Some(review) = state.requests.reviews.owner(&token) else {
        return refused();
    };
    match Ledger::new(&state).revoke(&review.op).await {
        Ok(()) => done("Access stopped. Changes already sent may still take effect."),
        Err(e) => failed(e),
    }
}
