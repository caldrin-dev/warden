//! Owner listener only. The private notification link locates a review.
//! A WebAuthn ceremony commits to that review's full operation digest.
use super::{CeremonyStarted, FinishApproval, done, json_error, pages, passkey_error};
use crate::{
    AppState,
    operation::{Error, Ledger, rules::Choice},
    requests::RequestError,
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
        Error::PasskeyRemoved => super::request_error(&RequestError::PasskeyRemoved),
        Error::Unavailable => super::backend_unavailable(&error),
        Error::Unconfirmed => super::unconfirmed(&error, "Reload this page to see whether it was."),
        _ => refused(),
    }
}

pub(super) async fn page(State(state): State<AppState>, Path(token): Path<String>) -> Response {
    let Some(review) = state.requests.reviews.owner(&token) else {
        return (StatusCode::NOT_FOUND, pages::not_found()).into_response();
    };
    let Ok(snapshot) = Ledger::new(&state).snapshot(&review.op).await else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            pages::unavailable("Operation state unavailable."),
        )
            .into_response();
    };
    let view = pages::operation::View {
        rule: snapshot.rule.as_deref(),
        open: snapshot.open,
        deployment_log: review.deployment_log(),
        automatic: review.pattern.as_ref().map(|p| p.variable.is_some()),
        agent: review.agent(),
        device_wide: review.device_wide(),
        goal: review.goal(),
        origin: review.origin(),
        op: &review.op,
        effects: &review.effects,
        disclosure: &review.disclosure,
        line: &review.line,
        details: &review.details,
    };
    pages::operation::render(&view, snapshot.status, state.clock.now()).into_response()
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

pub(super) async fn begin_rule(
    State(state): State<AppState>,
    Path(token): Path<String>,
    Json(choice): Json<Choice>,
) -> Response {
    let Some(review) = state.requests.reviews.owner(&token) else {
        return refused();
    };
    let Some(pattern) = &review.pattern else {
        return refused();
    };
    let Ok(digest) = pattern.challenge(&review.op, &choice) else {
        return refused();
    };
    if review.live(&state).await.is_none()
        || !matches!(
            Ledger::new(&state).status(&review.op).await,
            Ok(crate::operation::Status::Pending)
        )
    {
        return refused();
    }
    match state.passkeys.begin_automatic_rule(digest).await {
        Ok((ceremony, options)) => Json(CeremonyStarted { ceremony, options }).into_response(),
        Err(e) => passkey_error(&e),
    }
}

#[derive(Deserialize)]
pub(super) struct Save {
    #[serde(flatten)]
    choice: Choice,
    ceremony: super::Id,
    credential: super::PublicKeyCredential,
}

pub(super) async fn finish_rule(
    State(state): State<AppState>,
    Path(token): Path<String>,
    Json(body): Json<Save>,
) -> Response {
    let Some(review) = state.requests.reviews.owner(&token) else {
        return refused();
    };
    let Some(pattern) = &review.pattern else {
        return refused();
    };
    let Ok(digest) = pattern.challenge(&review.op, &body.choice) else {
        return refused();
    };
    let assertion = match state
        .passkeys
        .finish_automatic_rule(&body.ceremony, &digest, &body.credential)
        .await
    {
        Ok(assertion) => assertion,
        Err(e) => return passkey_error(&e),
    };
    if review.live(&state).await.is_none() {
        return refused();
    }
    match Ledger::new(&state)
        .save(&review.op, pattern, &body.choice, assertion)
        .await
    {
        Ok(true) => done("Approved this operation and saved the rule."),
        Ok(false) => json_error(
            StatusCode::CONFLICT,
            "Another matching rule exists or is being saved. You can still approve this request once.",
        ),
        Err(e) => failed(e),
    }
}

pub(super) async fn remove_rule(
    State(state): State<AppState>,
    Path(id): Path<super::Id>,
) -> Response {
    match Ledger::new(&state).remove_rule(id).await {
        Ok(()) => done(
            "Removed the rule and stopped remaining access. Changes already sent may still take effect.",
        ),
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
        Ok(()) => done(
            "Stopped this operation only. Saved rules remain available in Access. Changes already sent may still take effect.",
        ),
        Err(e) => failed(e),
    }
}
