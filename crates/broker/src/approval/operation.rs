//! Ending an approved call, or the pass that its approval became, and how far each one is.

use std::borrow::Cow;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use serde::Serialize;
use warden_broker_proto::Id;

use super::pages::operation_access::state_words;
use super::pages::pass_access::pass_words;
use super::{done, json_error, request_error};
use crate::AppState;
use crate::launcher::words;
use crate::requests::{ActiveOperations, OperationState, RequestError, Stopped};

/// An approved call or a pass in the answer of `GET /grants/live`.
#[derive(Serialize)]
pub(super) struct LiveOperation<'a> {
    /// The id of its request.
    request: &'a Id,
    /// Whether it is under way.
    running: bool,
    /// How far it is, as the page says it.
    state: Cow<'static, str>,
}

/// Every one of `calls` that has a card the page can follow.
pub(super) fn live(calls: &ActiveOperations) -> Vec<LiveOperation<'_>> {
    let passes = calls.passes.iter().map(|pass| LiveOperation {
        request: &pass.request,
        running: false,
        state: pass_words(pass).into(),
    });
    calls
        .states()
        .map(|(request, state, call)| LiveOperation {
            request,
            running: state == OperationState::Running,
            state: state_words(state, call).into(),
        })
        .chain(passes)
        .collect()
}

/// `POST /requests/{id}/revoke`: end the call approved by that request, and the steps that
/// a deployment has left, or the pass that the approval became.
pub(super) async fn revoke(State(state): State<AppState>, Path(id): Path<Id>) -> Response {
    match state.requests.revoke_operation(&state, &id).await {
        // Read only once the call is ended: what cannot be read must not keep it alive.
        Ok(Stopped::Call) => done(
            state
                .requests
                .app_call_access(&id)
                .await
                .and_then(|access| words::revoked(&access))
                .unwrap_or("Revoked. What was already sent may still take effect."),
        ),
        Ok(Stopped::Pass) => done(words::PASS_ENDED),
        Ok(Stopped::Nothing) => json_error(
            StatusCode::CONFLICT,
            "this is over already, so there was nothing to revoke. History shows how it ended",
        ),
        Err(RequestError::NotFound) => json_error(StatusCode::NOT_FOUND, "no such approved call"),
        Err(e) => request_error(&e),
    }
}
