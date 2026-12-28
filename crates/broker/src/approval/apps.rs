//! The owner's list of trusted apps, and removing an app or one of its roles. Only the passkey
//! gives a role; removing one takes the owner's login alone.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use warden_broker_proto::{AppRole, Id};

use super::{Refusal, done, internal_page, json_error, pages, request_error};
use crate::AppState;
use crate::requests::{AuditOutcome, RequestError};

/// `GET /apps`.
pub(super) async fn page(State(state): State<AppState>) -> Response {
    match crate::apps::list(&state.pool).await {
        Ok(apps) => pages::apps::page(&apps, state.clock.now()).into_response(),
        Err(e) => internal_page("trusted apps", &e),
    }
}

/// `POST /apps/{id}/remove`.
pub(super) async fn remove(State(state): State<AppState>, Path(id): Path<Id>) -> Response {
    end(&state, &id, None).await
}

/// `POST /apps/{id}/roles/{role}/remove`.
pub(super) async fn remove_role(
    State(state): State<AppState>,
    Path((id, role)): Path<(Id, AppRole)>,
) -> Response {
    end(&state, &id, Some(role)).await
}

async fn end(state: &AppState, id: &Id, role: Option<AppRole>) -> Response {
    match state.requests.remove_app(id, role).await {
        Ok(AuditOutcome::Recorded) => done("Removed."),
        Ok(AuditOutcome::Missing) => done("Removed. Audit entries are waiting to be written."),
        Err(RequestError::NotFound) => json_error(
            StatusCode::NOT_FOUND,
            "this app does not have that any more; reload the page",
        ),
        // What the general answer names does not list apps.
        Err(RequestError::Audit(cause)) if cause.is_unconfirmed() => {
            Refusal::unconfirmed(&cause, "The apps page shows whether it was.").into_response()
        }
        Err(e) => request_error(&e),
    }
}
