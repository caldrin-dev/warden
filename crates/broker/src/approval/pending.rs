//! The pending screen's routes. Behind the same owner check and same-origin JSON
//! check as every other route of the approval listener (see [`super::router`]).
//!
//! Approving is not one of them. Opening a request only replaces its approval
//! link; the owner then decides on the approval page, with the passkey, exactly
//! as from a notification.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use warden_broker_proto::Id;

use super::{
    ApprovalState, DENIED_UNAUDITED, done, internal, internal_page, json_error, pages,
    passkey_error, request_error,
};
use crate::AppState;
use crate::requests::{AuditOutcome, RequestError};

/// What a request that cannot be opened or denied any more answers: decided,
/// expired, cancelled or unknown, without saying which.
const NOT_PENDING: &str = "this request is no longer pending";

/// Body of `POST /pending/{id}/open`.
#[derive(Serialize)]
struct Opened {
    /// The request's new approval link.
    link: String,
}

/// Body of `GET /pending/live`.
#[derive(Serialize)]
struct LivePending {
    /// The page is another one while the server's clock is wrong. Left out otherwise.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    clock_wrong: bool,
    requests: Vec<LiveRequest>,
    /// The requests that the page asked about and that wait no more. Left out if there are none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    ended: Vec<EndedRequest>,
}

/// Query of `GET /pending/live`.
#[derive(Deserialize)]
pub(super) struct Shown {
    /// The ids of the requests that the page shows, separated by commas.
    #[serde(default)]
    shown: String,
}

/// How a request ended, in the words of the page.
#[derive(Serialize)]
struct EndedRequest {
    id: Id,
    title: &'static str,
    /// The whole line, with the title in it unless its sentence says that already.
    text: String,
}

/// A request or a set still waiting, in the page's order.
#[derive(Serialize)]
struct LiveRequest {
    id: Id,
    /// The requests of the set that still wait. Left out for a request made alone.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    members: Vec<Id>,
    /// Seconds until it expires, unless the server's clock cannot tell or its expiry
    /// cannot be read.
    remaining: Option<i64>,
}

fn refusal(error: &RequestError) -> Response {
    match error {
        RequestError::NotFound => json_error(StatusCode::NOT_FOUND, NOT_PENDING),
        other => request_error(other),
    }
}

/// `GET /pending`.
pub(super) async fn page(State(state): State<AppState>) -> Response {
    match state.requests.pending_requests().await {
        Ok(list) => {
            for request in &list.unreadable {
                // Without the parser's error, which can quote the record.
                let id = request.id.as_ref().map(Id::as_str);
                tracing::warn!(id, "a pending request cannot be read");
            }
            pages::pending_page(&list, state.requests.link_hosts(), state.clock.now())
                .into_response()
        }
        Err(e) => internal_page("pending page", &e),
    }
}

/// `GET /pending/live`: which requests are waiting right now, and how those that the page
/// shows ended, for Pending and an open approval page to refresh without reloading. It says
/// of a request no more than Pending and History do, and nothing of what it asks for. Reads
/// the database only: it changes nothing, and it reads no policy, so polling costs the
/// secret backend nothing.
pub(super) async fn live(State(state): State<AppState>, Query(page): Query<Shown>) -> Response {
    let shown = page.shown.split(',').filter(|id| !id.is_empty());
    let Ok(mut shown) = shown.map(str::parse).collect::<Result<Vec<Id>, _>>() else {
        return json_error(StatusCode::BAD_REQUEST, "invalid request id");
    };
    let now = state.clock.usable_now();
    let expiries = match state.requests.pending_expiries().await {
        Ok(expiries) => expiries,
        Err(e) => return internal("pending live", &e),
    };
    shown.retain(|id| {
        expiries
            .iter()
            .all(|waiting| waiting.id != *id && !waiting.members.contains(id))
    });
    let ended = match state.requests.why_ended(shown).await {
        Ok(ended) => ended,
        Err(e) => return internal("pending live", &e),
    };
    Json(LivePending {
        clock_wrong: now.is_none(),
        requests: expiries
            .into_iter()
            .map(|waiting| LiveRequest {
                id: waiting.id,
                members: waiting.members,
                remaining: now
                    .zip(waiting.expires_at)
                    .map(|(now, expires_at)| expires_at.saturating_sub(now).max(0)),
            })
            .collect(),
        ended: ended
            .into_iter()
            .map(|(id, why)| {
                let (title, text) = why.told_page();
                EndedRequest { id, title, text }
            })
            .collect(),
    })
    .into_response()
}

/// `POST /pending/{id}/open`: a new approval link for a pending request or set. Ceremonies
/// begun on the old link can no longer finish, so they stop taking up room.
pub(super) async fn open(State(state): State<ApprovalState>, Path(id): Path<Id>) -> Response {
    let link = match state.requests.replace_link(&id).await {
        Ok(link) => link,
        Err(e) => return refusal(&e),
    };
    if let Err(e) = state.passkeys.forget_request(&id) {
        return passkey_error(&e);
    }
    Json(Opened {
        link: link.to_string(),
    })
    .into_response()
}

/// `POST /pending/{id}/deny`: what `POST /approve/{token}/deny` does.
pub(super) async fn deny(State(state): State<AppState>, Path(id): Path<Id>) -> Response {
    match state.requests.deny_pending(&id).await {
        Ok(AuditOutcome::Recorded) => done("Denied."),
        Ok(AuditOutcome::Missing) => done(DENIED_UNAUDITED),
        Err(e) => refusal(&e),
    }
}
