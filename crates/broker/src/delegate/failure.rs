//! A fixed error vocabulary. No upstream, storage, payload or parse detail
//! crosses the controller boundary.
use crate::{
    audit::AuditError, identity::clock_wrong, policy::PolicyError, requests::RequestError,
};
use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};

#[derive(Debug)]
pub(super) enum Failure {
    Invalid,
    Denied,
    Missing,
    Conflict,
    Expired,
    Unavailable,
    Busy,
    ClockWrong,
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let (status, reason) = match self {
            Self::ClockWrong => return clock_wrong(),
            Self::Invalid => (StatusCode::BAD_REQUEST, "invalid"),
            Self::Denied => (StatusCode::FORBIDDEN, "denied"),
            Self::Missing => (StatusCode::NOT_FOUND, "unknown"),
            Self::Conflict => (StatusCode::CONFLICT, "conflict"),
            Self::Expired => (StatusCode::GONE, "expired"),
            Self::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
            Self::Busy => (StatusCode::TOO_MANY_REQUESTS, "busy"),
        };
        (status, Json(serde_json::json!({"error":reason}))).into_response()
    }
}
impl From<sqlx::Error> for Failure {
    fn from(_: sqlx::Error) -> Self {
        Self::Unavailable
    }
}
impl From<RequestError> for Failure {
    fn from(_: RequestError) -> Self {
        Self::Unavailable
    }
}
impl From<AuditError> for Failure {
    fn from(_: AuditError) -> Self {
        Self::Unavailable
    }
}
impl From<PolicyError> for Failure {
    fn from(reason: PolicyError) -> Self {
        match reason {
            PolicyError::NotFound(_) | PolicyError::UnknownSecret(_) | PolicyError::NoGithubApp => {
                Self::Denied
            }
            _ => Self::Unavailable,
        }
    }
}
