//! Why the approval listener refuses something, before it is an HTTP response.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use warden_broker_proto::ApiError;

use super::{AUDIT_UNAVAILABLE, DESTINATION_CHANGED, LINK_REPLACED, RULE_AGENT_CHANGED};
use crate::AppState;
use crate::operation::EndedBy;
use crate::requests::{BACKEND_UNAVAILABLE, Ended, LinkHash, NotPending, RequestError};

/// A refusal. Its message is safe to show the owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub(crate) status: StatusCode,
    pub(crate) message: String,
    /// Whether it is certain that nothing was changed. The broker signs a refusal only then.
    pub(crate) is_certain: bool,
}

impl Refusal {
    pub(super) fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
            is_certain: true,
        }
    }

    /// The fixed answer to a failure of the server; `error` is logged only. Where it failed is
    /// not known here, so neither is what was done before.
    pub(super) fn internal(context: &str, error: &dyn std::fmt::Display) -> Self {
        tracing::error!(context, error = %error, "approval endpoint failed");
        Self {
            is_certain: false,
            ..Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        }
    }

    /// The fixed answer when the secret backend cannot answer; `detail` is
    /// logged only.
    pub(super) fn backend_unavailable(detail: &dyn std::fmt::Display) -> Self {
        tracing::error!(error = %detail, "secret backend unavailable");
        Self::new(StatusCode::SERVICE_UNAVAILABLE, BACKEND_UNAVAILABLE)
    }

    /// The answer after `cause`, which says that a change may have been made. `look` says where
    /// the owner sees whether it was.
    pub(super) fn unconfirmed(cause: &dyn std::fmt::Display, look: &str) -> Self {
        tracing::error!(error = %cause, "a change was not confirmed");
        Self {
            is_certain: false,
            ..Self::new(StatusCode::SERVICE_UNAVAILABLE, format!("{cause}. {look}"))
        }
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        let error = self.message;
        (self.status, Json(ApiError { error })).into_response()
    }
}

impl From<&RequestError> for Refusal {
    fn from(e: &RequestError) -> Self {
        match e {
            RequestError::NotFound => Self::new(
                StatusCode::NOT_FOUND,
                "this request is no longer pending, or a newer link replaced this one",
            ),
            RequestError::AlreadyDecided => {
                Self::new(StatusCode::CONFLICT, "this request was already decided")
            }
            RequestError::ReplacedChanged => Self::new(StatusCode::CONFLICT, DESTINATION_CHANGED),
            RequestError::PasskeyRemoved
            | RequestError::ApproverDeviceRemoved
            | RequestError::NoApprovalScreen => Self::new(StatusCode::FORBIDDEN, e.to_string()),
            RequestError::AgentRevoked => Self::new(StatusCode::CONFLICT, RULE_AGENT_CHANGED),
            RequestError::PasskeyOnly | RequestError::PasskeyEachTime => {
                Self::new(StatusCode::CONFLICT, e.to_string())
            }
            RequestError::Rejected(_) => Self::new(StatusCode::BAD_REQUEST, e.to_string()),
            RequestError::UnreadableGrant(what) => {
                tracing::error!(error = %what, "refused beside an unreadable grant");
                Self::new(StatusCode::CONFLICT, what.as_str())
            }
            RequestError::Unavailable(detail) => Self::backend_unavailable(detail),
            RequestError::Audit(cause) if cause.is_unconfirmed() => {
                Self::unconfirmed(cause, "Pending, Access and History show whether it was.")
            }
            RequestError::Audit(cause) => {
                tracing::error!(error = %cause, "could not write the audit log; change rolled back");
                Self::new(StatusCode::SERVICE_UNAVAILABLE, AUDIT_UNAVAILABLE)
            }
            RequestError::GithubUnavailable
            | RequestError::ReleaseUnavailable
            | RequestError::UnknownTarget(_)
            | RequestError::UnknownSecret(_)
            | RequestError::TargetInvalid { .. }
            | RequestError::SecretInvalid { .. } => {
                Self::new(StatusCode::SERVICE_UNAVAILABLE, e.to_string())
            }
            _ => Self::internal("request", e),
        }
    }
}

/// The answer when recording the approval of the request behind `link`, which expires at
/// `expires_at`, failed with `error`.
pub(super) async fn not_approved(
    state: &AppState,
    link: &LinkHash,
    expires_at: i64,
    error: RequestError,
) -> Refusal {
    match error {
        RequestError::NotFound | RequestError::AlreadyDecided => {
            undecidable(state, link, expires_at).await
        }
        // The owner's input was fine: what it applies to changed meanwhile.
        RequestError::Rejected(message) => Refusal::new(StatusCode::CONFLICT, message),
        e => Refusal::from(&e),
    }
}

/// Why a ceremony found its request, which expires at `expires_at`, no longer pending.
/// A link that leads to no request existed when the ceremony began, so a newer one
/// replaced it, unless the request has expired since.
pub(super) async fn undecidable(state: &AppState, link: &LinkHash, expires_at: i64) -> Refusal {
    let why = state.requests.why_not_pending(link).await;
    over_since(state, why, expires_at)
}

/// The answer to an approval of what is over, as `why` says, and would have expired at
/// `expires_at`.
pub(super) fn over_since(
    state: &AppState,
    why: Result<NotPending, RequestError>,
    expires_at: i64,
) -> Refusal {
    let expired = || {
        Refusal::new(
            StatusCode::GONE,
            "this request expired before it was approved",
        )
    };
    match why {
        Ok(NotPending::Unknown) if state.clock.now() < expires_at => {
            Refusal::new(StatusCode::CONFLICT, LINK_REPLACED)
        }
        Ok(NotPending::Unknown) => expired(),
        Ok(NotPending::Ended(how)) => match how.by {
            EndedBy::NoAnswer => expired(),
            EndedBy::AgentRevoked => Refusal::new(
                StatusCode::CONFLICT,
                "the agent that made this request was revoked, so nothing was approved",
            ),
            _ => ended(how),
        },
        Ok(NotPending::Decided(_)) => Refusal::from(&RequestError::AlreadyDecided),
        Err(e) => Refusal::from(&e),
    }
}

/// The answer for a request that ended without the owner, as `how` says.
pub(super) fn ended(how: Ended) -> Refusal {
    Refusal::new(
        StatusCode::CONFLICT,
        format!("{}. {}", how.title(), how.told_owner()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The broker signs that nothing was approved only where that is certain, so a failure inside
    /// it, which may have come after a change, must not count as such.
    #[test]
    fn a_failure_inside_the_broker_is_not_certain_to_have_changed_nothing() {
        for error in [
            RequestError::Internal("a token changed its request"),
            RequestError::Db(sqlx::Error::PoolClosed),
            RequestError::Corrupt("a grant".to_owned()),
        ] {
            let refusal = Refusal::from(&error);
            assert!(!refusal.is_certain, "{error:?}");
            assert_eq!(refusal.status, StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(refusal.message, "internal error");
        }
        for error in [
            RequestError::AlreadyDecided,
            RequestError::PasskeyOnly,
            RequestError::ApproverDeviceRemoved,
            RequestError::NoApprovalScreen,
        ] {
            assert!(Refusal::from(&error).is_certain, "{error:?}");
        }
    }
}
