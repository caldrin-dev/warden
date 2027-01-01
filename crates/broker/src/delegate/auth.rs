//! Authenticating a delegate on the agent API listener.

use axum::extract::FromRequestParts;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use warden_broker_proto::DelegateName;

use super::{DelegateError, authenticate, is_token};
use crate::AppState;
use crate::identity::{AuthRejection, require_owner_of_bearer};
use crate::signed::{self, SignedAgent};

/// Extractor: an authenticated delegate. The request must carry exactly one
/// `Authorization: Bearer wdd_…` header with an active delegate's token, come
/// from the owner (by `Tailscale-User-Login`, as for an agent bearer key), and
/// carry no agent credential: a signed request, any `Warden-*` header or the
/// `WardenDevice` scheme is refused. Unknown or revoked tokens get 401, a
/// caller other than the owner 403. Where the broker has no owner login, every
/// token gets 401.
#[derive(Debug, Clone)]
pub struct AuthedDelegate(pub DelegateName);

impl FromRequestParts<AppState> for AuthedDelegate {
    type Rejection = AuthRejection;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if parts.extensions.get::<SignedAgent>().is_some()
            || signed::has_signing_headers(&parts.headers)
        {
            return Err(AuthRejection::Unauthorized);
        }
        let mut values = parts.headers.get_all(AUTHORIZATION).iter();
        let token = values
            .next()
            .filter(|_| values.next().is_none())
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .filter(|token| is_token(token))
            .ok_or(AuthRejection::Unauthorized)?
            .to_owned();
        require_owner_of_bearer(state, &parts.headers)?;
        match authenticate(&state.pool, &token).await {
            Ok(name) => Ok(Self(name)),
            Err(DelegateError::Unknown | DelegateError::Revoked) => {
                Err(AuthRejection::Unauthorized)
            }
            Err(e) => {
                // The error comes from the database, never from the token.
                tracing::error!(error = %e, "delegate token lookup failed");
                Err(AuthRejection::Internal)
            }
        }
    }
}
