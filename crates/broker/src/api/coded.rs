//! What callers are told of a call that failed: the reason, with a code that a program can act
//! on.

use axum::Json;
use axum::extract::{FromRequest, Request};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::{ApiJson, Failure};
use crate::requests::RequestError;

/// Why a call failed.
pub(crate) enum Refused {
    /// A reason that an app can act on, by its `code`.
    Coded(StatusCode, &'static str, String),
    /// Any other, as every route of the agent API answers it.
    Plain(Failure),
}

#[derive(Serialize)]
struct CodedError {
    error: String,
    code: &'static str,
}

impl IntoResponse for Refused {
    fn into_response(self) -> Response {
        match self {
            Self::Coded(status, code, error) => {
                (status, Json(CodedError { error, code })).into_response()
            }
            Self::Plain(failure) => failure.into_response(),
        }
    }
}

impl From<Failure> for Refused {
    fn from(e: Failure) -> Self {
        Self::Plain(e)
    }
}

impl From<RequestError> for Refused {
    fn from(e: RequestError) -> Self {
        Self::Plain(e.into())
    }
}

impl From<sqlx::Error> for Refused {
    fn from(e: sqlx::Error) -> Self {
        RequestError::from(e).into()
    }
}

/// The body `{}`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Nothing {}

/// A JSON body, whose rejections have the code `invalid`.
pub(super) struct CodedJson<T>(pub(super) T);

impl<T, S> FromRequest<S> for CodedJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Refused;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let ApiJson(value) = ApiJson::from_request(req, state)
            .await
            .map_err(|failure| invalid(failure.outcome()))?;
        Ok(Self(value))
    }
}

/// The refusal of a body, for `why`.
pub(super) fn invalid(why: String) -> Refused {
    Refused::Coded(StatusCode::BAD_REQUEST, "invalid", why)
}
