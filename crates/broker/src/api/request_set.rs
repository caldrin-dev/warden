//! `POST /v1/permissions/request`: ask the owner for several permissions at once.

use axum::extract::{RawQuery, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use warden_broker_proto::request_set::{SetRequest, SetResponse};

use super::{ApiJson, Failure, says};
use crate::AppState;
use crate::identity::{AuthedAgent, RuleIdentity};

/// Largest accepted body, in bytes: 20 needs, each with the longest that a request may name.
pub(super) const BODY_LIMIT: usize = 64 * 1024;

pub(super) async fn create(
    State(state): State<AppState>,
    AuthedAgent(agent): AuthedAgent,
    Extension(identity): Extension<RuleIdentity>,
    RawQuery(query): RawQuery,
    ApiJson(asked): ApiJson<SetRequest>,
) -> Result<(StatusCode, Json<SetResponse>), Failure> {
    let key = Some(identity.0.as_str());
    // As for a single request.
    let accepts_partial = says(query.as_deref(), "partial", "1");
    let answered = state
        .requests
        .request_set(&agent, &asked, key, accepts_partial)
        .await?;
    let status = match &answered.set {
        Some(set) => {
            tracing::info!(agent = %agent, set = %set, "requests created together");
            StatusCode::CREATED
        }
        None => StatusCode::OK,
    };
    Ok((status, Json(answered)))
}
