//! `POST /v1/permissions/check`: which permissions the agent has, before it starts. It only
//! reads, so it notifies nobody, counts against no limit and is no entry in the audit log.

use axum::extract::State;
use axum::{Extension, Json};
use warden_broker_proto::permissions::{CheckRequest, CheckResponse};

use super::{ApiJson, Failure};
use crate::AppState;
use crate::identity::{AuthedAgent, RuleIdentity};

pub(super) async fn check(
    State(state): State<AppState>,
    AuthedAgent(agent): AuthedAgent,
    Extension(identity): Extension<RuleIdentity>,
    ApiJson(request): ApiJson<CheckRequest>,
) -> Result<Json<CheckResponse>, Failure> {
    let answers = state
        .requests
        .check_needs(&agent, &identity.0, &request.needs)
        .await?;
    tracing::info!(agent = %agent, needs = answers.len(), "permissions checked");
    Ok(Json(CheckResponse { answers }))
}
