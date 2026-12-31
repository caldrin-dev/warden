//! What a launcher reads of its own, so that it can show it to the person: the rules that the owner
//! saved for its calls, and its requests. It says no more of a call than warden's pages do. It can
//! also pause or remove one of those rules. None of this gives access.

use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde::de::IntoDeserializer as _;
use serde::de::value::Error as ValueError;
use warden_broker_proto::launch::read::{
    AskedStatus, DecidedBy, LauncherRequest, LauncherRequests, LauncherRule, LauncherRules,
    RulePermission, RuleReach, SavedBy,
};
use warden_broker_proto::{Access, Id};

use super::super::coded::Nothing;
use super::super::{ApiJson, Failure};
use crate::AppState;
use crate::identity::{self, WithRole};
use crate::launcher::words::{extent, rule_lets, short_line};
use crate::requests::automatic::{AppRule, CallPermission, CallReach};
use crate::requests::history::{ApprovedBy, Details};
use crate::requests::{ActingApp, HistoryEntry, RequestError};

/// The most requests in one answer, and how many without a `limit`.
const PAGE: u32 = 100;

/// `GET /v1/launch/rules`.
pub(crate) async fn rules(
    State(state): State<AppState>,
    launcher: WithRole<identity::Launcher>,
) -> Result<Json<LauncherRules>, Failure> {
    let rules = state.requests.app_rules(&launcher.app.id).await?;
    Ok(Json(LauncherRules {
        rules: rules.into_iter().map(rule).collect(),
    }))
}

fn rule(saved: AppRule) -> LauncherRule {
    let allows = rule_lets(&saved.rule.scope.agent, &saved.covers);
    LauncherRule {
        id: saved.rule.id,
        state: saved.state,
        scope: reach(saved.covers.reach),
        permission: permission(saved.covers.permission),
        allows,
        saved_at: saved.saved_at,
        saved_by: if saved.by_device {
            SavedBy::Device
        } else {
            SavedBy::Passkey
        },
        ends_at: saved.rule.scope.expires_at,
        last_used_day: saved.last_used_day,
    }
}

fn reach(reach: CallReach) -> RuleReach {
    match reach {
        CallReach::Session {
            project,
            repository,
            repository_id,
            session,
        } => RuleReach::Session {
            project,
            repository,
            repository_id,
            session,
        },
        CallReach::Repository {
            project,
            repository,
            repository_id,
        } => RuleReach::Repository {
            project,
            repository,
            repository_id,
        },
        CallReach::Project { project, account } => RuleReach::Project { project, account },
        CallReach::AllSessions { account } => RuleReach::AllSessions { account },
    }
}

fn permission(permission: CallPermission) -> RulePermission {
    match permission {
        CallPermission::Github { rights } => RulePermission::Github { rights },
        CallPermission::Fetch {} => RulePermission::Fetch {},
        CallPermission::Push { prefixes } => RulePermission::Push { prefixes },
        CallPermission::Api {
            service,
            method,
            path,
        } => RulePermission::Api {
            service,
            method,
            path,
        },
        CallPermission::Ssh { target, user } => RulePermission::Ssh { target, user },
        CallPermission::Commit {} => RulePermission::Commit {},
    }
}

/// `POST /v1/launch/rules/{id}/pause`.
pub(crate) async fn pause(
    State(state): State<AppState>,
    launcher: WithRole<identity::Launcher>,
    Path(id): Path<String>,
    ApiJson(Nothing {}): ApiJson<Nothing>,
) -> Result<StatusCode, Failure> {
    stop(&state, launcher, &id, false).await
}

/// `POST /v1/launch/rules/{id}/remove`.
pub(crate) async fn remove(
    State(state): State<AppState>,
    launcher: WithRole<identity::Launcher>,
    Path(id): Path<String>,
    ApiJson(Nothing {}): ApiJson<Nothing>,
) -> Result<StatusCode, Failure> {
    stop(&state, launcher, &id, true).await
}

async fn stop(
    state: &AppState,
    WithRole { app, .. }: WithRole<identity::Launcher>,
    id: &str,
    deleted: bool,
) -> Result<StatusCode, Failure> {
    // Nothing has an ID that is none.
    let id: Id = id.parse().map_err(|_| RequestError::NotFound)?;
    let by = ActingApp {
        id: app.id,
        name: app.name.clone(),
    };
    state
        .requests
        .stop_app_rule(id.clone(), deleted, by)
        .await?;
    tracing::info!(app = %app.name, rule = %id, deleted, "a rule was stopped by its app");
    Ok(StatusCode::NO_CONTENT)
}

/// What `GET /v1/launch/requests` takes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Page {
    before: Option<Id>,
    limit: Option<u32>,
}

/// `GET /v1/launch/requests`.
pub(crate) async fn requests(
    State(state): State<AppState>,
    launcher: WithRole<identity::Launcher>,
    page: Result<Query<Page>, QueryRejection>,
) -> Result<Json<LauncherRequests>, Failure> {
    let invalid = || {
        let why = format!("give before as a request ID, and limit from 1 to {PAGE}");
        Failure::Client(StatusCode::BAD_REQUEST, why)
    };
    let Query(Page { before, limit }) = page.map_err(|_| invalid())?;
    let limit = limit.unwrap_or(PAGE);
    if !(1..=PAGE).contains(&limit) {
        return Err(invalid());
    }
    let listed = state
        .requests
        .app_requests(&launcher.app.id, before.as_ref(), limit)
        .await?;
    let requests = listed.entries.into_iter().map(request);
    Ok(Json(LauncherRequests {
        requests: requests.collect::<Result<_, _>>()?,
        more: listed.more,
    }))
}

fn request(entry: HistoryEntry) -> Result<LauncherRequest, RequestError> {
    let Access::Call(call) = &entry.request.access else {
        return Err(RequestError::Corrupt(
            "a request of a trusted app is no call".to_owned(),
        ));
    };
    let status: Result<AskedStatus, ValueError> =
        AskedStatus::deserialize(entry.status.as_str().into_deserializer());
    let status =
        status.map_err(|_| RequestError::Corrupt("a request has no known status".to_owned()))?;
    Ok(LauncherRequest {
        by: decided_by(status, &entry.details),
        rule: entry.details.automatic.map(|by_rule| by_rule.linked.rule),
        id: entry.id,
        at: entry.created_at,
        status,
        project: call.project_label.clone(),
        repository: call.repository.clone(),
        session: entry.request.goal.clone(),
        action: short_line(call),
        allows: extent(call).to_owned(),
    })
}

/// By the rule of History: a rule, else what approved it, else who denied it.
fn decided_by(status: AskedStatus, details: &Details) -> Option<DecidedBy> {
    if details.automatic.is_some() {
        return Some(DecidedBy::Rule);
    }
    match &details.approved_by {
        // It has the passkey or the device of that answer, which was to another command.
        Some(_) if details.carried.answered.is_some() => Some(DecidedBy::EarlierAnswer),
        Some(ApprovedBy::Passkey) => Some(DecidedBy::Passkey),
        Some(ApprovedBy::Device { .. }) => Some(DecidedBy::Device),
        None if details.denied_in.is_some() => Some(DecidedBy::App),
        None if status == AskedStatus::Denied => Some(DecidedBy::Owner),
        None => None,
    }
}
