//! What an app is told ahead of the calls that it could ask for.

use axum::extract::State;
use axum::{Extension, Json};
use warden_broker_proto::launch::call::{CheckCalls, CheckedCall};

use super::super::auth::{not_enrolled, usable_now};
use super::not_asked;
use crate::AppState;
use crate::api::coded::{CodedJson, Refused};
use crate::identity::{Launcher, WithRole};
use crate::load::{AppChecks, AppLookups};
use crate::requests::ActingApp;

/// `POST /v1/launch/check`, signed by an app with the role: what would become of each call if a
/// launch of the project asked for it now. It asks nobody and stores nothing, so it needs no launch.
/// What it has the backend read counts as for the calls themselves.
pub(in crate::api) async fn check(
    State(state): State<AppState>,
    Extension(checks): Extension<AppChecks>,
    Extension(lookups): Extension<AppLookups>,
    WithRole { app, .. }: WithRole<Launcher>,
    CodedJson(asked): CodedJson<CheckCalls>,
) -> Result<Json<Vec<CheckedCall>>, Refused> {
    let app = ActingApp {
        id: app.id,
        name: app.name,
    };
    let (limits, by) = ((&checks, &lookups), (&app, usable_now(&state)?));
    let checked = state.requests.check_calls(&state, limits, by, &asked);
    let checked = checked.await.map_err(not_asked)?;
    // The only trace of a check: it is no entry in the audit log.
    let Some(checked) = checked else {
        tracing::info!(
            app = %app.name,
            project = %asked.project,
            calls = asked.calls.len(),
            enrolled = false,
            "calls of a trusted app checked"
        );
        // The same for a project of another launcher and for one that nobody has.
        return Err(not_enrolled());
    };
    tracing::info!(
        app = %app.name,
        project = %asked.project,
        calls = checked.len(),
        covered = checked.iter().filter(|call| call.covered).count(),
        "calls of a trusted app checked"
    );
    Ok(Json(checked))
}
