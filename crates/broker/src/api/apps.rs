//! What a trusted app can read about itself.

use axum::Json;
use serde::Serialize;
use warden_broker_proto::AppName;

use crate::identity::{HeldRole, TrustedApp};

/// The answer to `GET /v1/apps/self`.
#[derive(Serialize)]
pub(super) struct AppSelf {
    app: AppName,
    roles: Vec<HeldRole>,
}

/// `GET /v1/apps/self`: the app's name and the roles it holds now, none of them if all ended.
pub(super) async fn own(TrustedApp { id, name, roles }: TrustedApp) -> Json<AppSelf> {
    tracing::debug!(app = %name, app_id = %id, roles = roles.len(), "app read itself");
    Json(AppSelf { app: name, roles })
}
