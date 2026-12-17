//! The delegate API, `/v1/delegate/…`: for delegates only (see
//! [`super::auth::AuthedDelegate`]), on the agent API listener.

use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};

use super::auth::AuthedDelegate;
use crate::AppState;

/// The delegate routes, without state or layers: [`crate::api::router`]
/// merges them and applies its own.
pub fn routes() -> Router<AppState> {
    Router::new().route("/v1/delegate/requests", get(pending))
}

/// The pending requests this delegate may decide.
async fn pending(AuthedDelegate(_delegate): AuthedDelegate) -> Json<Value> {
    Json(json!({ "requests": [] }))
}
