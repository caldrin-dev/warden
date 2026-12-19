//! Independent registration and schema fixtures for live permission checks.
//! Tests can script any of these routes before the standing defaults.
use super::{Body, Response, Shared, StatusCode, respond};
use serde_json::{Value, json};

pub(super) fn registration(shared: &Shared) -> Response {
    // The standing fixture represents an installation with the registration
    // already accepted. A queued installation update leaves it independent.
    let held = shared.installation_standing.lock().unwrap().clone();
    let Some(body) = held.and_then(|s| serde_json::from_slice::<Value>(&s.body).ok()) else {
        return respond(StatusCode::SERVICE_UNAVAILABLE, &[], Body::empty());
    };
    let data = json!({"id":body["app_id"],"permissions":body["permissions"]});
    respond(StatusCode::OK, &[], Body::from(data.to_string()))
}

pub(super) fn schema() -> Response {
    let data = json!({"components":{"schemas":{"app-permissions":{"properties":{
        "actions":{"enum":["read","write"]},"checks":{"enum":["read","write"]},
        "contents":{"enum":["read","write"]},"issues":{"enum":["read","write"]},
        "metadata":{"enum":["read"]},"pull_requests":{"enum":["read","write"]},
        "repository_projects":{"enum":["read","write","admin"]},
        "workflows":{"enum":["write"]}
    }}}}});
    respond(StatusCode::OK, &[], Body::from(data.to_string()))
}
