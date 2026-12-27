//! `POST /v1/permissions/check`.

use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use warden_broker_proto::permissions::Needs;

use super::{CallError, Client, json as read_json, json_body};

impl Client {
    /// What this agent would get for `needs` now, as the broker sent it, or `None` from a
    /// broker without the route.
    ///
    /// # Errors
    /// If the server is unreachable or refuses.
    pub(crate) async fn check(&self, needs: &Needs) -> Result<Option<Value>, CallError> {
        let body = json_body(&json!({ "needs": needs }))?;
        let url = self.url("v1/permissions/check")?;
        let resp = self.call(Method::POST, url, Some(body)).await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        read_json(resp, StatusCode::OK).await.map(Some)
    }
}
