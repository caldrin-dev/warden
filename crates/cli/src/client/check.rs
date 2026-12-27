//! `POST /v1/permissions/check` and `POST /v1/permissions/request`.

use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use warden_broker_proto::permissions::Needs;
use warden_broker_proto::request_set::{SetRequest, SetResponse};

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

    /// Ask the owner for what is missing of `asked`, or `None` from a broker without the
    /// route, which has then requested nothing.
    ///
    /// # Errors
    /// If the server is unreachable or refuses.
    pub(crate) async fn request_set(
        &self,
        asked: &SetRequest,
    ) -> Result<Option<SetResponse>, CallError> {
        let mut url = self.url("v1/permissions/request")?;
        // As for a single request for GitHub tokens.
        url.query_pairs_mut().append_pair("partial", "1");
        let resp = self
            .call(Method::POST, url, Some(json_body(asked)?))
            .await?;
        match resp.status() {
            StatusCode::NOT_FOUND => Ok(None),
            // It made no request.
            StatusCode::OK => read_json(resp, StatusCode::OK).await.map(Some),
            _ => read_json(resp, StatusCode::CREATED).await.map(Some),
        }
    }
}
