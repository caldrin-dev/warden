//! One call of the API of a secret, by the checks, the limits and the redaction of the proxy.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};
use warden_broker_proto::{ProxyRequest, SecretName};

use super::authority::Step;
use super::{Failure, Use};
use crate::policy::ApiSecretPolicy;
use crate::proxy::{self, Prepared, ProxyError, Refusal};

/// What the payload of a call says. Its secret, its method and its path are in what was approved.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Call {
    query: Option<String>,
    headers: Vec<(String, String)>,
    body_b64: Option<String>,
}

impl Call {
    /// One without a body.
    pub(crate) const fn new(query: Option<String>, headers: Vec<(String, String)>) -> Self {
        Self {
            query,
            headers,
            body_b64: None,
        }
    }

    /// The one that `bytes` make.
    pub(crate) fn read(bytes: &[u8]) -> Result<Self, Failure> {
        serde_json::from_slice(bytes).map_err(|_| Failure::Invalid)
    }

    /// The same call, without a question mark that nothing follows.
    pub(crate) fn without_empty_query(mut self) -> Self {
        self.query = self.query.filter(|query| !query.is_empty());
        self
    }

    pub(crate) fn query(&self) -> &str {
        self.query.as_deref().unwrap_or_default()
    }

    fn has_valid_query(&self) -> bool {
        let query = self.query();
        query.len() <= 4096
            && query
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b'#' | b'\\'))
    }

    pub(crate) fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    /// The body, empty if there is none. `None` if it is not standard base64.
    pub(crate) fn body(&self) -> Option<Vec<u8>> {
        STANDARD
            .decode(self.body_b64.as_deref().unwrap_or_default())
            .ok()
    }
}

/// What is sent for `call` of `method` to `path`, with a body of at most `max_body` bytes, if the
/// `policy` allows it. The credential is not in it.
///
/// # Errors
/// The first rule that it breaks.
pub(crate) fn prepare(
    policy: &ApiSecretPolicy,
    method: &str,
    path: &str,
    call: Call,
    max_body: usize,
) -> Result<Prepared, Refusal> {
    let mut url = format!("{}{path}", policy.origin.ascii_serialization());
    if let Some(query) = call.query {
        url.push('?');
        url.push_str(&query);
    }
    let req = ProxyRequest {
        url,
        method: method.to_owned(),
        headers: call.headers,
        body_b64: call.body_b64,
    };
    let prepared = proxy::check(policy, &req, max_body)?;
    if prepared.url.path() != path || prepared.url.scheme() != "https" {
        return Err(Refusal::Path);
    }
    if prepared.method.as_str() != method {
        return Err(Refusal::Method);
    }
    Ok(prepared)
}

/// Call the API of the secret `name`. The caller passes the `name`, `method` and `path` that
/// were approved, and has compared the bytes of `call` with the approved digest: only the
/// destination is compared here.
pub(crate) async fn execute(
    grant: &Use<'_>,
    name: &SecretName,
    method: &str,
    path: &str,
    call: Call,
) -> Result<Value, Failure> {
    let (policy, secret) = grant.state().backend.api_secret_with_value(name).await?;
    if &policy.name != name {
        return Err(Failure::Denied);
    }
    let compared = grant.same_destination(&policy.destination_digest())?;
    if !call.has_valid_query() {
        return Err(Failure::Invalid);
    }
    let limits = grant.state().config.proxy;
    let prepared = prepare(&policy, method, path, call, limits.max_request_bytes)
        .map_err(|_| Failure::Denied)?;
    let needles = proxy::Needles::new(secret.expose(), &policy.format.render(secret.expose()));
    grant.before_checked_send(Step::Call, &compared).await?;
    let progress = Arc::default();
    let response = proxy::forward(&policy, &secret, prepared, &limits, &progress)
        .await
        .map_err(|error| {
            if !progress.sent() {
                match error {
                    ProxyError::Unreachable | ProxyError::Timeout => grant.not_connected(&error),
                    _ => grant.not_prepared(&error),
                }
            }
            Failure::Unavailable
        })?;
    drop(secret);
    tokio::task::spawn_blocking(move || json!(proxy::redact_response(&response, &needles)))
        .await
        .map_err(|_| Failure::Unavailable)
}
