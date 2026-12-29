//! The calls made upstream with an approved operation.
//! Each adapter constructs its own upstream call. No endpoint returns a key.
use crate::{commit_signing, proxy};
use axum::body::Bytes;
pub(crate) mod authority;
pub(crate) mod aws;
pub(crate) mod failure;
pub(crate) mod git;
pub(crate) mod github;
pub(crate) mod nomad;
use authority::Step;
pub(crate) use authority::{GithubNeed, Use, send_fetch, send_github};
use failure::Failure;
pub(crate) use github::app_for;
pub(crate) use nomad::{agent_login, management_login, read_health};
pub(crate) mod ssh;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use warden_broker_proto::ProxyRequest;
#[cfg(feature = "fuzzing")]
pub(crate) use {git::packet_directions, github::graph_right};

/// A commit signature with what its audit entry says.
pub(crate) struct Signed {
    pub signature: String,
    pub commit: String,
    pub public_key: String,
    pub key_fingerprint: String,
    /// Computed from the very bytes that were signed.
    pub payload_sha256: String,
}

/// Sign the approved commit, and no other. The caller puts the signature on record before it
/// gives it out.
pub(crate) async fn sign(grant: &Use<'_>, bytes: Bytes) -> Result<Signed, Failure> {
    let payload_sha256 = hex::encode(Sha256::digest(&bytes));
    grant.same_payload(&payload_sha256)?;
    let parsed = commit_signing::payload::parse(&bytes).map_err(|_| Failure::Invalid)?;
    let key = grant
        .state()
        .backend
        .commit_signing_key_of_its_own()
        .await?;
    let policy = key.policy()?;
    let compared = grant.same_destination(&policy.destination_digest())?;
    grant.before_checked_send(Step::Before, &compared).await?;
    let signed = tokio::task::spawn_blocking(move || commit_signing::sign(&key, &bytes, &parsed))
        .await
        .map_err(|_| Failure::Unavailable)?
        .map_err(|_| Failure::Unavailable)?;
    Ok(Signed {
        signature: signed.signature,
        commit: signed.commit,
        public_key: policy.public_key,
        key_fingerprint: policy.key_fingerprint,
        payload_sha256,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    query: Option<String>,
    headers: Vec<(String, String)>,
    body_b64: Option<String>,
}

/// Call the API of the secret `name`. The caller passes the `name`, `method` and `path` that
/// were approved, and has compared `bytes` with the approved digest: only the destination is
/// compared here.
pub(crate) async fn api(
    grant: &Use<'_>,
    name: &warden_broker_proto::SecretName,
    method: &str,
    path: &str,
    bytes: &[u8],
) -> Result<Value, Failure> {
    let call: Call = serde_json::from_slice(bytes).map_err(|_| Failure::Invalid)?;
    let (policy, secret) = grant.state().backend.api_secret_with_value(name).await?;
    if &policy.name != name {
        return Err(Failure::Denied);
    }
    let compared = grant.same_destination(&policy.destination_digest())?;
    let mut url = format!("{}{path}", policy.origin.ascii_serialization());
    if let Some(query) = call.query {
        if query.len() > 4096
            || !query
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b'#' | b'\\'))
        {
            return Err(Failure::Invalid);
        }
        url.push('?');
        url.push_str(&query);
    }
    let req = ProxyRequest {
        url,
        method: method.to_owned(),
        headers: call.headers,
        body_b64: call.body_b64,
    };
    let limits = grant.state().config.proxy;
    let prepared =
        proxy::check(&policy, &req, limits.max_request_bytes).map_err(|_| Failure::Denied)?;
    if prepared.url.path() != path
        || prepared.url.scheme() != "https"
        || prepared.method.as_str() != method
    {
        return Err(Failure::Denied);
    }
    let needles = proxy::Needles::new(secret.expose(), &policy.format.render(secret.expose()));
    grant.before_checked_send(Step::Call, &compared).await?;
    let response = proxy::forward(
        &policy,
        &secret,
        prepared,
        &limits,
        &std::sync::Arc::default(),
    )
    .await
    .map_err(|_| Failure::Unavailable)?;
    drop(secret);
    tokio::task::spawn_blocking(move || json!(proxy::redact_response(&response, &needles)))
        .await
        .map_err(|_| Failure::Unavailable)
}
