//! Nomad only receives broker-constructed requests. Never forward a jobspec,
//! metadata, an upstream error body or a job's environment.
use super::{Failure, Use};
use crate::delegate::intent::{NomadOperation, NomadRequest};
use reqwest::header::{CONTENT_ENCODING, HeaderValue};
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

#[derive(Deserialize)]
struct Job<'a> {
    #[serde(rename = "ID")]
    id: &'a str,
    #[serde(rename = "Namespace")]
    namespace: &'a str,
    #[serde(rename = "Status")]
    status: &'a str,
}

#[derive(Deserialize)]
struct Receipt<'a> {
    #[serde(rename = "DispatchedJobID")]
    child: &'a str,
}

pub(super) async fn execute(
    grant: &Use<'_>,
    request: &NomadRequest,
    bytes: &[u8],
) -> Result<Value, Failure> {
    if bytes != b"{}" {
        return Err(Failure::Invalid);
    }
    let target = grant.state.backend.nomad_target(&request.target).await?;
    if target.destination != grant.entry.destination
        || target.job != request.job
        || target.namespace != request.namespace
    {
        return Err(Failure::Denied);
    }
    let mut url = target.origin;
    url.set_path(&format!("/v1/job/{}", request.job));
    url.query_pairs_mut()
        .append_pair("namespace", request.namespace.as_str());
    let builder = match request.operation {
        NomadOperation::Status => target.client.get(url),
        NomadOperation::Dispatch => {
            url.path_segments_mut()
                .map_err(|()| Failure::Invalid)?
                .push("dispatch");
            url.query_pairs_mut()
                .append_pair("idempotency_token", &grant.entry.fingerprint);
            target.client.post(url).json(&json!({}))
        }
    };
    let mut token =
        HeaderValue::from_str(target.token.expose()).map_err(|_| Failure::Unavailable)?;
    token.set_sensitive(true);
    let limits = grant.state.config.proxy;
    let call = builder
        .header("X-Nomad-Token", token)
        .timeout(limits.timeout);
    grant.before_send().await?;
    let mut response = call.send().await.map_err(|_| Failure::Unavailable)?;
    if response.status().as_u16() != 200 || response.headers().contains_key(CONTENT_ENCODING) {
        return Err(Failure::Unavailable);
    }
    let mut body = Zeroizing::new(Vec::new());
    let ceiling = limits.max_response_bytes.min(1024 * 1024);
    while let Some(chunk) = response.chunk().await.map_err(|_| Failure::Unavailable)? {
        if chunk.len() > ceiling - body.len() {
            return Err(Failure::Unavailable);
        }
        body.extend_from_slice(&chunk);
    }
    match request.operation {
        NomadOperation::Status => {
            let job: Job<'_> = serde_json::from_slice(&body).map_err(|_| Failure::Unavailable)?;
            if job.id != request.job.as_str()
                || job.namespace != request.namespace.as_str()
                || !matches!(job.status, "pending" | "running" | "dead")
            {
                return Err(Failure::Unavailable);
            }
            Ok(json!({"status":200,"job_status":job.status}))
        }
        NomadOperation::Dispatch => {
            let receipt: Receipt<'_> =
                serde_json::from_slice(&body).map_err(|_| Failure::Unavailable)?;
            let suffix = receipt
                .child
                .strip_prefix(request.job.as_str())
                .and_then(|s| s.strip_prefix("/dispatch-"))
                .ok_or(Failure::Unavailable)?;
            let (time, id) = suffix.split_once('-').ok_or(Failure::Unavailable)?;
            if !(1..=20).contains(&time.len())
                || !time.bytes().all(|c| c.is_ascii_digit())
                || id.len() != 8
                || !id.bytes().all(|c| c.is_ascii_hexdigit())
            {
                return Err(Failure::Unavailable);
            }
            Ok(json!({"status":200,"dispatched_job_id":receipt.child}))
        }
    }
}
