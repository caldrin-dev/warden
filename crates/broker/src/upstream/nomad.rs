//! Job mode builds fixed requests and filters results. API mode relies on the
//! selected Nomad ACLs and requires explicit opt-in for response bodies.
use super::Failure;
use crate::policy::NomadTarget;
use warden_broker_proto::TargetName;
mod health;
mod login;
use crate::delegate::{
    intent::{NomadOperation, NomadRequest},
    run::DelegateUse,
};
pub(crate) use health::read_health;
pub(crate) use login::management_login;

pub(crate) async fn agent_login(
    state: &crate::AppState,
    agent: &warden_broker_proto::AgentName,
    target: &NomadTarget,
    rights: &[String],
) -> Result<crate::policy::SecretValue, crate::proxy::ProxyError> {
    let now = state.clock.now();
    let mut claims = json!({"iss":"warden","aud":target.audience,"sub":format!("agent:{agent}"),
        "iat":now,"exp":now.saturating_add(60),"jti":warden_broker_proto::Id::random(),"rights":rights});
    // Scalar claims let Nomad interpolate names in binding rules. Keep health
    // on its original list-only assertion and separate trust domain.
    if target.agent_api {
        for (index, right) in rights.iter().enumerate() {
            let (kind, name) = right
                .split_once(':')
                .ok_or(crate::proxy::ProxyError::Broken)?;
            claims[format!("{kind}_{index}")] = json!(name);
        }
    }
    let request = login::login_request(target, &claims, state.config.proxy.timeout)
        .map_err(|_| crate::proxy::ProxyError::Broken)?;
    login::receive(request, state, rights)
        .await
        .map(crate::policy::SecretValue::new)
        .map_err(|_| crate::proxy::ProxyError::Broken)
}
use reqwest::header::{CONTENT_ENCODING, HeaderValue};
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

async fn send(
    grant: &DelegateUse<'_>,
    target: &NomadTarget,
    rights: &[String],
    builder: reqwest::RequestBuilder,
) -> Result<(Zeroizing<String>, Zeroizing<Vec<u8>>), Failure> {
    let credential = login::exchange(grant, target, rights).await?;
    let mut token = HeaderValue::from_str(&credential).map_err(|_| Failure::Unavailable)?;
    token.set_sensitive(true);
    let limits = grant.state.config.proxy;
    let call = builder
        .header("X-Nomad-Token", token)
        .timeout(limits.timeout);
    grant.before_send().await?;
    let response = call.send().await.map_err(|_| Failure::Unavailable)?;
    let body = bounded(response, limits.max_response_bytes.min(1024 * 1024)).await?;
    Ok((credential, body))
}

async fn bounded(
    mut response: reqwest::Response,
    ceiling: usize,
) -> Result<Zeroizing<Vec<u8>>, Failure> {
    if response.status().as_u16() != 200 || response.headers().contains_key(CONTENT_ENCODING) {
        return Err(Failure::Unavailable);
    }
    let mut body = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.map_err(|_| Failure::Unavailable)? {
        if chunk.len() > ceiling - body.len() {
            return Err(Failure::Unavailable);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    query: Vec<(String, String)>,
    body_b64: String,
}

pub(crate) async fn api(
    grant: &DelegateUse<'_>,
    name: &TargetName,
    rights: &[String],
    method: &str,
    path: &str,
    bytes: &[u8],
) -> Result<Value, Failure> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let payload: Payload = serde_json::from_slice(bytes).map_err(|_| Failure::Invalid)?;
    let target = grant.state.backend.nomad_target(name).await?;
    if target.destination != grant.entry.destination || target.job.is_some() {
        return Err(Failure::Denied);
    }
    let mut url = target.origin.clone();
    url.set_path(path);
    if url.path() != path
        || payload.query.len() > 128
        || payload
            .query
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("token"))
    {
        return Err(Failure::Invalid);
    }
    if !payload.query.is_empty() {
        url.query_pairs_mut().extend_pairs(payload.query);
    }
    let builder = target
        .client
        .request(method.parse().map_err(|_| Failure::Invalid)?, url)
        .header("content-type", "application/json")
        .body(
            STANDARD
                .decode(payload.body_b64)
                .map_err(|_| Failure::Invalid)?,
        );
    let (credential, body) = send(grant, &target, rights, builder).await?;
    if !target.return_body {
        return Ok(json!({"status":200}));
    }
    tokio::task::spawn_blocking(move || {
        let needles = crate::proxy::Needles::new(&credential, &credential);
        if crate::proxy::redact(&body, &needles).1 != 0 {
            return Err(Failure::Unavailable);
        }
        Ok(json!({"status":200,"body_b64":STANDARD.encode(&*body)}))
    })
    .await
    .map_err(|_| Failure::Unavailable)?
}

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

pub(crate) async fn execute(
    grant: &DelegateUse<'_>,
    request: &NomadRequest,
    rights: &[String],
    bytes: &[u8],
) -> Result<Value, Failure> {
    if bytes != b"{}" {
        return Err(Failure::Invalid);
    }
    let target = grant.state.backend.nomad_target(&request.target).await?;
    if target.destination != grant.entry.destination
        || !target
            .job
            .as_ref()
            .is_some_and(|(ns, job)| ns == &request.namespace && job == &request.job)
    {
        return Err(Failure::Denied);
    }
    let mut url = target.origin.clone();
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
    let (_, body) = send(grant, &target, rights, builder).await?;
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
