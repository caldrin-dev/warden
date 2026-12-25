//! A separate agent-facing operation. Nothing supplied by the caller becomes
//! part of the Nomad URL, ACL selection or response schema.
use super::{NomadTarget, bounded, login};
use crate::proxy::{CallProgress, ProxyError};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::header::HeaderValue;
use serde::Deserialize;
use serde_json::json;
use warden_broker_proto::{AgentName, Id, ProxyResponse};

#[derive(Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
enum Status {
    Pending,
    Running,
    Dead,
}

#[derive(Deserialize, serde::Serialize)]
struct Job<'a> {
    #[serde(rename(deserialize = "Name"))]
    name: &'a str,
    #[serde(rename(deserialize = "Status"))]
    status: Status,
}

fn valid_name(name: &str) -> bool {
    let segment = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if name.len() > 256 {
        return false;
    }
    let Some((parent, child)) = name.split_once('/') else {
        return segment(name);
    };
    segment(parent)
        && !matches!(parent, "." | "..")
        && child
            .strip_prefix("dispatch-")
            .or_else(|| child.strip_prefix("periodic-"))
            .is_some_and(segment)
}

pub(crate) async fn read_health(
    state: &crate::AppState,
    agent: &AgentName,
    target: &NomadTarget,
    progress: &CallProgress,
    still_valid: impl Future<Output = bool>,
) -> Result<ProxyResponse, ProxyError> {
    let policy = target.health_policy.as_ref().ok_or(ProxyError::Broken)?;
    let rights = [format!("policy:{policy}")];
    let now = state.clock.now();
    let claims = json!({"iss":"warden","aud":target.audience,"sub":format!("agent:{agent}"),
        "iat":now,"exp":now.saturating_add(60),"jti":Id::random(),"rights":rights});
    let limits = state.config.proxy;
    let request =
        login::login_request(target, &claims, limits.timeout).map_err(|_| ProxyError::Broken)?;
    progress.connected();
    let credential = login::receive(request, state, &rights)
        .await
        .map_err(|_| ProxyError::Broken)?;
    let mut token = HeaderValue::from_str(&credential).map_err(|_| ProxyError::Broken)?;
    token.set_sensitive(true);
    let mut url = target.origin.clone();
    url.set_path("/v1/jobs");
    url.query_pairs_mut().append_pair("namespace", "*");
    if !still_valid.await {
        return Err(ProxyError::Broken);
    }
    let response = target
        .client
        .get(url)
        .header("X-Nomad-Token", token)
        .send()
        .await
        .map_err(|_| ProxyError::Broken)?;
    if response.headers().contains_key("x-nomad-nexttoken") {
        return Err(ProxyError::Broken);
    }
    let data = bounded(response, limits.max_response_bytes.min(1024 * 1024))
        .await
        .map_err(|_| ProxyError::Broken)?;
    let jobs: Vec<Job<'_>> = serde_json::from_slice(&data).map_err(|_| ProxyError::Broken)?;
    let (mut pending, mut running, mut dead) = (0usize, 0usize, 0usize);
    for job in &jobs {
        if !valid_name(job.name)
            || job
                .name
                .as_bytes()
                .windows(credential.len())
                .any(|part| part.eq_ignore_ascii_case(credential.as_bytes()))
        {
            return Err(ProxyError::Broken);
        }
        match job.status {
            Status::Pending => pending += 1,
            Status::Running => running += 1,
            Status::Dead => dead += 1,
        }
    }
    let body = json!({"pending":pending,"running":running,"dead":dead,"jobs":jobs}).to_string();
    if body.len() > limits.max_response_bytes {
        return Err(ProxyError::TooLarge(limits.max_response_bytes));
    }
    progress.response_started(http::StatusCode::OK);
    progress.received(body.len());
    Ok(ProxyResponse {
        status: 200,
        headers: vec![("content-type".into(), "application/json".into())],
        body_b64: STANDARD.encode(body),
        redactions: 0,
    })
}
