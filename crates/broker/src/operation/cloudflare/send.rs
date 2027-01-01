//! Exchange a permission for a short-lived token. Only a child can reach the data API.
use super::{Classified, address, classify};
use crate::{
    github_http,
    operation::{Guard, Reply, Sent},
    policy::cloudflare::{Target, valid_id},
    proxy::{Needles, redact},
};
use http::{
    HeaderValue, Method,
    header::{AUTHORIZATION, CONTENT_TYPE, ETAG, RETRY_AFTER},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Duration;
use warden_broker_proto::{
    TargetName,
    cloudflare::r2 as metadata,
    operation::{Operation, Request},
};
use zeroize::Zeroizing;

const TTL: i64 = 180;

pub(crate) async fn execute(
    guard: Guard<'_>,
    request: Request<'_>,
    payload: Option<reqwest::Body>,
) -> Sent<Reply> {
    let streaming = payload.is_some();
    let Some((target, classified, call)) = prepare(&guard, request, payload).await else {
        return Sent::Never(None);
    };
    let state = guard.state();
    let Some((name, _)) = guard.scope().on_target() else {
        return Sent::Never(None);
    };
    let Some(child) = issue(&guard, &target, &classified, name, streaming).await else {
        return Sent::Never(None);
    };
    // The account verification endpoint can return active while data services
    // still reject the child (observed for KV even after two seconds). Give the
    // token time to propagate before the final grant check. Never replay a call.
    // warden-wvll.9: the scripted upstream accepts a new token immediately.
    // Moving the runtime clock would also expire concurrent liveness checks.
    if !cfg!(feature = "testkit") || target.origin == super::ORIGIN {
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    let operation = guard.scope().operation.to_string();
    let answer = dispatch(guard, request, call, &target, &child).await;
    if remove(&target, &child.id).await {
        forget(&state.pool, &operation).await;
    }
    answer
}

async fn prepare(
    guard: &Guard<'_>,
    request: Request<'_>,
    payload: Option<reqwest::Body>,
) -> Option<(Target, Classified, reqwest::Request)> {
    let (state, scope) = (guard.state(), guard.scope());
    let (name, provider) = scope.on_target()?;
    let target = state.backend.cloudflare(name).await.ok()?;
    let policy = classify(request, &target.binding).ok()?;
    if scope.destination.as_str() != target.binding.destination
        || *provider != policy.provider
        || scope.authority != policy.authority
        || scope.output != policy.output
        || Operation::bind(scope, request, state.clock.usable_now()?)
            .ok()?
            .digest()
            != guard.digest()
    {
        return None;
    }
    let url = if request.path_and_query.path().starts_with("/r2-s3/") {
        super::r2::destination(request, &target.binding.account)?
    } else {
        address(&target.origin, request.path_and_query.as_str()).ok()?
    };
    // The scripted HTTPS upstream serves both the control and object APIs.
    #[cfg(feature = "testkit")]
    let url = match request.path_and_query.as_str().strip_prefix("/r2-s3/") {
        Some(path) if target.origin != super::ORIGIN => {
            address(&target.origin, &format!("/{path}")).ok()?
        }
        _ => url,
    };
    let mut call = target.client.request(request.method.clone(), url);
    for &(name, value) in request.headers {
        if name.as_str() != warden_broker_proto::cloudflare::upload::MARKER {
            call = call.header(name, value);
        }
    }
    let call = match (super::manifest(request).ok()?, payload) {
        (Some(info), Some(body)) => call.header("content-length", info.size).body(body),
        (None, None) => call.body(request.body.to_vec()),
        _ => return None,
    }
    .build()
    .ok()?;
    guard.check_live().await.ok()?;
    Some((target, policy, call))
}

fn bearer(value: &str) -> Option<HeaderValue> {
    let text = Zeroizing::new(format!("Bearer {value}"));
    let mut header = HeaderValue::from_str(&text).ok()?;
    header.set_sensitive(true);
    Some(header)
}

#[derive(Deserialize)]
struct Envelope<T> {
    success: bool,
    result: T,
}

async fn control<T: serde::de::DeserializeOwned>(
    target: &Target,
    method: Method,
    suffix: &str,
    body: Option<Value>,
) -> Option<T> {
    let mut url = url::Url::parse(&target.origin).ok()?;
    if url.scheme() != "https" || url.origin().ascii_serialization() != target.origin {
        return None;
    }
    {
        let mut path = url.path_segments_mut().ok()?;
        path.extend([
            "client",
            "v4",
            "accounts",
            target.binding.account.as_str(),
            "tokens",
        ]);
        if !suffix.is_empty() {
            path.push(suffix.strip_prefix('/')?);
        }
    }
    let mut request = target
        .client
        .request(method, url)
        .header(AUTHORIZATION, bearer(&target.issuer)?)
        .header("accept-encoding", "identity")
        .timeout(Duration::from_secs(10));
    if let Some(value) = body {
        request = request.json(&value);
    }
    let response = request.send().await.ok()?;
    if !response.status().is_success() {
        return None;
    }
    let bytes = github_http::read_body(response, 1024 * 1024).await.ok()?;
    let data: Envelope<T> = serde_json::from_slice(&bytes).ok()?;
    data.success.then_some(data.result)
}

#[derive(Deserialize)]
struct Group {
    id: String,
    name: String,
}
#[derive(Deserialize)]
struct Policy {
    effect: String,
    resources: Value,
    permission_groups: Vec<Group>,
}
#[derive(Deserialize)]
struct Child {
    id: String,
    name: String,
    status: String,
    expires_on: String,
    policies: Vec<Policy>,
    #[serde(deserialize_with = "secret")]
    value: Zeroizing<String>,
}

fn secret<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(d).map(Zeroizing::new)
}

async fn issue(
    guard: &Guard<'_>,
    target: &Target,
    policy: &Classified,
    name: &TargetName,
    streaming: bool,
) -> Option<Child> {
    let groups: Vec<Group> = control(target, Method::GET, "/permission_groups", None).await?;
    let mut matches = groups.iter().filter(|group| group.name == policy.group);
    let group = matches.next()?;
    if matches.next().is_some() || !valid_id(&group.id) {
        return None;
    }
    let state = guard.state();
    let operation = guard.scope().operation.as_str();
    let now = state.clock.usable_now()?;
    let end = now.checked_add(TTL)?;
    // Leave time to revoke after streaming without racing the recovery sweep.
    let retry = if streaming { end - 15 } else { now + 60 };
    let label = format!("warden-{operation}");
    let expires = jiff::Timestamp::from_second(end).ok()?.to_string();
    let resources = &policy.resources;
    let body = json!({"name":label,"expires_on":expires,"policies":[{"effect":"allow","resources":resources,"permission_groups":[{"id":group.id}]}]});
    sqlx::query("INSERT INTO cloudflare_tokens (operation,target,account,expires_at,retry_at) VALUES($1,$2,$3,$4,$5)")
        .bind(operation).bind(name.as_str()).bind(&target.binding.account).bind(end).bind(retry)
        .execute(&state.pool).await.ok()?;
    guard.check_live().await.ok()?;
    let child: Child = control(target, Method::POST, "", Some(body)).await?;
    if !valid_id(&child.id) || child.name != label {
        return None;
    }
    let stored = sqlx::query(
        "UPDATE cloudflare_tokens SET token_id=$1 WHERE operation=$2 AND token_id IS NULL",
    )
    .bind(&child.id)
    .bind(operation)
    .execute(&state.pool)
    .await
    .is_ok_and(|r| r.rows_affected() == 1);
    if !stored || !child.accepts(group, resources, end) {
        if remove(target, &child.id).await {
            forget(&state.pool, operation).await;
        }
        return None;
    }
    Some(child)
}

impl Child {
    fn accepts(&self, group: &Group, resources: &Value, end: i64) -> bool {
        let [policy] = self.policies.as_slice() else {
            return false;
        };
        let [issued] = policy.permission_groups.as_slice() else {
            return false;
        };
        self.status == "active"
            && self.value.starts_with("cfat_")
            && (32..=512).contains(&self.value.len())
            && self
                .expires_on
                .parse::<jiff::Timestamp>()
                .is_ok_and(|v| v.as_second() == end && v.subsec_nanosecond() == 0)
            && policy.effect == "allow"
            && policy.resources == *resources
            && issued.id == group.id
            && issued.name == group.name
    }
}

async fn dispatch(
    guard: Guard<'_>,
    request: Request<'_>,
    mut call: reqwest::Request,
    target: &Target,
    child: &Child,
) -> Sent<Reply> {
    let state = guard.state();
    let Some((name, _)) = guard.scope().on_target() else {
        return Sent::Never(None);
    };
    if !state.backend.cloudflare(name).await.is_ok_and(|current| {
        current.binding.destination == target.binding.destination
            && current.issuer == target.issuer
            && classify(request, &current.binding).is_ok()
    }) {
        return Sent::Never(None);
    }
    if request.path_and_query.path().starts_with("/r2-s3/") {
        let hash = super::manifest(request)
            .ok()
            .flatten()
            .map(|m| hex::encode(m.hash));
        let Some(signed) = super::r2::sign(call, &child.id, &child.value, state.clock.now(), hash)
        else {
            return Sent::Never(None);
        };
        call = signed;
    } else {
        let Some(header) = bearer(&child.value) else {
            return Sent::Never(None);
        };
        call.headers_mut().insert(AUTHORIZATION, header);
    }
    let deadline = guard.live_until();
    if guard.before_send().await.is_err() {
        return Sent::Unknown;
    }
    let Ok(left) = u64::try_from(deadline.saturating_sub(state.clock.now())) else {
        return Sent::Unknown;
    };
    if left == 0 {
        return Sent::Unknown;
    }
    let budget = if matches!(super::manifest(request), Ok(Some(_))) {
        let Ok(expiry) = child.expires_on.parse::<jiff::Timestamp>() else {
            return Sent::Never(None);
        };
        let remaining = expiry
            .as_second()
            .saturating_sub(state.clock.now())
            .saturating_sub(30);
        u64::try_from(remaining).unwrap_or_default()
    } else {
        45
    };
    if budget == 0 {
        return Sent::Never(None);
    }
    *call.timeout_mut() = Some(Duration::from_secs(left.min(budget)));
    let Ok(response) = target.client.execute(call).await else {
        return Sent::Unknown;
    };
    read(
        response,
        request
            .path_and_query
            .path()
            .starts_with("/r2-s3/")
            .then_some(request.method.as_str()),
        state.limits.proxy.max_response_bytes,
        &child.value,
        &target.issuer,
    )
    .await
    .map_or(Sent::Unknown, Sent::Answered)
}

async fn read(
    response: reqwest::Response,
    r2_method: Option<&str>,
    limit: usize,
    child: &str,
    issuer: &str,
) -> Option<Reply> {
    let repeats = |bytes: &[u8]| {
        [child, issuer].iter().any(|token| {
            redact(bytes, &Needles::new(token, "")).1 != 0
                || bytes
                    .windows(token.len())
                    .any(|w| w.eq_ignore_ascii_case(token.as_bytes()))
        })
    };
    let status = response.status().as_u16();
    let mut headers = Vec::new();
    let extra = r2_method.and_then(|method| metadata::field(method, status));
    for name in [CONTENT_TYPE, ETAG, RETRY_AFTER]
        .into_iter()
        .chain(extra.map(http::HeaderName::from_static))
    {
        let mut values = response.headers().get_all(&name).iter();
        let Some(value) = values.next() else {
            // This adapter only delivers single-range partial responses.
            if name == http::header::CONTENT_RANGE && status == 206 {
                return None;
            }
            continue;
        };
        if values.next().is_some() || repeats(value.as_bytes()) {
            return None;
        }
        headers.push((name.to_string(), value.to_str().ok()?.to_owned()));
    }
    let body = github_http::read_answer(response, limit).await.ok()?;
    if let Some(method) = r2_method
        && let Some(name) = extra
        && let Some((_, value)) = headers.iter().find(|(key, _)| key == name)
        && !metadata::valid(method, status, value, body.len())
    {
        return None;
    }
    if repeats(&body) {
        return None;
    }
    Some(Reply {
        status,
        headers,
        body,
    })
}

pub(super) async fn remove(target: &Target, id: &str) -> bool {
    if !valid_id(id) {
        return false;
    }
    let result: Option<Value> = control(target, Method::DELETE, &format!("/{id}"), None).await;
    result.is_some_and(|v| v.get("id").and_then(Value::as_str) == Some(id))
}

pub(super) async fn forget(pool: &sqlx::PgPool, operation: &str) {
    if sqlx::query("DELETE FROM cloudflare_tokens WHERE operation=$1")
        .bind(operation)
        .execute(pool)
        .await
        .is_err()
    {
        tracing::warn!("Cloudflare token cleanup could not be recorded");
    }
}
