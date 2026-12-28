//! Authenticate each classified call at a fixed upstream. A matching
//! installation, numerical repository ID, repository name and exact set of
//! rights are all required. The token never travels to a controller.
use super::super::limit;
use super::{Action, Failure, Use, requests};
use crate::{
    github_app::{self, InstallationToken, MintError},
    github_http::{self, Payload},
    launcher::enrolment,
    proxy,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::{HeaderMap, Method};
use secrecy::ExposeSecret as _;
use serde::Deserialize;
use serde_json::{Value, json};
use warden_broker_proto::release::RepoName;
use zeroize::Zeroizing;

mod graph;
pub(super) mod rest;

#[cfg(feature = "fuzzing")]
pub(in crate::delegate) fn graph_right(data: &[u8]) -> Option<String> {
    let repo = RepoName::try_from("example/service".to_owned()).ok()?;
    graph::classify(&repo, data).ok().map(|(right, _, _)| right)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    repository: RepoName,
    method: String,
    path: String,
    #[serde(default)]
    query: String,
    #[serde(default)]
    accept: String,
    #[serde(default)]
    body_b64: String,
}

enum Binding {
    Direct,
    Repository(String),
    Pull(String),
    Subject(String),
}

struct Call {
    repo: RepoName,
    action: Action,
    method: Method,
    resource: String,
    accept: &'static str,
    payload: Payload,
    binding: Binding,
}

fn parse(data: &[u8]) -> Result<Call, Failure> {
    let wire: Wire = serde_json::from_slice(data).map_err(|_| Failure::Invalid)?;
    if !enrolment::path(&wire.path)
        || wire
            .repository
            .as_str()
            .bytes()
            .any(|b| b.is_ascii_uppercase())
    {
        return Err(Failure::Denied);
    }
    let body = STANDARD
        .decode(&wire.body_b64)
        .map_err(|_| Failure::Invalid)?;
    let method = Method::from_bytes(wire.method.as_bytes()).map_err(|_| Failure::Invalid)?;
    let (right, payload, binding) =
        if wire.path == "/graphql" && method == Method::POST && wire.query.is_empty() {
            graph::classify(&wire.repository, &body)?
        } else {
            let (right, payload) = rest::classify(
                &wire.repository,
                &wire.method,
                &wire.path,
                &wire.query,
                &body,
            )?;
            (right.into(), payload, Binding::Direct)
        };
    let accept = match wire.accept.as_str() {
        ""
        | "*/*"
        | "application/json"
        | "application/vnd.github+json"
        | "application/vnd.github.v3+json"
        | "application/vnd.github.merge-info-preview+json, application/vnd.github.nebula-preview" => {
            github_http::JSON
        }
        "application/vnd.github.v3.diff" | "application/vnd.github.diff"
            if method == Method::GET =>
        {
            "application/vnd.github.v3.diff"
        }
        "application/vnd.github.v3.patch" | "application/vnd.github.patch"
            if method == Method::GET =>
        {
            "application/vnd.github.v3.patch"
        }
        "application/vnd.github.raw+json" | "application/vnd.github.raw"
            if method == Method::GET =>
        {
            github_http::RAW
        }
        _ => return Err(Failure::Denied),
    };
    let mut resource = wire.path.clone();
    if !wire.query.is_empty() {
        resource.push('?');
        resource.push_str(&wire.query);
    }
    let action = Action::Github {
        method: wire.method,
        path: wire.path,
        right,
    };
    if !action.valid(&wire.repository) {
        return Err(Failure::Denied);
    }
    Ok(Call {
        repo: wire.repository,
        action,
        method,
        resource,
        accept,
        payload,
        binding,
    })
}

pub(in crate::delegate) fn classify(data: &[u8]) -> Result<Value, Failure> {
    let call = parse(data)?;
    Ok(json!({"repository":call.repo,"action":call.action,"digest":requests::digest(data)}))
}

pub(super) async fn mint(grant: &Use<'_>) -> Result<InstallationToken, Failure> {
    let state = grant.state;
    let i = &grant.entry.intent;
    let (revision, id) = limit::authorized(state, grant.delegate, i).await?;
    let id = id.ok_or(Failure::Denied)?;
    let (app, wanted) = limit::app_for(state, i).await?;
    if revision != grant.entry.revision
        || app.policy().destination_digest() != grant.entry.destination
    {
        return Err(Failure::Denied);
    }
    grant.live().await?;
    let minted = github_app::mint_native(
        &state.github,
        &app,
        id,
        &i.repository,
        &wanted,
        state.clock.now(),
    )
    .await
    .map_err(|error| {
        tracing::warn!(delegate = %grant.delegate, %error, "minting a GitHub token for a controller failed");
        match error {
            // The installation lacks a permission or the repository. Nothing was sent, and
            // a retry gets the same answer.
            MintError::NotAccessible => Failure::Denied,
            _ => Failure::Unavailable,
        }
    })?;
    if minted.granted != wanted || minted.token.expires_at <= state.clock.now() {
        return Err(Failure::Denied);
    }
    grant.live().await?;
    Ok(minted.token)
}

pub(super) async fn send(
    grant: &Use<'_>,
    token: &InstallationToken,
    method: Method,
    resource: &str,
    accept: &'static str,
    payload: Payload,
) -> Result<reqwest::Response, Failure> {
    let api = &grant.state.github;
    let url = api.base().join(resource).map_err(|_| Failure::Invalid)?;
    if url.origin() != api.base().origin()
        || url.path() != resource.split('?').next().unwrap_or_default()
        || url.scheme() != "https"
        || url.fragment().is_some()
    {
        return Err(Failure::Denied);
    }
    let client = api.client().map_err(|_| Failure::Unavailable)?;
    let request = github_http::request(
        &client,
        method,
        url,
        token.token.expose_secret(),
        accept,
        payload,
    )
    .map_err(|_| Failure::Unavailable)?;
    grant.before_send().await?;
    if token.expires_at <= grant.state.clock.now() {
        return Err(Failure::Expired);
    }
    let response = github_http::send(request)
        .await
        .map_err(|_| Failure::Unavailable)?;
    if response.status().is_redirection() {
        return Err(Failure::Denied);
    }
    Ok(response)
}

async fn verify_node(
    grant: &Use<'_>,
    token: &InstallationToken,
    binding: &Binding,
) -> Result<(), Failure> {
    let repo = &grant.entry.intent.repository;
    let (id, shape) = match binding {
        Binding::Direct => return Ok(()),
        Binding::Repository(id) => (id, "...on Repository{nameWithOwner}"),
        Binding::Pull(id) => (id, "...on PullRequest{repository{nameWithOwner}}"),
        Binding::Subject(id) => (
            id,
            "...on PullRequest{repository{nameWithOwner}} ...on Issue{repository{nameWithOwner}}",
        ),
    };
    let payload = json!({"query":format!("query($id:ID!){{node(id:$id){{id {shape}}}}}"),"variables":{"id":id}});
    let resp = send(
        grant,
        token,
        Method::POST,
        "/graphql",
        github_http::JSON,
        Payload::Json(payload.to_string()),
    )
    .await?;
    if !resp.status().is_success() {
        return Err(Failure::Denied);
    }
    let result = github_http::read_body(resp, 16384)
        .await
        .map_err(|_| Failure::Unavailable)?;
    let v: Value = serde_json::from_slice(&result).map_err(|_| Failure::Denied)?;
    let node = &v["data"]["node"];
    let owner = if matches!(binding, Binding::Repository(_)) {
        node
    } else {
        &node["repository"]
    };
    if v.get("errors").is_some()
        || node["id"].as_str() != Some(id.as_str())
        || !owner["nameWithOwner"]
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case(repo.as_str()))
    {
        return Err(Failure::Denied);
    }
    Ok(())
}

/// An explicitly bound endpoint uses the exact approved path and method.
/// Payload fields cannot override headers, credentials or the URL.
fn repository_call(
    grant: &Use<'_>,
    data: &[u8],
    method: &str,
    path: &str,
) -> Result<Call, Failure> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        query: Vec<(String, String)>,
        body_b64: String,
    }
    let body: Body = serde_json::from_slice(data).map_err(|_| Failure::Invalid)?;
    if body.query.len() > 128
        || body.query.iter().any(|(k, _)| {
            ["access_token", "client_secret", "_method"]
                .iter()
                .any(|name| k.eq_ignore_ascii_case(name))
        })
    {
        return Err(Failure::Invalid);
    }
    let mut resource = path.to_owned();
    if !body.query.is_empty() {
        resource.push('?');
        resource.push_str(
            &url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(body.query)
                .finish(),
        );
    }
    let payload = if body.body_b64.is_empty() {
        Payload::Empty
    } else {
        if matches!(method, "GET" | "HEAD") {
            return Err(Failure::Invalid);
        }
        let raw = STANDARD
            .decode(body.body_b64)
            .map_err(|_| Failure::Invalid)?;
        let json = String::from_utf8(raw).map_err(|_| Failure::Invalid)?;
        serde_json::from_str::<serde::de::IgnoredAny>(&json).map_err(|_| Failure::Invalid)?;
        Payload::Json(json)
    };
    Ok(Call {
        repo: grant.entry.intent.repository.clone(),
        action: grant.entry.intent.action.clone(),
        method: method.parse().map_err(|_| Failure::Invalid)?,
        resource,
        accept: github_http::JSON,
        payload,
        binding: Binding::Direct,
    })
}

pub(super) async fn execute(grant: &Use<'_>, data: &[u8]) -> Result<Value, Failure> {
    let call = match &grant.entry.intent.action {
        Action::GithubRest { method, path, .. } => repository_call(grant, data, method, path)?,
        _ => parse(data)?,
    };
    if call.action != grant.entry.intent.action || call.repo != grant.entry.intent.repository {
        return Err(Failure::Denied);
    }
    let token = mint(grant).await?;
    verify_node(grant, &token, &call.binding).await?;
    let response = send(
        grant,
        &token,
        call.method,
        &call.resource,
        call.accept,
        call.payload,
    )
    .await?;
    let status = response.status();
    let mut headers = HeaderMap::new();
    for name in [
        "content-type",
        "link",
        "etag",
        "last-modified",
        "retry-after",
        "x-ratelimit-limit",
        "x-ratelimit-remaining",
        "x-ratelimit-reset",
        "x-github-request-id",
    ] {
        if let Some(v) = response.headers().get(name) {
            headers.insert(name, v.clone());
        }
    }
    let mut raw = github_http::read_body(response, 8 * 1024 * 1024)
        .await
        .map_err(|_| Failure::Unavailable)?;
    let upstream = proxy::Upstream {
        status,
        headers,
        body: std::mem::take(&mut *raw),
    };
    let secret = token.token.expose_secret();
    let needles = proxy::Needles::new(secret, &Zeroizing::new(format!("Bearer {secret}")));
    tokio::task::spawn_blocking(move || json!(proxy::redact_response(&upstream, &needles)))
        .await
        .map_err(|_| Failure::Unavailable)
}
