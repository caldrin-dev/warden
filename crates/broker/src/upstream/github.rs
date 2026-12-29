//! Authenticate each classified call at a fixed upstream. A matching
//! installation, numerical repository ID, repository name and exact set of
//! rights are all required. The token never travels to a controller.
use super::{
    Failure, Use,
    authority::{Check, Step},
};
use crate::{
    AppState,
    delegate::intent::Action,
    github_app::{self, InstallationToken, MintError},
    github_http::{self, Payload},
    launcher::enrolment,
    policy::{GithubAppKey, GithubPermissionPolicy, PolicyError},
    proxy,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::{HeaderMap, Method};
use secrecy::ExposeSecret as _;
use serde::Deserialize;
use serde_json::{Value, json};
use warden_broker_proto::{github_permissions::PermissionSet, release::RepoName};
use zeroize::Zeroizing;

mod graph;
pub(super) mod rest;

pub(crate) use self::rest::MAX_BODY as MAX_REST_BODY;

#[cfg(feature = "fuzzing")]
pub(crate) fn graph_right(data: &[u8]) -> Option<String> {
    let repo = RepoName::try_from("example/service".to_owned()).ok()?;
    graph::classify(&repo, data).ok().map(|(right, _, _)| right)
}

/// A call as its bytes have it, of which only the form was checked.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Wire {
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

pub(crate) struct Call {
    repo: RepoName,
    action: Action,
    method: Method,
    resource: String,
    accept: &'static str,
    payload: Payload,
    binding: Binding,
}

/// What [`execute`] compares with the approval can be read outside this module, not changed.
impl Call {
    pub(crate) fn repository(&self) -> &RepoName {
        &self.repo
    }

    pub(crate) fn action(&self) -> &Action {
        &self.action
    }

    /// Without the question mark. Empty if there is none.
    pub(crate) fn query(&self) -> &str {
        self.resource.split_once('?').map_or("", |(_, query)| query)
    }

    /// The body as it is sent.
    pub(crate) fn body(&self) -> &[u8] {
        match &self.payload {
            Payload::Empty => &[],
            Payload::Json(text) => text.as_bytes(),
            Payload::Octets(bytes) => bytes,
        }
    }
}

impl Wire {
    pub(crate) fn read(data: &[u8]) -> Result<Self, Failure> {
        serde_json::from_slice(data).map_err(|_| Failure::Invalid)
    }

    /// Whether the call is sent with GitHub's own JSON type.
    pub(crate) fn takes_json(&self) -> bool {
        is_json(&self.accept)
    }
}

/// Whether a call with this `accept`, which is empty if it has none, is sent with GitHub's own JSON
/// type.
fn is_json(accept: &str) -> bool {
    matches!(
        accept,
        "" | "*/*"
            | "application/json"
            | "application/vnd.github+json"
            | "application/vnd.github.v3+json"
            | "application/vnd.github.merge-info-preview+json, application/vnd.github.nebula-preview"
    )
}

/// The right that a call which writes needs, when its body is not known: `None` for a route that no
/// body makes one of those that are taken.
pub(crate) fn right_to_write(repo: &RepoName, method: &str, path: &str) -> Option<&'static str> {
    rest::right_to_write(repo, method, path)
}

/// The call in `data`, with the rights it needs. Whether it is approved is for [`execute`].
pub(crate) fn parse(data: &[u8]) -> Result<Call, Failure> {
    classify(Wire::read(data)?)
}

/// The call that `wire` makes, as [`parse`] gives it.
pub(crate) fn classify(wire: Wire) -> Result<Call, Failure> {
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
        accept if is_json(accept) => github_http::JSON,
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

/// The App of `repository` with exactly the permissions `rights`, if its item permits each of them
/// and none is sensitive. Whether the installation holds them is for GitHub to say when the token
/// is minted.
///
/// # Errors
/// Those of the backend.
pub(crate) async fn app_for(
    state: &AppState,
    repository: &RepoName,
    rights: &str,
) -> Result<Option<(GithubAppKey, PermissionSet)>, PolicyError> {
    let Ok(wanted) = PermissionSet::parse(rights) else {
        return Ok(None);
    };
    let allowed = |limits: &GithubPermissionPolicy| {
        limits.permits_all(&wanted) && wanted.sensitive().next().is_none()
    };
    let app = state.backend.github_app_if(repository.owner(), &allowed);
    Ok(app.await?.map(|app| (app, wanted)))
}

pub(super) async fn mint(grant: &Use<'_>) -> Result<InstallationToken, Failure> {
    let state = grant.state();
    let need = grant.github().await?;
    let compared = grant.same_destination(&need.app.policy().destination_digest())?;
    grant.before_checked_send(Step::Before, &compared).await?;
    let minted = github_app::mint_native(
        &state.github,
        &need.app,
        need.repository_id,
        grant.repository(),
        &need.rights,
        state.clock.now(),
    )
    .await
    .map_err(|error| {
        grant.mint_failed(&error);
        match error {
            // The installation lacks a permission or the repository. Nothing was sent, and
            // a retry gets the same answer.
            MintError::NotAccessible => Failure::Denied,
            _ => Failure::Unavailable,
        }
    })?;
    if minted.granted != need.rights {
        grant.check_failed(Check::Credential);
        return Err(Failure::Denied);
    }
    if minted.token.expires_at <= state.clock.now() {
        return Err(Failure::Denied);
    }
    grant.live().await?;
    Ok(minted.token)
}

pub(super) async fn send(
    grant: &Use<'_>,
    token: &InstallationToken,
    step: Step,
    method: Method,
    resource: &str,
    accept: &'static str,
    payload: Payload,
) -> Result<reqwest::Response, Failure> {
    let api = &grant.state().github;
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
    grant.before_send(step).await?;
    if token.expires_at <= grant.state().clock.now() {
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
    let repo = grant.repository();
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
        Step::Before,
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
        grant.check_failed(Check::Node);
        return Err(Failure::Denied);
    }
    Ok(())
}

/// An explicitly bound endpoint uses the exact approved path and method.
/// Payload fields cannot override headers, credentials or the URL.
pub(crate) fn repository_call(
    repository: &RepoName,
    action: &Action,
    data: &[u8],
) -> Result<Call, Failure> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        query: Vec<(String, String)>,
        body_b64: String,
    }
    // No caller passes another action. One that did would be refused.
    let Action::GithubRest { method, path, .. } = action else {
        return Err(Failure::Denied);
    };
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
        if matches!(method.as_str(), "GET" | "HEAD") {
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
        repo: repository.clone(),
        action: action.clone(),
        method: method.parse().map_err(|_| Failure::Invalid)?,
        resource,
        accept: github_http::JSON,
        payload,
        binding: Binding::Direct,
    })
}

pub(crate) async fn execute(grant: &Use<'_>, call: Call) -> Result<Value, Failure> {
    if !grant.approves(&call.repo, &call.action) {
        return Err(Failure::Denied);
    }
    let token = mint(grant).await?;
    verify_node(grant, &token, &call.binding).await?;
    let response = send(
        grant,
        &token,
        Step::Call,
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
