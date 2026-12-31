//! The agent API: create requests, long-poll their status, list and revoke
//! grants, and make HTTP calls with an api grant. Every route except
//! `/healthz` and `/v1/info` requires an authenticated agent: a signed
//! request ([`signed::verify`]) or the owner's Tailscale identity with a
//! bearer key (see [`AuthedAgent`]). `/v1/apps/self` and `/v1/approver/*`
//! take a trusted app instead, and only that (`identity::TrustedApp`), the
//! second with a role (`identity::WithRole`). `/v1/launch/register` and
//! `/v1/launch/close` take an agent, or such an app with a role, and `/v1/launch/check` only the
//! app. `/v1/launch/rules` and `/v1/launch/requests` take only the app, with the role
//! `launcher`, and so do the two routes under a rule that pause and remove it: it reaches only
//! what is its own, and none of these gives access.
//! `/v1/launch/describe` and `/v1/launch/use/{operation}` take the credential of an app's launch
//! (`launch::auth`), and `/v1/launch/{close,create,status,cancel,abandon}` take it as well as an
//! agent. `/v1/launch/renew` takes that or the credential of an agent's launch (`launch::agent`),
//! which every route that an agent calls for its launch takes too, but not `/v1/launch/register`.
//! Every route refuses requests that came through Tailscale Funnel ([`refuse_funnel`]).

use std::time::Duration;

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{DefaultBodyLimit, FromRequest, Path, Query, RawQuery, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, get, post};
use axum::{Extension, Json, Router, middleware};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use warden_broker_proto::{
    ApiError, CreateRequest, CreatedResponse, Id, InfoResponse, ListedGrant, PendingRequest,
    RequestStatus, StatusAnswer, signing,
};

use warden_broker_proto::release::MAX_MANIFEST_BYTES;

use crate::AppState;
use crate::identity::{AuthRejection, AuthedAgent, refuse_funnel, require_usable_clock};
use crate::load::{ApiLoad, AppChecks, AppLookups, LaunchWaits, OwnPlaces, WaitSlots};
use crate::proxy::CallEnd;
use crate::requests::{BACKEND_UNAVAILABLE, CLOCK_WRONG, KnownKinds, RequestError};
use crate::signed;

mod approver;
mod apps;
mod asks;
mod coded;
mod commit_signing;
mod github_token;
pub(crate) mod launch;
use launch::agent::{ByCredential, by_credential};
mod offers;
mod permissions;
mod proxy_call;
mod release;
mod request_set;

/// Largest accepted request body, in bytes.
const BODY_LIMIT: usize = 16 * 1024;

/// The manifest step's body: a manifest of at most `MAX_MANIFEST_BYTES`, as base64
/// (a third larger) in JSON.
const MANIFEST_BODY_LIMIT: usize = MAX_MANIFEST_BYTES * 2;

/// Largest accepted body of a proxied call: a 1 MiB request body, base64
/// encoded inside JSON with its headers.
pub(crate) const PROXY_BODY_LIMIT: usize = 2 * 1024 * 1024;

/// Largest accepted body of the upload of a launch, in the same form.
const UPLOAD_LIMIT: usize = 7 * 1024 * 1024;

/// What the agent is told when the secret's policy no longer matches its
/// grant (or the secret is gone).
const POLICY_CHANGED: &str = "policy changed; request access again";

/// [`POLICY_CHANGED`] for a device's standing read: asking again would give the same
/// grant for as long as it lives.
const READ_POLICY_CHANGED: &str = "policy changed; revoke this grant, then request access again";

/// Longest a status request may wait for a change, in seconds.
const MAX_WAIT_SECS: u64 = 30;

/// Routes of the agent API listener, with `state` applied, within the bounds
/// `load` counts.
pub fn router(state: AppState, load: ApiLoad) -> Router {
    let ApiLoad {
        waits,
        bodies,
        body_shares,
        lookups,
    } = load;
    let signed = |limit: usize| {
        signed::SignedRoute::new(state.clone(), limit, bodies.clone(), body_shares.clone())
    };
    // An agent route with bodies of at most `limit` bytes that only ends access. The
    // signature check sits inside the body limit, which it applies when it reads the
    // body, and times the body by the same limit.
    let ending = |route: MethodRouter<AppState>, limit: usize| {
        let verified: MethodRouter<AppState> = route.layer(middleware::from_fn_with_state(
            signed(limit),
            signed::verify,
        ));
        verified.layer(DefaultBodyLimit::max(limit))
    };
    // Any other agent route.
    let agent = |route: MethodRouter<AppState>, limit: usize| {
        let clocked: MethodRouter<AppState> = route.layer(middleware::from_fn_with_state(
            state.clone(),
            require_usable_clock,
        ));
        ending(clocked, limit)
    };
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/info", get(info))
        .merge(launch_routes(agent, ending, signed, waits.clone(), lookups))
        .merge(approver_routes(agent))
        .route(
            "/v1/requests",
            agent(post(create_request).get(list_requests), BODY_LIMIT),
        )
        .route(
            "/v1/requests/{id}",
            agent(get(request_status), BODY_LIMIT).layer(Extension(waits)),
        )
        .route(
            "/v1/requests/{id}/cancel",
            ending(post(cancel_request), BODY_LIMIT),
        )
        .route(
            "/v1/permissions/check",
            agent(post(permissions::check), BODY_LIMIT),
        )
        .route(
            "/v1/permissions/request",
            agent(post(request_set::create), request_set::BODY_LIMIT),
        )
        .route("/v1/apps/self", agent(get(apps::own), BODY_LIMIT))
        .route("/v1/grants", agent(get(list_grants), BODY_LIMIT))
        .route("/v1/offers", agent(get(offers::list), BODY_LIMIT))
        .route(
            "/v1/offers/repository/{owner}/{name}",
            agent(get(offers::repository::answer), BODY_LIMIT),
        )
        .route(
            "/v1/commit-signing/key",
            agent(get(commit_signing::public_key), BODY_LIMIT),
        )
        .route(
            "/v1/commit-signing/sign",
            agent(post(commit_signing::sign), PROXY_BODY_LIMIT),
        )
        .route(
            "/v1/github-read-token",
            agent(post(github_token::read), BODY_LIMIT),
        )
        .route(
            "/v1/github-token",
            agent(post(github_token::mint), BODY_LIMIT),
        )
        .route("/v1/release/tag", agent(post(release::tag), BODY_LIMIT))
        .route(
            "/v1/release/manifest",
            agent(post(release::manifest), MANIFEST_BODY_LIMIT),
        )
        .route(
            "/v1/release/publish",
            agent(post(release::publish), BODY_LIMIT),
        )
        .route(
            "/v1/grants/{id}/revoke",
            ending(post(revoke_grant), BODY_LIMIT),
        )
        .route(
            "/v1/grants/{id}/http",
            agent(post(proxy_call::proxy_call), PROXY_BODY_LIMIT),
        )
        .merge(crate::delegate::api::routes(&state))
        .fallback(not_found)
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(middleware::from_fn(refuse_funnel))
        .layer(middleware::map_response(no_store))
        .with_state(state)
}

fn launch_routes(
    agent: impl Fn(MethodRouter<AppState>, usize) -> MethodRouter<AppState>,
    ending: impl Fn(MethodRouter<AppState>, usize) -> MethodRouter<AppState>,
    signed: impl Fn(usize) -> signed::SignedRoute,
    waits: WaitSlots,
    lookups: AppLookups,
) -> Router<AppState> {
    // A route that takes the credential of an agent's launch too, with bodies of at most `limit`
    // bytes. This sits right inside what authenticates the agent.
    let shown = |route: MethodRouter<AppState>, by: ByCredential| -> MethodRouter<AppState> {
        route.layer(middleware::from_fn_with_state(by, by_credential))
    };
    let held = |route, limit| shown(route, ByCredential::new(signed(limit)));
    // One that only agents call for their launches, and one that the launch of an app calls too.
    let agents = |route, limit| agent(held(route, limit), limit);
    let shared = |route, limit| ending(held(route, limit), limit);
    // Apart, so that an app which reads its lists can still stop a rule.
    let (reads, stops) = (OwnPlaces::default(), OwnPlaces::default());
    // The signed-body budget still applies. Share two slots across both phases
    // to bound the decoded requests, including requests from enrolled devices.
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(2));
    let upload = |route: MethodRouter<AppState>| {
        let layer = middleware::from_fn_with_state(slots.clone(), upload_slot);
        agents(route.layer(layer), UPLOAD_LIMIT)
    };
    Router::new()
        .route("/v1/launch/cloudflare/create", upload(post(launch::upload)))
        .route(
            "/v1/launch/cloudflare/use",
            upload(post(launch::execute::<true>)),
        )
        .route(
            "/v1/launch/use/{operation}",
            // As for describing a call. The room is held until the call is answered, or
            // until a command starts. The route reads its body itself, and a request of
            // git can be longer than this.
            ending(post(launch::call::use_call), PROXY_BODY_LIMIT)
                .layer(Extension(launch::call::UsePlaces::new())),
        )
        .route(
            "/v1/launch/register",
            agent(post(launch::register), BODY_LIMIT),
        )
        .route(
            "/v1/launch/rules",
            agent(get(launch::read::rules), BODY_LIMIT).layer(Extension(reads.clone())),
        )
        .route(
            "/v1/launch/rules/{id}/pause",
            ending(post(launch::read::pause), BODY_LIMIT).layer(Extension(stops.clone())),
        )
        .route(
            "/v1/launch/rules/{id}/remove",
            ending(post(launch::read::remove), BODY_LIMIT).layer(Extension(stops)),
        )
        .route(
            "/v1/launch/requests",
            agent(get(launch::read::requests), BODY_LIMIT).layer(Extension(reads)),
        )
        .route(
            "/v1/launch/renew",
            // The check of the credential needs a usable clock, and says so with a code.
            shared(post(launch::renew), BODY_LIMIT),
        )
        .route("/v1/launch/close", {
            let by = ByCredential::closing(signed(BODY_LIMIT));
            ending(shown(post(launch::close), by), BODY_LIMIT)
        })
        .route(
            "/v1/launch/describe",
            // As for a renewal. The route reads its body itself, within this room.
            ending(post(launch::call::describe), PROXY_BODY_LIMIT)
                .layer(Extension(launch::call::described_bodies())),
        )
        .route(
            "/v1/launch/create",
            // An app's body is read within this room, once its credential is checked. The route
            // checks the clock itself, to tell an app of it with a code.
            shared(post(launch::call::create), PROXY_BODY_LIMIT)
                .layer(Extension(launch::call::asked_bodies())),
        )
        .route(
            "/v1/launch/check",
            // 20 calls with the longest paths are longer than other bodies.
            agent(post(launch::call::check), launch::call::CREATE_LIMIT)
                .layer(Extension(AppChecks::default())),
        )
        .route(
            "/v1/launch/deploy",
            agents(post(launch::deploy), PROXY_BODY_LIMIT * 2),
        )
        .route(
            "/v1/launch/status",
            // As for asking for a call.
            shared(post(launch::call::status), BODY_LIMIT).layer(Extension(waits.clone())),
        )
        .route(
            "/v1/launch/stream/{digest}",
            agents(get(launch::stream), BODY_LIMIT).layer(Extension(waits)),
        )
        .route(
            "/v1/launch/cancel",
            shared(post(launch::call::cancel), BODY_LIMIT),
        )
        .route(
            "/v1/launch/abandon",
            shared(post(launch::call::abandon), BODY_LIMIT),
        )
        .route(
            "/v1/launch/use",
            agents(post(launch::execute::<false>), PROXY_BODY_LIMIT),
        )
        .layer(Extension(lookups))
        .layer(Extension(LaunchWaits::default()))
}

async fn upload_slot(
    State(slots): State<std::sync::Arc<tokio::sync::Semaphore>>,
    request: Request,
    next: middleware::Next,
) -> Response {
    let Ok(_slot) = slots.try_acquire() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    next.run(request).await
}

/// All of them need the clock, also the removal: without it, nothing says which roles have ended.
fn approver_routes(
    agent: impl Fn(MethodRouter<AppState>, usize) -> MethodRouter<AppState>,
) -> Router<AppState> {
    Router::new()
        .route(
            "/v1/approver/enrolments",
            agent(post(approver::start), BODY_LIMIT),
        )
        .route(
            "/v1/approver/enrolments/{id}",
            agent(get(approver::standing), BODY_LIMIT),
        )
        .route(
            "/v1/approver/enrolments/{id}/reveal",
            agent(post(approver::reveal), BODY_LIMIT),
        )
        .route(
            "/v1/approver/devices",
            agent(get(approver::list), BODY_LIMIT),
        )
        .route(
            "/v1/approver/devices/{id}/remove",
            agent(post(approver::remove), BODY_LIMIT),
        )
        .route(
            "/v1/approver/requests/{id}/display",
            agent(get(approver::show), BODY_LIMIT),
        )
        .route(
            "/v1/approver/challenges",
            agent(post(approver::challenge), BODY_LIMIT),
        )
        .route(
            "/v1/approver/decisions",
            agent(post(approver::decide), BODY_LIMIT),
        )
        .route(
            "/v1/approver/requests/{id}/deny",
            agent(post(approver::deny), BODY_LIMIT),
        )
        .route("/v1/approver/asks", agent(get(asks::stream), BODY_LIMIT))
        .route(
            "/v1/approver/asks/{request}/ack",
            agent(post(asks::acknowledge), BODY_LIMIT),
        )
}

async fn no_store(mut resp: Response) -> Response {
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Why an API call failed, rendered as an [`ApiError`] body.
pub(crate) enum Failure {
    /// A lifecycle error; see [`status_of`] for how it maps.
    Request(RequestError),
    /// A malformed call, already described for the agent.
    Client(StatusCode, String),
    /// The grant ended, or its state was lost, while a proxied call was out.
    Ended(CallEnd),
}

impl From<RequestError> for Failure {
    fn from(e: RequestError) -> Self {
        match e {
            // Its text holds nothing internal.
            RequestError::Audit(cause) if cause.is_unconfirmed() => Self::Client(
                StatusCode::SERVICE_UNAVAILABLE,
                format!("{cause}. `warden status` shows your requests and grants"),
            ),
            e => Self::Request(e),
        }
    }
}

impl From<AuthRejection> for Failure {
    fn from(rejection: AuthRejection) -> Self {
        let (status, message) = rejection.answer();
        Self::Client(status, message.to_owned())
    }
}

impl From<CallEnd> for Failure {
    fn from(end: CallEnd) -> Self {
        Self::Ended(end)
    }
}

/// The HTTP status for a lifecycle error, or `None` if it is internal and
/// must not be described to the agent.
const fn status_of(e: &RequestError) -> Option<StatusCode> {
    match e {
        RequestError::Rejected(_)
        | RequestError::TargetInvalid { .. }
        | RequestError::SecretInvalid { .. } => Some(StatusCode::BAD_REQUEST),
        RequestError::UnknownTarget(_)
        | RequestError::UnknownSecret(_)
        | RequestError::NotFound => Some(StatusCode::NOT_FOUND),
        RequestError::AlreadyDecided
        | RequestError::KeyInUse
        | RequestError::ReplacedChanged
        | RequestError::PasskeyOnly
        | RequestError::OwnerRemoves
        | RequestError::PasskeyEachTime => Some(StatusCode::CONFLICT),
        RequestError::AgentRevoked => Some(StatusCode::UNAUTHORIZED),
        RequestError::Limited(_) | RequestError::CallLimited(_) => {
            Some(StatusCode::TOO_MANY_REQUESTS)
        }
        RequestError::Unavailable(_)
        | RequestError::GithubUnavailable
        | RequestError::ReleaseUnavailable
        | RequestError::Contended => Some(StatusCode::SERVICE_UNAVAILABLE),
        RequestError::UnknownAgent(_)
        | RequestError::Agent(_)
        | RequestError::Db(_)
        | RequestError::Audit(_)
        | RequestError::Encoding { .. }
        | RequestError::Corrupt(_)
        | RequestError::UnreadableGrant(_)
        | RequestError::PasskeyRemoved
        | RequestError::ApproverDeviceRemoved
        | RequestError::NoApprovalScreen
        | RequestError::Internal(_) => None,
    }
}

fn error_body(status: StatusCode, message: impl Into<String>) -> Response {
    (
        status,
        Json(ApiError {
            error: message.into(),
        }),
    )
        .into_response()
}

impl Failure {
    /// The HTTP status the agent gets.
    const fn status(&self) -> StatusCode {
        match self {
            Self::Client(status, _) => *status,
            Self::Ended(end) => end.status(),
            Self::Request(e) => match status_of(e) {
                Some(status) => status,
                None => StatusCode::INTERNAL_SERVER_ERROR,
            },
        }
    }

    /// What the agent is told, as recorded in the audit log.
    fn outcome(&self) -> String {
        match self {
            Self::Client(_, message) => message.clone(),
            Self::Ended(end) => end.message().to_owned(),
            Self::Request(RequestError::Unavailable(_)) => BACKEND_UNAVAILABLE.to_owned(),
            Self::Request(e) => match status_of(e) {
                Some(_) => e.to_string(),
                None => "internal error".to_owned(),
            },
        }
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        match self {
            Self::Client(status, message) => error_body(status, message),
            Self::Ended(end) => error_body(end.status(), end.message()),
            Self::Request(RequestError::Unavailable(detail)) => {
                tracing::error!(error = %detail, "secret backend unavailable");
                error_body(StatusCode::SERVICE_UNAVAILABLE, BACKEND_UNAVAILABLE)
            }
            Self::Request(RequestError::Limited(refusal)) => (
                StatusCode::TOO_MANY_REQUESTS,
                [(header::RETRY_AFTER, refusal.retry_after_secs().to_string())],
                Json(ApiError {
                    error: refusal.to_string(),
                }),
            )
                .into_response(),
            Self::Request(e) => status_of(&e).map_or_else(
                || {
                    tracing::error!(error = %e, "agent API request failed internally");
                    error_body(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
                },
                |status| error_body(status, e.to_string()),
            ),
        }
    }
}

/// A JSON body whose rejections are rendered as [`ApiError`].
struct ApiJson<T>(T);

impl<T, S> FromRequest<S> for ApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Failure;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(rejection @ JsonRejection::BytesRejection(_)) => Err(Failure::Client(
                rejection.status(),
                "request body rejected".to_owned(),
            )),
            Err(rejection) => {
                // A body that parses as JSON but fails validation is still a
                // plain bad request.
                let status = match rejection.status() {
                    StatusCode::UNPROCESSABLE_ENTITY => StatusCode::BAD_REQUEST,
                    other => other,
                };
                Err(Failure::Client(status, rejection.body_text()))
            }
        }
    }
}

fn parse_id(raw: &str) -> Result<Id, Failure> {
    raw.parse()
        .map_err(|_| Failure::Client(StatusCode::BAD_REQUEST, "invalid id".to_owned()))
}

async fn healthz() -> &'static str {
    "ok"
}

/// The signing protocols this broker accepts and its audience. Needs no
/// agent key and no owner login: a client reads it before it can sign, and
/// key-signed agents on tagged devices have no user login. The network
/// controls in front of the API (Tailscale Serve, the gateway) still apply.
async fn info(State(state): State<AppState>) -> Json<InfoResponse> {
    Json(InfoResponse {
        protocols: vec![signing::PROTOCOL.to_owned()],
        audience: state.audience,
        github_token_max_window: Some(warden_broker_proto::Window::D30),
        scoped_github_tokens: true,
        github_token_permissions: true,
        launch_protocol: warden_broker_proto::launch::LAUNCH_PROTOCOL,
        trusted_apps: true,
        launch_hosts: vec![warden_broker_proto::aws::DOMAIN.to_owned()],
    })
}

async fn not_found() -> Failure {
    Failure::Client(StatusCode::NOT_FOUND, "not found".to_owned())
}

/// Whether `query` says `name` once, and as `value`. Anything else, that twice included,
/// does not say so.
fn says(query: Option<&str>, name: &str, value: &str) -> bool {
    let query = query.unwrap_or_default().as_bytes();
    let mut values = url::form_urlencoded::parse(query)
        .filter(|(found, _)| found == name)
        .map(|(_, value)| value);
    values.next().is_some_and(|found| found == value) && values.next().is_none()
}

async fn create_request(
    State(state): State<AppState>,
    AuthedAgent(agent): AuthedAgent,
    Extension(identity): Extension<crate::identity::RuleIdentity>,
    RawQuery(query): RawQuery,
    ApiJson(req): ApiJson<CreateRequest>,
) -> Result<(StatusCode, Json<CreatedResponse>), Failure> {
    // Parsing applies the rules stored requests are read with; a new request
    // meets the stricter ones too.
    req.check_new()
        .map_err(|e| Failure::Client(StatusCode::BAD_REQUEST, e.to_string()))?;
    let key = Some(identity.0.as_str());
    // The client can use a grant with fewer repositories than it asked for. The owner cannot
    // leave one out otherwise.
    let accepts_partial = says(query.as_deref(), "partial", "1");
    let created = state
        .requests
        .create_authenticated(&agent, req, key, accepts_partial)
        .await?;
    tracing::info!(agent = %agent, id = %created.id, "request created");
    Ok((StatusCode::CREATED, Json(created)))
}

/// `GET /v1/requests`: the agent's own pending requests. It only reads, so it
/// notifies nobody and counts against no limit. The calls through `warden launch` are among
/// them only for a client that says it knows that kind, with `operations=true`, and the
/// permissions for such calls only with `permissions=true`, and the requests to trust an app only
/// with `trusted_apps=true`. The permissions for the next releases of a repository need
/// `release_permissions=true` beside `permissions=true`.
async fn list_requests(
    State(state): State<AppState>,
    AuthedAgent(agent): AuthedAgent,
    RawQuery(query): RawQuery,
) -> Result<Json<Vec<PendingRequest>>, Failure> {
    let says = |kind| says(query.as_deref(), kind, "true");
    let known = KnownKinds {
        operations: says("operations"),
        permissions: says("permissions"),
        trusted_apps: says("trusted_apps"),
        release_permissions: says("release_permissions"),
    };
    let pending = state.requests.pending_for_agent(&agent, known).await?;
    Ok(Json(pending))
}

#[derive(Deserialize)]
struct StatusQuery {
    wait: Option<u64>,
}

async fn request_status(
    State(state): State<AppState>,
    Extension(waits): Extension<WaitSlots>,
    AuthedAgent(agent): AuthedAgent,
    Path(id): Path<String>,
    query: Result<Query<StatusQuery>, QueryRejection>,
) -> Result<Json<StatusAnswer>, Failure> {
    let Query(StatusQuery { wait }) = query.map_err(|_| {
        Failure::Client(
            StatusCode::BAD_REQUEST,
            format!("wait must be a whole number of seconds from 0 to {MAX_WAIT_SECS}"),
        )
    })?;
    let wait = wait.unwrap_or(0);
    if wait > MAX_WAIT_SECS {
        return Err(Failure::Client(
            StatusCode::BAD_REQUEST,
            format!("wait must be at most {MAX_WAIT_SECS} seconds"),
        ));
    }
    let id = parse_id(&id)?;
    // Only a call that may wait holds a place; an answer now costs nothing.
    let _slot = if wait == 0 {
        None
    } else {
        Some(waits.try_acquire(&agent).ok_or_else(|| {
            state.requests.refused_wait(&id);
            Failure::Client(
                StatusCode::TOO_MANY_REQUESTS,
                "too many status requests waiting; try again".to_owned(),
            )
        })?)
    };
    let status = state
        .requests
        .status(&agent, &id, Duration::from_secs(wait))
        .await?;
    tracing::debug!(agent = %agent, id = %id, status = status_name(&status), "request polled");
    // The one read that hands over access, such as an SSH certificate. Asked after the
    // wait, as the approval may have come during it.
    if matches!(status, RequestStatus::Approved(_)) && state.clock.usable_now().is_none() {
        return Err(Failure::Client(
            StatusCode::SERVICE_UNAVAILABLE,
            CLOCK_WRONG.to_owned(),
        ));
    }
    Ok(Json(StatusAnswer {
        ended: match status {
            RequestStatus::Pending | RequestStatus::Approved(_) => None,
            _ => state.requests.ending_told(&agent, &id).await?,
        },
        status,
    }))
}

/// `POST /v1/requests/{id}/cancel`: withdraw the agent's own pending
/// request. Another agent's or an unknown request is 404, one that is no
/// longer pending 409.
async fn cancel_request(
    State(state): State<AppState>,
    AuthedAgent(agent): AuthedAgent,
    Path(id): Path<String>,
) -> Result<StatusCode, Failure> {
    let id = parse_id(&id)?;
    state.requests.cancel(&agent, &id).await?;
    tracing::info!(agent = %agent, id = %id, "request cancelled by agent");
    Ok(StatusCode::NO_CONTENT)
}

const fn status_name(status: &RequestStatus) -> &'static str {
    match status {
        RequestStatus::Pending => "pending",
        RequestStatus::Approved(_) | RequestStatus::Allowed { .. } => "approved",
        RequestStatus::Denied => "denied",
        RequestStatus::Expired => "expired",
        RequestStatus::Cancelled => "cancelled",
        RequestStatus::Revoked => "revoked",
        RequestStatus::Error { .. } => "error",
    }
}

async fn list_grants(
    State(state): State<AppState>,
    AuthedAgent(agent): AuthedAgent,
) -> Result<Json<Vec<ListedGrant>>, Failure> {
    Ok(Json(state.requests.grants_for(&agent).await?))
}

async fn revoke_grant(
    State(state): State<AppState>,
    AuthedAgent(agent): AuthedAgent,
    Path(id): Path<String>,
) -> Result<StatusCode, Failure> {
    let id = parse_id(&id)?;
    state.requests.revoke_agent_grant(&agent, &id).await?;
    tracing::info!(agent = %agent, grant = %id, "grant revoked by agent");
    Ok(StatusCode::NO_CONTENT)
}

/// Run `work` on the blocking thread pool, off the async workers: CPU-bound
/// work on a large response must not stall other requests. A panic in
/// `work` is an internal error.
async fn off_runtime<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Failure> {
    tokio::task::spawn_blocking(work).await.map_err(|e| {
        tracing::error!(error = %e, "blocking work failed");
        Failure::Request(RequestError::Internal("blocking work failed"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_trouble_is_503_and_storage_trouble_is_internal() {
        assert_eq!(
            status_of(&RequestError::Unavailable("connect down".to_owned())),
            Some(StatusCode::SERVICE_UNAVAILABLE)
        );
        assert_eq!(status_of(&RequestError::Db(sqlx::Error::PoolClosed)), None);
        assert_eq!(status_of(&RequestError::Internal("rng")), None);
        assert_eq!(
            status_of(&RequestError::PasskeyOnly),
            Some(StatusCode::CONFLICT)
        );
        assert_eq!(
            status_of(&RequestError::Rejected("bad".to_owned())),
            Some(StatusCode::BAD_REQUEST)
        );
        let invalid = RequestError::SecretInvalid {
            secret: "github".to_owned(),
            field: "credential".to_owned(),
            reason: "too short".to_owned(),
        };
        assert_eq!(status_of(&invalid), Some(StatusCode::BAD_REQUEST));
        assert_eq!(
            status_of(&RequestError::UnknownSecret("nope".to_owned())),
            Some(StatusCode::NOT_FOUND)
        );
        assert_eq!(
            status_of(&RequestError::KeyInUse),
            Some(StatusCode::CONFLICT)
        );
    }

    #[test]
    fn off_runtime_leaves_the_async_worker_free() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            let (tx, rx) = std::sync::mpsc::channel();
            // The runtime's only worker must stay free to run this task
            // while the work waits for it.
            let ping = tokio::spawn(async move { tx.send(()).unwrap() });
            let got = off_runtime(move || rx.recv_timeout(crate::test_wait::HANG).is_ok()).await;
            ping.await.unwrap();
            assert!(matches!(got, Ok(true)));
        });
    }

    #[tokio::test]
    async fn failed_off_runtime_work_is_an_internal_error() {
        let got = off_runtime(|| -> u8 { panic!("redaction bug") }).await;
        let Err(failure) = got else {
            panic!("expected a failure")
        };
        assert_eq!(failure.outcome(), "internal error");
        assert_eq!(
            failure.into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}
