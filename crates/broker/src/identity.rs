//! Caller identity: the Tailscale-authenticated owner, agents
//! authenticated by a signed request or a bearer key, and trusted apps
//! authenticated by a signed request.

use axum::Json;
use axum::extract::{FromRef, FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use warden_broker_proto::{AgentName, ApiError};

use crate::AppState;
use crate::agents::{self, AgentError};
use crate::delegate;
use crate::requests::CLOCK_WRONG;
use crate::signed::{self, SignedAgent, SignedApp};

mod app;

pub(crate) use self::app::{ApprovalScreen, HeldRole, Launcher, TrustedApp, WithRole, is_held};

/// Header set by Tailscale Serve with the authenticated user's login.
const TAILSCALE_LOGIN_HEADER: &str = "Tailscale-User-Login";

/// Header set by Tailscale Serve with the capabilities that the tailnet policy grants the peer, of
/// those that Serve was told to pass on. It replaces one that the peer sent.
const TAILSCALE_CAPABILITIES_HEADER: &str = "Tailscale-App-Capabilities";

/// Header set by Tailscale Serve on a request that came from the public
/// internet through Tailscale Funnel rather than from a tailnet peer.
const TAILSCALE_FUNNEL_HEADER: &str = "Tailscale-Funnel-Request";

/// Determines who is calling from the request headers.
pub trait IdentitySource: Send + Sync + 'static {
    /// The caller's login, if the request carries exactly one usable identity.
    fn caller(&self, headers: &HeaderMap) -> Option<String>;

    /// The trusted device that the network says `headers` come from.
    fn device(&self, headers: &HeaderMap) -> Option<AgentName>;
}

/// Reads the login that Tailscale Serve injects after authenticating the peer. A
/// repeated header names nobody: one of them may be the caller's own.
#[derive(Debug, Clone, Copy, Default)]
pub struct TailscaleServeIdentity;

impl IdentitySource for TailscaleServeIdentity {
    fn caller(&self, headers: &HeaderMap) -> Option<String> {
        let mut logins = headers.get_all(TAILSCALE_LOGIN_HEADER).iter();
        let login = logins.next().filter(|_| logins.next().is_none())?;
        login.to_str().ok().map(str::to_owned)
    }

    /// By the capability that Serve set on the request. `None` if it names none or several, or
    /// came twice. Whether that device is enrolled is not looked at.
    fn device(&self, headers: &HeaderMap) -> Option<AgentName> {
        let mut values = headers.get_all(TAILSCALE_CAPABILITIES_HEADER).iter();
        let raw = values.next().filter(|_| values.next().is_none())?;
        let Capabilities {
            devices: [Device { agent }],
        } = serde_json::from_slice(raw.as_bytes()).ok()?;
        Some(agent)
    }
}

/// Why an extractor rejected a request. Bodies never include presented credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthRejection {
    /// The caller is not the owner.
    Forbidden,
    /// The agent key is missing, unknown or revoked.
    Unauthorized,
    /// The database failed while checking the key.
    Internal,
}

impl AuthRejection {
    /// The status and the message of the answer.
    pub(crate) const fn answer(self) -> (StatusCode, &'static str) {
        match self {
            Self::Forbidden => (StatusCode::FORBIDDEN, "forbidden"),
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
        }
    }
}

impl IntoResponse for AuthRejection {
    fn into_response(self) -> Response {
        let (status, message) = self.answer();
        (
            status,
            Json(ApiError {
                error: message.to_owned(),
            }),
        )
            .into_response()
    }
}

/// Middleware: refuse with 401 `{"error":"unauthorized"}` every request
/// that arrived through Tailscale Funnel, whatever its credentials. Both
/// listeners are for tailnet peers only; publishing one through Funnel would
/// put it on the public internet, so such requests never reach a handler
/// (and a signed one's body is never read). The path is not logged: on the
/// approval listener it can hold an approval token.
pub async fn refuse_funnel(req: Request, next: Next) -> Response {
    if req.headers().contains_key(TAILSCALE_FUNNEL_HEADER) {
        tracing::warn!("request through Tailscale Funnel refused");
        return AuthRejection::Unauthorized.into_response();
    }
    next.run(req).await
}

/// Middleware on every route that can give or use access: while the broker's clock
/// is unusable, refuse all but reads with 503 and the reason. Otherwise a request, a
/// grant or a passkey prompt would be dated by it, and never expire once the clock is
/// repaired. The routes that only end access go without it. A read that hands over
/// access, as the status of an approved request does, must refuse by itself.
pub(crate) async fn require_usable_clock(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let reads = matches!(*req.method(), Method::GET | Method::HEAD);
    if reads || state.clock.usable_now().is_some() {
        return next.run(req).await;
    }
    clock_wrong()
}

/// The answer while the clock is unusable.
pub(crate) fn clock_wrong() -> Response {
    tracing::error!("request refused: {CLOCK_WRONG}");
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(ApiError {
            error: CLOCK_WRONG.to_owned(),
        }),
    )
        .into_response()
}

/// Refuse a request with signing headers that no agent signed, naming in the log
/// the trusted app that did.
pub(crate) fn refuse_signed_by_no_agent(parts: &Parts) -> Result<(), AuthRejection> {
    if parts.extensions.get::<SignedAgent>().is_some()
        || !signed::has_signing_headers(&parts.headers)
    {
        return Ok(());
    }
    if let Some(app) = parts.extensions.get::<SignedApp>() {
        tracing::warn!(app = %app.name(), "signed request refused: a trusted app is not an agent");
    }
    Err(AuthRejection::Unauthorized)
}

/// Extractor: the request comes from the configured owner login.
#[derive(Debug, Clone, Copy)]
pub struct Owner;

impl<S> FromRequestParts<S> for Owner
where
    S: Send + Sync,
    AppState: FromRef<S>,
{
    type Rejection = AuthRejection;

    fn from_request_parts(
        parts: &mut Parts,
        state: &S,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        let state = AppState::from_ref(state);
        std::future::ready(if is_owner(&state, &parts.headers) {
            Ok(Self)
        } else {
            Err(AuthRejection::Forbidden)
        })
    }
}

/// Whether `headers` name the owner. Without an owner login nobody is.
fn is_owner(state: &AppState, headers: &HeaderMap) -> bool {
    state.owner_login.as_deref().is_some_and(|owner| {
        state
            .identity
            .caller(headers)
            .is_some_and(|login| login == owner)
    })
}

/// Whether a caller with a bearer credential is the owner. Where there is no owner login, such a
/// credential is nobody's: 401, as for an unknown one.
pub(crate) fn require_owner_of_bearer(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(), AuthRejection> {
    if state.owner_login.is_none() {
        return Err(AuthRejection::Unauthorized);
    }
    if is_owner(state, headers) {
        Ok(())
    } else {
        Err(AuthRejection::Forbidden)
    }
}

/// The identity that the caller proved, which [`AuthedAgent`] leaves for every agent.
/// Automatic approval rules and token minting are bound to it.
#[derive(Clone)]
pub(crate) struct RuleIdentity(pub(crate) String);

/// Only a verified Serve capability may opt into broker token reuse.
#[derive(Clone, Copy)]
pub(crate) struct DeviceLogin;

#[derive(serde::Deserialize)]
struct Capabilities {
    #[serde(rename = "github.com/pecheriere/warden/device")]
    devices: [Device; 1],
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Device {
    agent: AgentName,
}

// Require an explicit non-simple Authorization header. Merely following a
// link in a browser on an enrolled device must never exercise its authority.
async fn device(
    parts: &mut Parts,
    state: &AppState,
    expected: &str,
) -> Result<AuthedAgent, AuthRejection> {
    let agent = state
        .identity
        .device(&parts.headers)
        .filter(|agent| agent.as_str() == expected)
        .ok_or(AuthRejection::Unauthorized)?;
    let identity: String = sqlx::query_scalar(
        "SELECT key_fingerprint FROM agent_identities
                 WHERE name = $1 AND auth_kind = 'device' AND revoked_at IS NULL",
    )
    .bind(expected)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| AuthRejection::Internal)?
    .ok_or(AuthRejection::Unauthorized)?;
    parts.extensions.insert(RuleIdentity(identity));
    parts.extensions.insert(DeviceLogin);
    Ok(AuthedAgent(agent))
}

/// Extractor: an authenticated agent, either
/// - a device enrolled on this broker and authorized through Serve,
///
/// - one whose signed request [`signed::verify`] checked (it left a
///   [`SignedAgent`]). Such agents need no owner login: they may run on
///   tagged devices, which have none, and who may reach the API at all is
///   decided by the tailnet policy in front of it; or
/// - the owner (by `Tailscale-User-Login`), presenting a valid
///   `Authorization: Bearer wdn_…` agent key. Where the broker has no owner
///   login, such a key gets 401.
///
/// A request with any `Warden-*` header that [`signed::verify`] did not
/// accept as an agent's is refused here as well, so a route without that
/// middleware fails closed, and a trusted app is never an agent.
#[derive(Debug, Clone)]
pub struct AuthedAgent(pub AgentName);

impl<S> FromRequestParts<S> for AuthedAgent
where
    S: Send + Sync,
    AppState: FromRef<S>,
{
    type Rejection = AuthRejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let state = &AppState::from_ref(state);
        if let Some(signed) = parts.extensions.get::<SignedAgent>() {
            let name = signed.agent().clone();
            let identity = RuleIdentity(signed.key_fingerprint().to_owned());
            parts.extensions.insert(identity);
            return Ok(Self(name));
        }
        refuse_signed_by_no_agent(parts)?;
        let mut auth = parts.headers.get_all(http::header::AUTHORIZATION).iter();
        let first = auth.next();
        if auth.next().is_some() {
            return Err(AuthRejection::Unauthorized);
        }
        if let Some(name) = first
            .and_then(|value| value.to_str().ok())
            .and_then(|v| v.strip_prefix("WardenDevice "))
        {
            let name = name.to_owned();
            return device(parts, state, &name).await;
        }
        require_owner_of_bearer(state, &parts.headers)?;
        let key = parts
            .headers
            .get(http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .filter(|k| !k.is_empty())
            .ok_or(AuthRejection::Unauthorized)?;
        // A delegate token is never an agent key, whatever the agents table holds.
        if delegate::is_token(key) {
            return Err(AuthRejection::Unauthorized);
        }
        match agents::authenticate(&state.pool, key).await {
            Ok((name, identity)) => {
                parts.extensions.insert(RuleIdentity(identity));
                Ok(Self(name))
            }
            Err(AgentError::Unknown | AgentError::Revoked) => Err(AuthRejection::Unauthorized),
            Err(e) => {
                // The error comes from the database, never from the presented key.
                tracing::error!(error = %e, "agent key lookup failed");
                Err(AuthRejection::Internal)
            }
        }
    }
}

#[cfg(test)]
mod tests;
