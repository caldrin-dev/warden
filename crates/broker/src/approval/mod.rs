//! Approval listener: pages and endpoints the owner uses from their phone to
//! enroll passkeys, approve or deny requests, and revoke grants.
//!
//! Every route requires the owner's Tailscale identity. State-changing
//! requests must also be JSON (`Content-Type: application/json`) sent from
//! the public origin, which a cross-site form or a simple cross-origin
//! request cannot produce. Every response carries a strict CSP; the only
//! script is `/static/warden.js`.

use axum::extract::{
    DefaultBodyLimit, FromRequestParts as _, Path, Query, RawQuery, Request, State,
};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use warden_broker_proto::{ApiError, Id};
use webauthn_rs::prelude::{PublicKeyCredential, RegisterPublicKeyCredential};

use crate::AppState;
use crate::identity::{Owner, clock_wrong, refuse_funnel, require_usable_clock};
use crate::proxy::CallInfo;
use crate::relay::LiveSessionInfo;
use crate::requests::{
    ActiveGrants, BACKEND_UNAVAILABLE, Choice, GITHUB_UNAVAILABLE, RELAY_NOT_CONFIGURED,
    RequestError,
};

pub(crate) use self::decision::api_scope;
use self::decision::{
    approve_begin, approve_finish, check_policy, deny, not_approved, not_reviewable, revoke_grant,
};
use self::passkeys::PasskeyError;

mod automatic;
mod choose;
mod decision;
mod github_token;
pub(crate) mod grant;
mod operation;
pub mod pages;
pub mod passkeys;
mod pending;
mod release;
mod renew;

/// The browser glue, served as `/static/warden.js`.
const SCRIPT: &str = concat!(
    include_str!("warden.js"),
    "\n",
    include_str!("github-picker.js")
);

/// The stylesheet, served as `/static/warden.css`.
const STYLESHEET: &str = concat!(
    include_str!("warden.css"),
    "\n",
    include_str!("github-picker.css")
);

/// Content Security Policy of every response.
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
                   connect-src 'self'; form-action 'self'; frame-ancestors 'none'";

/// Largest accepted request body; `WebAuthn` responses are a few KiB.
const BODY_LIMIT: usize = 64 * 1024;

/// Requests shown on the history page.
const HISTORY_LIMIT: u32 = 100;

/// The destination (SSH host, port, host keys; API origin, path prefix,
/// methods, header, format, CA) differs from what the owner was shown.
const DESTINATION_CHANGED: &str = "policy changed; reload and review";

/// The agent an automatic rule was reviewed for no longer holds the reviewed key.
const RULE_AGENT_CHANGED: &str = "the agent was revoked or its key changed, so nothing was \
                                  approved; reload and review";

/// What the owner is told when a change could not be recorded. The change was
/// rolled back, so what they asked for can simply be tried again.
const AUDIT_UNAVAILABLE: &str = "the audit log could not be written, so nothing changed and no \
                                 access was given. Try again; if it keeps failing, check the \
                                 server's log";

/// What the owner is told when a revocation could not be recorded.
const REVOKED_UNAUDITED: &str = "Revoked: access has stopped. But the audit log could not be \
                                 written, so this is not on record. Check the server's log.";

/// What the owner is told when a denial could not be recorded.
const DENIED_UNAUDITED: &str = "Denied. But the audit log could not be written, so this is not \
                                on record yet. Check the server's log.";

/// A ceremony's approval link was replaced before it finished. The request may
/// have ended since, so this does not say it is still waiting.
const LINK_REPLACED: &str = "a newer link replaced this one, so it approves nothing. If the \
                             request is still waiting, it is under Pending";

/// Recorded as `by` when the owner revokes a grant from the UI.
const REVOKED_BY_OWNER: &str = "owner";

/// Routes of the approval listener, with `state` applied.
pub fn router(state: AppState) -> Router {
    // These only end access, so an unusable clock does not stop them.
    let ending = Router::new()
        .route("/operation/{token}/deny", post(operation::deny))
        .route("/operation/{token}/revoke", post(operation::revoke))
        .route("/proxy-rules/{id}/delete", post(operation::remove_rule))
        .route("/approve/{token}/deny", post(deny))
        .route("/pending/{id}/deny", post(pending::deny))
        .route("/grants/{id}/revoke", post(revoke_grant))
        .route("/automatic/{id}/pause", post(automatic::pause))
        .route("/automatic/{id}/delete", post(automatic::delete));
    Router::new()
        .route("/operation/{token}", get(operation::page))
        .route("/operation/{token}/begin", post(operation::begin))
        .route("/operation/{token}/finish", post(operation::finish))
        .route(
            "/operation/{token}/automatic/begin",
            post(operation::begin_rule),
        )
        .route(
            "/operation/{token}/automatic/finish",
            post(operation::finish_rule),
        )
        .route("/approve/{token}", get(approve_page))
        .route("/approve/{token}/choose", get(choose::page))
        .route("/approve/{token}/begin", post(approve_begin))
        .route("/approve/{token}/finish", post(approve_finish))
        .route("/approve/{token}/automatic", get(automatic::for_request))
        .route("/pending", get(pending::page))
        .route("/pending/live", get(pending::live))
        .route("/pending/{id}/open", post(pending::open))
        .route("/grants", get(grants_page))
        .route("/grants/live", get(grants_live))
        .route("/grants/{id}/renew", post(renew::renew))
        .route("/history", get(history_page))
        .route("/automatic", get(automatic::page))
        .route("/automatic/github-permissions", get(automatic::permissions))
        .route("/automatic/review", get(automatic::review))
        .route("/automatic/begin", post(automatic::begin))
        .route("/automatic/finish", post(automatic::finish))
        .route(
            "/automatic/{id}/versions/{revision}",
            get(automatic::version),
        )
        .route("/enroll", get(enroll_page))
        .route("/enroll/begin", post(enroll_begin))
        .route("/enroll/finish", post(enroll_finish))
        .route("/static/warden.js", get(script))
        .route("/static/warden.css", get(stylesheet))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_usable_clock,
        ))
        .merge(ending)
        .fallback(not_found)
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_same_origin_json,
        ))
        .layer(middleware::from_fn_with_state(state.clone(), require_owner))
        .layer(middleware::from_fn(refuse_funnel))
        .layer(middleware::map_response(security_headers))
        .with_state(state)
}

// --- middleware -------------------------------------------------------------

async fn security_headers(mut resp: Response) -> Response {
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

async fn require_owner(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let (mut parts, body) = req.into_parts();
    if let Err(rejection) = Owner::from_request_parts(&mut parts, &state).await {
        return rejection.into_response();
    }
    next.run(Request::from_parts(parts, body)).await
}

/// CSRF defence for every state-changing request: the browser must say it
/// comes from the public origin, and the body must be JSON.
async fn require_same_origin_json(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    if matches!(*req.method(), Method::GET | Method::HEAD) {
        return next.run(req).await;
    }
    let expected = state.config.public_url.origin().ascii_serialization();
    let origin = req.headers().get(header::ORIGIN).map(HeaderValue::as_bytes);
    if origin != Some(expected.as_bytes()) {
        return json_error(StatusCode::FORBIDDEN, "cross-origin request rejected");
    }
    let is_json = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"));
    if !is_json {
        return json_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "requests must be application/json",
        );
    }
    next.run(req).await
}

// --- bodies -----------------------------------------------------------------

#[derive(Deserialize)]
struct BeginApproval {
    window: String,
    /// Destination digest the page was rendered with.
    target: String,
    /// What the page shows of the request, when that is not all of it.
    keep: Option<Choice>,
}

#[derive(Deserialize)]
struct FinishApproval {
    ceremony: Id,
    credential: PublicKeyCredential,
}

#[derive(Deserialize)]
struct BeginEnrollment {
    code: String,
    label: String,
}

#[derive(Deserialize)]
struct FinishEnrollment {
    ceremony: Id,
    credential: RegisterPublicKeyCredential,
}

#[derive(Serialize)]
struct CeremonyStarted<T> {
    ceremony: Id,
    options: T,
}

#[derive(Serialize)]
struct Done {
    message: String,
}

#[derive(Serialize)]
struct Enrolled {
    message: String,
    passkey_id: String,
}

/// Body of `GET /grants/live`: every grant on the Access page with its live
/// relay sessions and in-flight proxy calls.
#[derive(Serialize)]
struct LiveActivity<'a> {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    proxy_rules: Vec<LiveProxyRule>,
    /// The page is another one while the server's clock is wrong. Left out otherwise.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    clock_wrong: bool,
    grants: Vec<LiveGrant<'a>>,
}

#[derive(Serialize)]
struct LiveProxyRule {
    id: String,
    remaining: i32,
    expires_in: Option<i64>,
}

/// What an active grant is doing right now.
#[derive(Debug, Serialize)]
pub struct LiveGrant<'a> {
    /// The grant.
    pub grant_id: Id,
    /// Its open relay sessions, oldest first.
    pub relay_sessions: Vec<LiveRelaySession>,
    /// Its proxied calls in flight, oldest first.
    pub proxy_calls: Vec<LiveProxyCall<'a>>,
}

/// An open relay session.
#[derive(Debug, Serialize)]
pub struct LiveRelaySession {
    /// Unix seconds.
    pub started_at: i64,
    /// Bytes relayed to the target so far.
    pub bytes_to_target: u64,
    /// Bytes relayed from the target so far.
    pub bytes_from_target: u64,
    /// Seconds since bytes last moved either way, by the broker's clock (so
    /// a viewer's wrong clock does not change it).
    pub idle_secs: u64,
}

/// A proxied call in flight.
#[derive(Debug, Serialize)]
pub struct LiveProxyCall<'a> {
    /// HTTP method.
    pub method: &'a str,
    /// URL path, without query string or fragment.
    pub path: &'a str,
    /// Unix seconds.
    pub started_at: i64,
}

/// `sessions` and `calls` grouped under the grant of `grants` they belong
/// to, one entry per grant in `grants` order; entries of any other grant are
/// left out. `now` is the current time, Unix seconds.
fn live_grants<'a>(
    grants: &ActiveGrants,
    sessions: &[LiveSessionInfo],
    calls: &'a [CallInfo],
    now: i64,
) -> Vec<LiveGrant<'a>> {
    grants
        .ids()
        .map(|grant_id| LiveGrant {
            grant_id: grant_id.clone(),
            relay_sessions: sessions
                .iter()
                .filter(|s| s.grant_id == *grant_id)
                .map(|s| LiveRelaySession {
                    started_at: s.started_at,
                    bytes_to_target: s.bytes_to_target,
                    bytes_from_target: s.bytes_from_target,
                    // Zero, not negative, if the clock stepped back.
                    idle_secs: u64::try_from(now.saturating_sub(s.last_activity)).unwrap_or(0),
                })
                .collect(),
            proxy_calls: calls
                .iter()
                .filter(|c| c.grant_id == *grant_id)
                .map(|c| LiveProxyCall {
                    method: &c.method,
                    path: &c.path,
                    started_at: c.started_at,
                })
                .collect(),
        })
        .collect()
}

fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    (
        status,
        Json(ApiError {
            error: message.into(),
        }),
    )
        .into_response()
}

fn done(message: impl Into<String>) -> Response {
    Json(Done {
        message: message.into(),
    })
    .into_response()
}

fn internal(context: &str, error: &dyn std::fmt::Display) -> Response {
    tracing::error!(context, error = %error, "approval endpoint failed");
    json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

/// The fixed answer when the secret backend cannot answer; `detail` is
/// logged only.
fn backend_unavailable(detail: &dyn std::fmt::Display) -> Response {
    tracing::error!(error = %detail, "secret backend unavailable");
    json_error(StatusCode::SERVICE_UNAVAILABLE, BACKEND_UNAVAILABLE)
}

fn request_error(e: &RequestError) -> Response {
    match e {
        RequestError::NotFound => json_error(
            StatusCode::NOT_FOUND,
            "this request is no longer pending, or a newer link replaced this one",
        ),
        RequestError::AlreadyDecided => {
            json_error(StatusCode::CONFLICT, "this request was already decided")
        }
        RequestError::ReplacedChanged => json_error(StatusCode::CONFLICT, DESTINATION_CHANGED),
        RequestError::PasskeyRemoved => json_error(StatusCode::FORBIDDEN, e.to_string()),
        RequestError::AgentRevoked => json_error(StatusCode::CONFLICT, RULE_AGENT_CHANGED),
        RequestError::Rejected(_) => json_error(StatusCode::BAD_REQUEST, e.to_string()),
        RequestError::UnreadableGrant(what) => {
            tracing::error!(error = %what, "refused beside an unreadable grant");
            json_error(StatusCode::CONFLICT, what.as_str())
        }
        RequestError::Unavailable(detail) => backend_unavailable(detail),
        RequestError::GithubUnavailable => {
            json_error(StatusCode::SERVICE_UNAVAILABLE, GITHUB_UNAVAILABLE)
        }
        RequestError::Audit(cause) if cause.is_unconfirmed() => {
            unconfirmed(cause, "Pending, Access and History show whether it was.")
        }
        RequestError::Audit(cause) => {
            tracing::error!(error = %cause, "could not write the audit log; change rolled back");
            json_error(StatusCode::SERVICE_UNAVAILABLE, AUDIT_UNAVAILABLE)
        }
        RequestError::UnknownTarget(_)
        | RequestError::UnknownSecret(_)
        | RequestError::TargetInvalid { .. }
        | RequestError::SecretInvalid { .. } => {
            json_error(StatusCode::SERVICE_UNAVAILABLE, e.to_string())
        }
        _ => internal("request", e),
    }
}

/// The answer after `cause`, which says that a change may have been made. `look` says where
/// the owner sees whether it was.
fn unconfirmed(cause: &dyn std::fmt::Display, look: &str) -> Response {
    tracing::error!(error = %cause, "a change was not confirmed");
    json_error(StatusCode::SERVICE_UNAVAILABLE, format!("{cause}. {look}"))
}

fn passkey_error(e: &PasskeyError) -> Response {
    let status = match e {
        PasskeyError::Audit(cause) if cause.is_unconfirmed() => {
            return unconfirmed(
                cause,
                "`warden-server passkey list` on the server shows the passkeys.",
            );
        }
        PasskeyError::BadCode | PasskeyError::BadLabel | PasskeyError::WrongCeremony => {
            StatusCode::BAD_REQUEST
        }
        PasskeyError::CeremonyExpired => StatusCode::GONE,
        PasskeyError::NoPasskeys | PasskeyError::AlreadyEnrolled => StatusCode::CONFLICT,
        PasskeyError::Verification(_)
        | PasskeyError::UnknownCredential
        | PasskeyError::CounterRegressed => {
            tracing::warn!(error = %e, "passkey verification failed");
            StatusCode::FORBIDDEN
        }
        PasskeyError::NotFound => StatusCode::NOT_FOUND,
        PasskeyError::Busy => StatusCode::TOO_MANY_REQUESTS,
        PasskeyError::ClockWrong => return clock_wrong(),
        PasskeyError::Config(_)
        | PasskeyError::Db(_)
        | PasskeyError::Audit(_)
        | PasskeyError::Encoding { .. }
        | PasskeyError::Internal(_) => return internal("passkey", e),
    };
    json_error(status, e.to_string())
}

// --- pages ------------------------------------------------------------------

/// The page behind an approval link while the server's clock is wrong. Every request
/// looks expired by such a clock, which is not why this one cannot be approved.
fn clock_wrong_page(state: &AppState) -> Option<Response> {
    let wrong = state.clock.usable_now().is_none();
    wrong.then(|| (StatusCode::SERVICE_UNAVAILABLE, pages::clock_wrong()).into_response())
}

/// The approval page of a request, or of what the choice in its address leaves of it.
async fn approve_page(
    State(state): State<AppState>,
    Path(token): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    if let Some(wrong) = clock_wrong_page(&state) {
        return wrong;
    }
    let read = choose::choice_in(query.as_deref());
    let choice = read.as_ref().ok().and_then(Option::as_ref);
    let view = match state.requests.pending_with_choice(&token, choice).await {
        Ok(view) => view,
        Err(RequestError::Rejected(why)) if choice.is_some() && choose::is_about_choice(&why) => {
            return choose::refused(&token, choice, &why);
        }
        Err(e) => return no_page(&state, &token, e).await,
    };
    // Said only now, so that a link that no longer works says that first.
    if let Err(why) = read {
        return choose::refused(&token, None, why);
    }
    let can_remember = match state.requests.can_remember(&view.agent).await {
        Ok(value) => value,
        Err(e) => return internal_page("rule eligibility", &e),
    };
    pages::for_identity(
        &view,
        &token,
        state.requests.link_hosts(),
        state.clock.now(),
        can_remember,
    )
    .into_response()
}

/// The page behind an approval link whose request could not be read, because of `error`.
async fn no_page(state: &AppState, token: &str, error: RequestError) -> Response {
    match error {
        RequestError::NotFound => match state.requests.cancellation(token).await {
            Ok(Some(how)) => (StatusCode::NOT_FOUND, pages::cancelled(&how)).into_response(),
            Ok(None) => (StatusCode::NOT_FOUND, pages::not_pending()).into_response(),
            Err(e) => internal_page("approve page", &e),
        },
        RequestError::Unavailable(detail) => {
            tracing::error!(error = %detail, "secret backend unavailable");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                pages::unavailable(BACKEND_UNAVAILABLE),
            )
                .into_response()
        }
        RequestError::GithubUnavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            pages::unavailable(GITHUB_UNAVAILABLE),
        )
            .into_response(),
        RequestError::UnreadableGrant(what) => {
            tracing::error!(error = %what, "refused beside an unreadable grant");
            (StatusCode::CONFLICT, pages::unreadable_grant(&what)).into_response()
        }
        e @ (RequestError::UnknownTarget(_)
        | RequestError::UnknownSecret(_)
        | RequestError::TargetInvalid { .. }
        | RequestError::SecretInvalid { .. }
        | RequestError::Rejected(_)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            pages::unavailable(&e.to_string()),
        )
            .into_response(),
        e => internal_page("approve page", &e),
    }
}

async fn grants_page(State(state): State<AppState>) -> Response {
    let grants = state.requests.active_grants().await;
    let unwritten = state.requests.unwritten_entry_count().await;
    match (grants, unwritten) {
        (Ok(mut grants), Ok(unwritten)) => {
            state.requests.add_unused(&mut grants).await;
            for grant in &grants.unreadable {
                // Without the parser's error, which can quote the record.
                let grant = grant.grant_id.as_ref().map(Id::as_str);
                tracing::warn!(grant, "the stored grant cannot be read");
            }
            let sessions = state.requests.live_sessions().snapshot();
            let calls = state.requests.proxy_calls().snapshot();
            let now = state.clock.now();
            let live = live_grants(&grants, &sessions, &calls, now);
            let hosts = state.requests.link_hosts();
            let rules = match state.requests.listed_rules().await {
                Ok(rules) => {
                    automatic::log_unreadable(&rules);
                    pages::automatic::saved_rules(&rules.readable, &rules.unreadable, now)
                }
                Err(e) => return internal_page("saved rules", &e),
            };
            let rules = match crate::operation::Ledger::new(&state).saved().await {
                Ok(proxy) => maud::html! { (rules) (pages::operation::saved(&proxy,now)) },
                Err(e) => return internal_page("saved proxy rules", &e),
            };
            // Reapply enrollment validation before displaying stored device destinations.
            let reads = sqlx::query_as::<_, (String, Option<String>, Option<String>)>(
                "SELECT a.name, d.secret, d.url
                 FROM device_reads d JOIN agent_identities a ON a.name = d.agent
                 WHERE a.auth_kind = 'device' AND a.revoked_at IS NULL
                 ORDER BY d.agent, d.secret, d.url",
            )
            .fetch_all(&state.pool)
            .await;
            let saved = match reads {
                Ok(reads) => {
                    let reads: Vec<_> = reads
                        .into_iter()
                        .map(|(agent, secret, url)| {
                            let read = secret.zip(url).filter(|(name, url)| {
                                format!("{name}={url}")
                                    .parse::<crate::agents::DeviceRead>()
                                    .is_ok()
                            });
                            (agent, read)
                        })
                        .collect();
                    pages::automatic::with_device_reads(&rules, &reads)
                }
                Err(e) => return internal_page("device reads", &e),
            };
            pages::access_page(&grants, &live, hosts, now, unwritten, &saved).into_response()
        }
        (Err(e), _) | (_, Err(e)) => internal_page("grants page", &e),
    }
}

/// What is going on under the active grants right now, for the grants page
/// to refresh without reloading.
async fn grants_live(State(state): State<AppState>) -> Response {
    let grants = match state.requests.active_grants().await {
        Ok(grants) => grants,
        Err(e) => return internal("live activity", &e),
    };
    let sessions = state.requests.live_sessions().snapshot();
    let calls = state.requests.proxy_calls().snapshot();
    let now = state.clock.usable_now();
    let proxy_rules = match crate::operation::Ledger::new(&state).saved().await {
        Ok(rows) => rows
            .into_iter()
            .map(|(id, _, ends, remaining)| LiveProxyRule {
                id,
                remaining,
                expires_in: now.map(|n| ends.saturating_sub(n)),
            })
            .collect(),
        Err(e) => return internal("proxy rule activity", &e),
    };
    let live = LiveActivity {
        proxy_rules,
        clock_wrong: now.is_none(),
        grants: live_grants(&grants, &sessions, &calls, state.clock.now()),
    };
    Json(live).into_response()
}

async fn history_page(
    State(state): State<AppState>,
    Query(filter): Query<crate::requests::history::Filter>,
) -> Response {
    let entries = match state
        .requests
        .filtered_history(&filter, HISTORY_LIMIT + 1)
        .await
    {
        Ok(entries) => entries,
        Err(e) => return request_error(&e),
    };
    let limited = if (filter.outcome.is_empty() || filter.outcome == "limited")
        && filter.repository.is_empty()
        && filter.rule.is_none()
        && filter.request.is_none()
    {
        match state
            .requests
            .limited_history(&filter, HISTORY_LIMIT + 1)
            .await
        {
            Ok(entries) => entries,
            Err(e) => return request_error(&e),
        }
    } else {
        Vec::new()
    };
    let entries: Vec<_> = entries
        .iter()
        .map(|entry| entry.as_ref().map_err(Option::as_ref))
        .collect();
    pages::history_filtered(
        &entries,
        &limited,
        state.requests.link_hosts(),
        &filter,
        HISTORY_LIMIT,
        state.clock.now(),
    )
    .into_response()
}

async fn enroll_page() -> Response {
    pages::enroll().into_response()
}

async fn not_found() -> Response {
    (StatusCode::NOT_FOUND, pages::not_found()).into_response()
}

async fn script() -> Response {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        SCRIPT,
    )
        .into_response()
}

async fn stylesheet() -> Response {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        STYLESHEET,
    )
        .into_response()
}

fn internal_page(context: &str, error: &dyn std::fmt::Display) -> Response {
    tracing::error!(context, error = %error, "approval page failed");
    (StatusCode::INTERNAL_SERVER_ERROR, pages::internal_error()).into_response()
}

// --- enrollment -------------------------------------------------------------

async fn enroll_begin(
    State(state): State<AppState>,
    Json(body): Json<BeginEnrollment>,
) -> Response {
    match state
        .passkeys
        .begin_registration(&body.code, &body.label)
        .await
    {
        Ok((ceremony, options)) => Json(CeremonyStarted { ceremony, options }).into_response(),
        Err(e) => passkey_error(&e),
    }
}

async fn enroll_finish(
    State(state): State<AppState>,
    Json(body): Json<FinishEnrollment>,
) -> Response {
    match state
        .passkeys
        .finish_registration(&body.ceremony, &body.credential)
        .await
    {
        Ok(passkey_id) => Json(Enrolled {
            message: "Passkey enrolled.".to_owned(),
            passkey_id,
        })
        .into_response(),
        Err(e) => passkey_error(&e),
    }
}
