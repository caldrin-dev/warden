//! What the owner decides: the passkey ceremony that approves a request, denying
//! one, revoking a grant, and the policy checks an approval has to pass.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use warden_broker_proto::{Access, CreateRequest, Id, UnixUser, Window};

use super::passkeys::ApprovalBinding;
use super::{
    BeginApproval, CeremonyStarted, DENIED_UNAUDITED, DESTINATION_CHANGED, FinishApproval,
    LINK_REPLACED, REVOKED_BY_OWNER, REVOKED_UNAUDITED, done, github_token, grant, json_error,
    passkey_error, permission, release, request_error,
};
use crate::AppState;
use crate::operation::{CHANGED, EndedBy};
use crate::policy::{ApiScope, ApiSecretPolicy, SshMode, SshTarget};
use crate::relay::RelayEndpoint;
use crate::requests::{
    AuditOutcome, Destination, Ended, Extent, NotPending, PendingView, RELAY_NOT_CONFIGURED,
    RequestError, sha256_hex,
};

/// Whether the current destination policy still allows the requested access.
pub(super) fn check_policy(
    view: &PendingView,
    relay: Option<&RelayEndpoint>,
) -> Result<(), String> {
    match (&view.request.access, &view.destination) {
        (Access::Ssh { user, .. }, Destination::Ssh(target)) => check_ssh(target, user, relay),
        (Access::Api { .. }, Destination::Api(policy)) => {
            api_scope(&view.request, policy).map(drop)
        }
        (Access::GithubToken(_), Destination::GithubToken(_)) => github_token::check(view),
        // Whether its launch is live takes the backend: see `call_ended`.
        (Access::Operation(_), Destination::Operation(_))
        // Its destination was made from the launcher policy as it is now.
        | (Access::Permission(_), Destination::Permission(_))
        | (Access::CommitSigning {}, Destination::CommitSigning(_))
        | (Access::Release { .. }, Destination::Release(_)) => Ok(()),
        _ => Err("the request does not match its policy kind".to_owned()),
    }
}

/// The scope API request `request` asks for, resolved against the current
/// `policy`.
///
/// # Errors
/// A message when the request is not an API request or asks for more than
/// `policy` allows now.
pub(crate) fn api_scope(
    request: &CreateRequest,
    policy: &ApiSecretPolicy,
) -> Result<ApiScope, String> {
    match &request.access {
        Access::Api {
            methods,
            path_prefix,
            ..
        } => policy.scope(methods.as_deref(), path_prefix.as_deref()),
        Access::Ssh { .. }
        | Access::CommitSigning {}
        | Access::GithubToken(_)
        | Access::Operation(_)
        | Access::Permission(_)
        | Access::Release { .. } => Err("the request does not match its policy kind".to_owned()),
    }
}

/// The SSH-specific checks: `user` is allowed, and a relay target needs the
/// relay configured.
fn check_ssh(
    target: &SshTarget,
    user: &UnixUser,
    relay: Option<&RelayEndpoint>,
) -> Result<(), String> {
    if !target.users.contains(user) {
        return Err(format!(
            "user {user} is not allowed on target {}",
            target.name
        ));
    }
    if target.mode == SshMode::Relay && relay.is_none() {
        return Err(format!("target {}: {RELAY_NOT_CONFIGURED}", target.name));
    }
    Ok(())
}

pub(super) async fn approve_begin(
    State(state): State<AppState>,
    Path(token): Path<String>,
    Json(body): Json<BeginApproval>,
) -> Response {
    let choice = body.keep.as_ref();
    let view = match state.requests.pending_with_choice(&token, choice).await {
        Ok(view) => view,
        Err(e) => return not_reviewable(&state, &token, &e).await,
    };
    // Of the access that `keep` leaves: a page of a part of the request that does not
    // send it, or sends another one, does not match.
    let destination_digest = view.destination_digest();
    if body.target != destination_digest {
        return json_error(StatusCode::CONFLICT, DESTINATION_CHANGED);
    }
    let window = match body.window.parse::<Window>() {
        Ok(window) => window,
        Err(error) => return json_error(StatusCode::BAD_REQUEST, error.to_string()),
    };
    if view.provider_window().is_some_and(|max| window > max) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "window exceeds the requested provider access",
        );
    }
    if view.operation.is_some() && window != view.request.window {
        return json_error(StatusCode::BAD_REQUEST, "a call has no window");
    }
    if let Err(message) = check_policy(&view, state.requests.relay()) {
        return json_error(StatusCode::BAD_REQUEST, message);
    }
    if let Some(refusal) = call_ended(&state, &view).await {
        return refusal;
    }
    let binding = ApprovalBinding {
        request_id: view.id,
        token_hash: sha256_hex(&token),
        window,
        fingerprint: view.fingerprint,
        destination_digest,
        choice: body.keep,
        request_expires_at: view.expires_at,
    };
    match state.passkeys.begin_approval(binding).await {
        Ok((ceremony, options)) => Json(CeremonyStarted { ceremony, options }).into_response(),
        Err(e) => passkey_error(&e),
    }
}

pub(super) async fn approve_finish(
    State(state): State<AppState>,
    Path(token): Path<String>,
    Json(body): Json<FinishApproval>,
) -> Response {
    let ceremony = match state.passkeys.take_approval(&body.ceremony) {
        Ok(ceremony) => ceremony,
        Err(e) => return passkey_error(&e),
    };
    let binding = ceremony.binding().clone();
    if binding.token_hash != sha256_hex(&token) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "this passkey prompt belongs to another request",
        );
    }
    let now = state.clock.now();
    // Everything that would refuse this approval regardless of the passkey is
    // checked before the assertion, so that a request decided meanwhile is
    // refused as such instead of reaching the counter check: a second
    // approval finishing after the first would otherwise look like a cloned
    // authenticator. None of it says more than the approval page shows to
    // whoever holds the token.
    let choice = binding.choice.as_ref();
    let view = match state.requests.pending_with_choice(&token, choice).await {
        Ok(view) => view,
        Err(RequestError::NotFound) => {
            return undecidable(&state, &token, binding.request_expires_at).await;
        }
        // The choice was good when the ceremony began.
        Err(RequestError::Rejected(message)) if choice.is_some() => {
            return json_error(
                StatusCode::CONFLICT,
                format!("policy changed since this page loaded: {message}"),
            );
        }
        Err(e) => return request_error(&e),
    };
    if view.fingerprint != binding.fingerprint {
        return json_error(StatusCode::CONFLICT, "the request changed; reload the page");
    }
    // The grant carries the re-fetched destination (SSH host, port and host
    // keys; API origin, prefix, methods and header); it must be the one the
    // owner approved.
    if view.destination_digest() != binding.destination_digest {
        return json_error(StatusCode::CONFLICT, DESTINATION_CHANGED);
    }
    // The policy was fetched fresh by `pending_for_token`; the window is the
    // one stored when the ceremony began.
    let relay = state.requests.relay();
    if let Err(message) = check_policy(&view, relay) {
        return json_error(
            StatusCode::CONFLICT,
            format!("policy changed since this page loaded: {message}"),
        );
    }
    // A release is looked up on GitHub again, before the passkey is used.
    if let Some(refusal) = release::recheck(&state, &view).await {
        return refusal;
    }
    if let Some(refusal) = call_ended(&state, &view).await {
        return refusal;
    }
    let rule = match permission::plan(&state, &view, binding.window).await {
        Ok(rule) => rule,
        Err(e) => return not_approved(&state, &token, binding.request_expires_at, e).await,
    };
    let assertion = match state
        .passkeys
        .finish_approval(ceremony, &body.credential)
        .await
    {
        Ok(assertion) => assertion,
        Err(e) => return passkey_error(&e),
    };
    if let Some(review) = view.operation {
        let requests = &state.requests;
        let deployment = review.deployment();
        return match requests
            .approve_operation(&state, &token, &view.id, review, assertion, None)
            .await
        {
            Ok(()) => {
                tracing::info!(request = %view.id, "call approved");
                done(if deployment {
                    "Approved for one deployment."
                } else {
                    "Approved for one call."
                })
            }
            Err(e) => not_approved(&state, &token, binding.request_expires_at, e).await,
        };
    }
    if let Some(rule) = rule {
        let ends = rule.scopes.iter().find_map(|scope| scope.expires_at);
        let requests = &state.requests;
        let approved = requests
            .approve_permission(&token, &view.id, rule, assertion)
            .await;
        if let Err(e) = approved {
            return not_approved(&state, &token, binding.request_expires_at, e).await;
        }
        tracing::info!(request = %view.id, "permission approved");
        return Json(serde_json::json!({
            "message": format!("Approved for {}.", binding.window),
            "rule_ends": ends,
        }))
        .into_response();
    }
    let grant = match grant::build_grant(&state, &view, binding.window, now).await {
        Ok(grant) => grant,
        Err(refusal) => return *refusal,
    };
    let grant_id = grant.grant_id.clone();
    let not_after = grant.not_after;
    // The grants the owner's digest bound; approving must end exactly these.
    let replaces: Vec<Id> = view
        .github
        .as_ref()
        .map_or_default(|github| github.replaces.iter().map(|r| r.grant_id.clone()).collect());
    // The certificate stays in `grant` until this commits, with its
    // `cert_issued` entry already written; if that fails, it is dropped here.
    let extent = Extent::of(&view, binding.choice);
    if let Err(e) = state
        .requests
        .mark_approved_to(&token, binding.window, grant, assertion, &replaces, extent)
        .await
    {
        return not_approved(&state, &token, binding.request_expires_at, e).await;
    }
    tracing::info!(request = %view.id, grant = %grant_id, "request approved");
    Json(serde_json::json!({
        "message": format!("Approved for {}.", binding.window),
        "not_after": not_after,
    }))
    .into_response()
}

/// The refusal of a call whose launch ended, or whose policy or destination changed. `None`
/// if it can still be sent, and for the other kinds.
pub(super) async fn call_ended(state: &AppState, view: &PendingView) -> Option<Response> {
    let review = view.operation.as_ref()?;
    if review.live(state).await.is_some() {
        return None;
    }
    Some(json_error(StatusCode::CONFLICT, CHANGED))
}

/// The answer when recording the approval of `token`'s request, which expires at
/// `expires_at`, failed with `error`.
pub(super) async fn not_approved(
    state: &AppState,
    token: &str,
    expires_at: i64,
    error: RequestError,
) -> Response {
    match error {
        RequestError::NotFound | RequestError::AlreadyDecided => {
            undecidable(state, token, expires_at).await
        }
        // The owner's input was fine: what it applies to changed meanwhile.
        RequestError::Rejected(message) => json_error(StatusCode::CONFLICT, message),
        e => request_error(&e),
    }
}

/// The answer when reading `token`'s request to review it failed with `error`.
pub(super) async fn not_reviewable(
    state: &AppState,
    token: &str,
    error: &RequestError,
) -> Response {
    if !matches!(error, RequestError::NotFound) {
        return request_error(error);
    }
    match state.requests.why_not_pending(token).await {
        // The others look like any link that is not active.
        Ok(NotPending::Ended(how))
            if !matches!(
                how.by,
                EndedBy::Agent | EndedBy::NoAnswer | EndedBy::AgentRevoked
            ) =>
        {
            ended(how)
        }
        Ok(_) => request_error(error),
        Err(e) => request_error(&e),
    }
}

/// The answer for a request that ended without the owner, as `how` says.
fn ended(how: Ended) -> Response {
    json_error(
        StatusCode::CONFLICT,
        format!("{}. {}", how.title(), how.told_owner()),
    )
}

/// Why a ceremony found its request, which expires at `expires_at`, no longer pending.
/// A token that matches no request existed when the ceremony began, so a newer link
/// replaced it, unless the request has expired since.
async fn undecidable(state: &AppState, token: &str, expires_at: i64) -> Response {
    let why = state.requests.why_not_pending(token).await;
    over_since(state, why, expires_at)
}

/// The answer to an approval of what is over, as `why` says, and would have expired at
/// `expires_at`.
pub(super) fn over_since(
    state: &AppState,
    why: Result<NotPending, RequestError>,
    expires_at: i64,
) -> Response {
    let expired = || {
        json_error(
            StatusCode::GONE,
            "this request expired before it was approved",
        )
    };
    match why {
        Ok(NotPending::Unknown) if state.clock.now() < expires_at => {
            json_error(StatusCode::CONFLICT, LINK_REPLACED)
        }
        Ok(NotPending::Unknown) => expired(),
        Ok(NotPending::Ended(how)) => match how.by {
            EndedBy::NoAnswer => expired(),
            EndedBy::AgentRevoked => json_error(
                StatusCode::CONFLICT,
                "the agent that made this request was revoked, so nothing was approved",
            ),
            _ => ended(how),
        },
        Ok(NotPending::Decided(_)) => request_error(&RequestError::AlreadyDecided),
        Err(e) => request_error(&e),
    }
}

pub(super) async fn deny(State(state): State<AppState>, Path(token): Path<String>) -> Response {
    match state.requests.deny(&token).await {
        Err(RequestError::AlreadyDecided) => {
            not_denied(state.requests.why_not_pending(&token).await)
        }
        denied => told_denied(denied),
    }
}

/// The answer to a denial that did not find its request already over.
pub(super) fn told_denied(denied: Result<AuditOutcome, RequestError>) -> Response {
    match denied {
        Ok(AuditOutcome::Recorded) => done("Denied."),
        Ok(AuditOutcome::Missing) => done(DENIED_UNAUDITED),
        Err(e) => request_error(&e),
    }
}

/// The answer to a denial of what was over already, as `why` says.
pub(super) fn not_denied(why: Result<NotPending, RequestError>) -> Response {
    match why {
        Ok(NotPending::Ended(how)) => match how.by {
            EndedBy::NoAnswer => json_error(
                StatusCode::GONE,
                "this request expired before it was denied",
            ),
            EndedBy::AgentRevoked => json_error(
                StatusCode::CONFLICT,
                "the agent that made this request was revoked, which ended the request",
            ),
            _ => ended(how),
        },
        Ok(NotPending::Unknown | NotPending::Decided(_)) => {
            request_error(&RequestError::AlreadyDecided)
        }
        Err(e) => request_error(&e),
    }
}

pub(super) async fn revoke_grant(State(state): State<AppState>, Path(id): Path<Id>) -> Response {
    match state.requests.revoke_grant(&id, REVOKED_BY_OWNER).await {
        Ok(AuditOutcome::Recorded) => done("Revoked."),
        Ok(AuditOutcome::Missing) => done(REVOKED_UNAUDITED),
        Err(RequestError::NotFound) => json_error(StatusCode::NOT_FOUND, "no such grant"),
        Err(e) => request_error(&e),
    }
}
