//! What the owner decides: the passkey ceremony that approves a request, denying
//! one, revoking a grant, and the policy checks an approval has to pass.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use warden_broker_proto::approver::DecisionScope;
use warden_broker_proto::{Access, CreateRequest, Id, UnixUser, Window};

use super::checked::{self, Gave, Recorded};
use super::passkeys::ApprovalBinding;
use super::refusal::{Refusal, ended};
use super::{
    ApprovalState, BeginApproval, CeremonyStarted, DENIED_UNAUDITED, FinishApproval,
    REVOKED_BY_OWNER, REVOKED_UNAUDITED, changed_since, done, github_token, json_error,
    passkey_error, request_error,
};
use crate::AppState;
use crate::operation::{CHANGED, EndedBy};
use crate::policy::{ApiScope, ApiSecretPolicy, SshMode, SshTarget};
use crate::relay::RelayEndpoint;
use crate::requests::{
    AuditOutcome, Destination, LinkHash, NotPending, PendingView, RELAY_NOT_CONFIGURED,
    RequestError,
};

/// Whether the current destination policy still allows the requested access.
pub(crate) fn check_policy(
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
        // Its destination was made from the repository's key and the App as they are now.
        | (Access::ReleasePermission { .. }, Destination::ReleasePermission(_))
        | (Access::CommitSigning {}, Destination::CommitSigning(_))
        // The transaction that approves it checks its name, its key and its proof.
        | (Access::TrustedApp(_), Destination::TrustedApp(_))
        // What lets its app ask is read in `call_ended`, and in the transaction that approves it.
        | (Access::Call(_), Destination::Call(_))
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
        | Access::Call(_)
        | Access::Permission(_)
        | Access::ReleasePermission { .. }
        | Access::TrustedApp(_)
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
    State(state): State<ApprovalState>,
    Path(token): Path<String>,
    Json(body): Json<BeginApproval>,
) -> Response {
    let link = LinkHash::of_token(&token);
    let choice = body.keep.as_ref();
    let view = match state.requests.pending_with_choice(&link, choice).await {
        Ok(view) => view,
        Err(e) => return not_reviewable(&state, &link, &e).await,
    };
    // Of the access that `keep` leaves: a page of a part of the request that does not
    // send it, or sends another one, does not match.
    let destination_digest = view.destination_digest();
    if body.target != destination_digest {
        return json_error(StatusCode::CONFLICT, changed_since(&view, &body.target));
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
    let is_call = view.operation.is_some() || matches!(view.destination, Destination::Call(_));
    if is_call && window != view.request.window {
        return json_error(StatusCode::BAD_REQUEST, "a call has no window");
    }
    let is_for_releases = matches!(view.destination, Destination::ReleasePermission(_));
    if body.releases.is_some() && !is_for_releases {
        return json_error(
            StatusCode::BAD_REQUEST,
            "only a permission for releases has a number of releases",
        );
    }
    if let Err(message) = check_policy(&view, state.requests.relay()) {
        return json_error(StatusCode::BAD_REQUEST, message);
    }
    if let Some(refusal) = call_ended(&state, &view).await {
        return refusal.into_response();
    }
    let binding = ApprovalBinding {
        request_id: view.id,
        link,
        window,
        fingerprint: view.fingerprint,
        destination_digest,
        choice: body.keep,
        scope: DecisionScope::Once,
        releases: body.releases,
        request_expires_at: view.expires_at,
    };
    match state.passkeys.begin_approval(binding).await {
        Ok((ceremony, options)) => Json(CeremonyStarted { ceremony, options }).into_response(),
        Err(e) => passkey_error(&e),
    }
}

pub(super) async fn approve_finish(
    State(state): State<ApprovalState>,
    Path(token): Path<String>,
    Json(body): Json<FinishApproval>,
) -> Response {
    let ceremony = match state.passkeys.take_approval(&body.ceremony) {
        Ok(ceremony) => ceremony,
        Err(e) => return passkey_error(&e),
    };
    let binding = ceremony.binding().clone();
    if binding.link != LinkHash::of_token(&token) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "this passkey prompt belongs to another request",
        );
    }
    // Everything that would refuse this approval regardless of the passkey is
    // checked before the assertion, so that a request decided meanwhile is
    // refused as such instead of reaching the counter check: a second
    // approval finishing after the first would otherwise look like a cloned
    // authenticator. None of it says more than the approval page shows to
    // whoever holds the token.
    let checked = match checked::check(&state, binding).await {
        Ok(checked) => checked,
        Err(refusal) => return refusal.into_response(),
    };
    let assertion = match state
        .passkeys
        .finish_approval(ceremony, &body.credential)
        .await
    {
        Ok(assertion) => assertion,
        Err(e) => return passkey_error(&e),
    };
    match checked::record(&state, checked, assertion).await {
        Ok(recorded) => told_approved(recorded),
        Err(refusal) => refusal.into_response(),
    }
}

/// The answer to an approval that was committed.
fn told_approved(recorded: Recorded) -> Response {
    let Recorded { message, gave } = recorded;
    let body = match gave {
        Gave::Role { ends_at } => {
            serde_json::json!({ "message": message, "trusted_until": i64::from(ends_at) })
        }
        Gave::Rule { ends, .. } => {
            serde_json::json!({ "message": message, "rule_ends": ends.map(i64::from) })
        }
        Gave::Grant { not_after } => {
            serde_json::json!({ "message": message, "not_after": i64::from(not_after) })
        }
        Gave::Call => return done(message),
    };
    Json(body).into_response()
}

/// The refusal of a call whose launch ended, or whose policy or destination changed. `None`
/// if it can still be sent, and for the other kinds.
pub(crate) async fn call_ended(state: &AppState, view: &PendingView) -> Option<Refusal> {
    if let (Access::Call(access), Destination::Call(held)) =
        (&view.request.access, &view.destination)
    {
        let checked = state.requests.check_call(state, held, access).await;
        return checked.err().map(|e| match e {
            RequestError::Rejected(why) => Refusal::new(StatusCode::CONFLICT, why),
            e => Refusal::from(&e),
        });
    }
    let review = view.operation.as_ref()?;
    if review.live(state).await.is_some() {
        return None;
    }
    Some(Refusal::new(StatusCode::CONFLICT, CHANGED))
}

/// The answer when reading the request behind `link` to review it failed with `error`.
pub(super) async fn not_reviewable(
    state: &AppState,
    link: &LinkHash,
    error: &RequestError,
) -> Response {
    if !matches!(error, RequestError::NotFound) {
        return request_error(error);
    }
    match state.requests.why_not_pending(link).await {
        // The others look like any link that is not active.
        Ok(NotPending::Ended(how))
            if !matches!(
                how.by,
                EndedBy::Agent | EndedBy::NoAnswer | EndedBy::AgentRevoked
            ) =>
        {
            ended(how).into_response()
        }
        Ok(_) => request_error(error),
        Err(e) => request_error(&e),
    }
}

pub(super) async fn deny(State(state): State<AppState>, Path(token): Path<String>) -> Response {
    match state.requests.deny(&token).await {
        Err(RequestError::AlreadyDecided) => {
            let link = LinkHash::of_token(&token);
            not_denied(state.requests.why_not_pending(&link).await)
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
            _ => ended(how).into_response(),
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
