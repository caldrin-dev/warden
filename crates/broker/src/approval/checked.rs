//! The one path that approves a request: every check that refuses it whatever its proof, then
//! the commit of what it gives.

use std::sync::Arc;

use axum::http::StatusCode;
use warden_broker_proto::{Fingerprint, Id, Window};

use super::decision::{call_ended, check_policy};
use super::passkeys::Assertion;
use super::refusal::{Refusal, not_approved, undecidable};
use super::{DESTINATION_CHANGED, grant, permission, release, trusted_app};
use crate::AppState;
use crate::api::launch::Review;
use crate::requests::automatic::RulePlan;
use crate::requests::{Choice, Destination, Extent, LinkHash, PendingView, RequestError};

/// What an approval ceremony is bound to, fixed when it begins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalBinding {
    /// The request.
    pub request_id: Id,
    /// The approval link the ceremony began on.
    pub link: LinkHash,
    /// The window the owner chose.
    pub window: Window,
    /// Fingerprint of the request the owner was shown.
    pub fingerprint: Fingerprint,
    /// [`crate::requests::Destination::digest`] of the destination
    /// the owner was shown.
    pub destination_digest: String,
    /// What the owner kept of the request; `None` for all of it. `finish` works the
    /// access out from this again, and takes nothing about it from the browser.
    pub choice: Option<Choice>,
    /// When the request expires, Unix seconds.
    pub request_expires_at: i64,
}

/// An approval that nothing but its proof can refuse, as far as could be told beforehand.
pub(crate) struct Checked {
    view: PendingView,
    binding: ApprovalBinding,
    /// The rule that approving a permission saves.
    rule: Option<RulePlan>,
    /// When it was checked: a grant is valid from then.
    now: i64,
}

/// What a committed approval gave.
pub(crate) struct Recorded {
    pub(crate) message: String,
    /// The end of the grant, if it gave one.
    pub(crate) not_after: Option<i64>,
    /// The rule that it saved, and the end of that rule.
    pub(crate) rule: Option<(Id, Option<i64>)>,
    /// The end of the role that it gave an app.
    pub(crate) trusted_until: Option<i64>,
}

/// Every check that refuses an approval whatever its proof: the request of `binding` is still
/// pending and the same, and what the owner was shown still holds.
///
/// # Errors
/// The refusal of the first check that fails.
pub(crate) async fn check(state: &AppState, binding: ApprovalBinding) -> Result<Checked, Refusal> {
    let now = state.clock.now();
    let choice = binding.choice.as_ref();
    let pending = state.requests.pending_with_choice(&binding.link, choice);
    let view = match pending.await {
        Ok(view) => view,
        Err(RequestError::NotFound) => {
            return Err(undecidable(state, &binding.link, binding.request_expires_at).await);
        }
        // The choice was good when the ceremony began.
        Err(RequestError::Rejected(message)) if choice.is_some() => {
            return Err(policy_changed(&message));
        }
        Err(e) => return Err(Refusal::from(&e)),
    };
    if view.fingerprint != binding.fingerprint {
        return Err(Refusal::new(
            StatusCode::CONFLICT,
            "the request changed; reload the page",
        ));
    }
    // The grant carries the re-fetched destination (SSH host, port and host
    // keys; API origin, prefix, methods and header); it must be the one the
    // owner approved.
    if view.destination_digest() != binding.destination_digest {
        return Err(Refusal::new(StatusCode::CONFLICT, DESTINATION_CHANGED));
    }
    // The policy was fetched fresh by `pending_with_choice`; the window is the
    // one stored when the ceremony began.
    check_policy(&view, state.requests.relay()).map_err(|message| policy_changed(&message))?;
    // A release is looked up on GitHub again, before the proof is used.
    if let Some(refusal) = release::recheck(state, &view).await {
        return Err(refusal);
    }
    if let Some(refusal) = call_ended(state, &view).await {
        return Err(refusal);
    }
    let rule = match permission::plan(&state.requests, now, &view, binding.window).await {
        Ok(rule) => rule,
        Err(e) => {
            return Err(not_approved(state, &binding.link, binding.request_expires_at, e).await);
        }
    };
    Ok(Checked {
        view,
        binding,
        rule,
        now,
    })
}

fn policy_changed(message: &str) -> Refusal {
    Refusal::new(
        StatusCode::CONFLICT,
        format!("policy changed since this page loaded: {message}"),
    )
}

/// Build what `checked` gives and commit it with `proof`: all of it with its audit entries, or
/// nothing.
///
/// # Errors
/// The refusal, if it cannot be built or something changed since [`check`].
pub(crate) async fn record(
    state: &AppState,
    checked: Checked,
    proof: Assertion,
) -> Result<Recorded, Refusal> {
    let Checked {
        view,
        binding,
        rule,
        now,
    } = checked;
    let (link, expires_at) = (binding.link.clone(), binding.request_expires_at);
    let recorded = if let Some(review) = view.operation {
        record_call(state, &link, &view.id, review, proof).await
    } else if let Some(rule) = rule {
        permission::approve(state, (&link, &view.id), binding.window, rule, proof).await
    } else if let Destination::TrustedApp(terms) = &view.destination {
        trusted_app::approve(state, (&link, &view.id), binding.window, terms, proof).await
    } else {
        let grant = grant::build_grant(state, &view, binding.window, now).await?;
        let (grant_id, not_after) = (grant.grant_id.clone(), grant.not_after);
        // The grants the owner's digest bound; approving must end exactly these.
        let replaces: Vec<Id> = view.github.as_ref().map_or_default(|github| {
            let ends = github.replaces.iter();
            ends.map(|r| r.grant_id.clone()).collect()
        });
        // The certificate stays in `grant` until this commits, with its
        // `cert_issued` entry already written; if that fails, it is dropped here.
        let extent = Extent::of(&view, binding.choice);
        let window = binding.window;
        state
            .requests
            .mark_approved_to(&link, window, grant, proof, &replaces, extent)
            .await
            .map(|()| {
                tracing::info!(request = %view.id, grant = %grant_id, "request approved");
                Recorded {
                    message: format!("Approved for {window}."),
                    not_after: Some(not_after),
                    rule: None,
                    trusted_until: None,
                }
            })
    };
    match recorded {
        Ok(recorded) => Ok(recorded),
        Err(e) => Err(not_approved(state, &link, expires_at, e).await),
    }
}

/// Approve the one call of the request `id` behind `link`.
async fn record_call(
    state: &AppState,
    link: &LinkHash,
    id: &Id,
    review: Arc<Review>,
    proof: Assertion,
) -> Result<Recorded, RequestError> {
    let message = if review.deployment() {
        "Approved for one deployment."
    } else {
        "Approved for one call."
    };
    state
        .requests
        .approve_operation(state, link, id, review, proof, None)
        .await?;
    tracing::info!(request = %id, "call approved");
    Ok(Recorded {
        message: message.to_owned(),
        not_after: None,
        rule: None,
        trusted_until: None,
    })
}
