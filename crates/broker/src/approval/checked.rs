//! The one path that approves a request: every check that refuses it whatever its proof, then
//! the commit of what it gives.

use std::sync::Arc;

use axum::http::StatusCode;
use warden_broker_proto::approver::{DecisionScope, UnixSeconds};
use warden_broker_proto::launch::call::CallAccess;
use warden_broker_proto::release::ReleaseCount;
use warden_broker_proto::{Access, Fingerprint, Id, Window};

use super::decision::{call_ended, check_policy};

use super::refusal::{Refusal, not_approved, undecidable};
use super::{changed_since, grant, permission, release, trusted_app};
use crate::AppState;
use crate::api::launch::{AppCall, Review};
use crate::approver::Proof;
use crate::approver::challenge::Chosen;
use crate::approver::display::{display, display_offering};
use crate::launcher::words::{RULE_SAVED, SAVED_TOO, approved_left, extent};
use crate::requests::automatic::{OnOffer, RulePlan};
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
    /// What the owner chose on an approver device that the approval is for. The approval page has
    /// [`DecisionScope::Once`]: the review of a rule there has a ceremony of its own.
    pub scope: DecisionScope,
    /// The number of releases that the owner chose; `None` for the number asked for, and for any
    /// other kind.
    pub releases: Option<ReleaseCount>,
    /// When the request expires, Unix seconds.
    pub request_expires_at: i64,
}

/// An approval that nothing but its proof can refuse, as far as could be told beforehand.
pub(crate) struct Checked {
    view: PendingView,
    binding: ApprovalBinding,
    /// The rule that approving a permission saves, or the one of the scope that the owner chose on an
    /// approver device.
    rule: Option<RulePlan>,
    /// When it was checked: a grant is valid from then.
    now: i64,
}

impl Checked {
    /// Refuse it unless the text that an approver device showed is the one it would show now, with
    /// `rules` on offer, and the window and the scope of `chosen` are offered with that: what the
    /// owner read is then what this approves.
    ///
    /// # Errors
    /// The refusal, which for a request without such a text is that only the passkey approves it.
    fn shows(&self, chosen: &Chosen, rules: &OnOffer) -> Result<(), Refusal> {
        let now = display_offering(&self.view, rules);
        let now = now.map_err(|_| Refusal::from(&RequestError::PasskeyOnly))?;
        if now.sha256() != chosen.display_sha256 {
            return Err(Refusal::new(
                StatusCode::CONFLICT,
                "the request reads differently now, so nothing was approved: show it again",
            ));
        }
        if !now.windows.contains(&chosen.window) || !now.scopes.contains(&chosen.scope) {
            return Err(Refusal::new(
                StatusCode::CONFLICT,
                "the request does not offer what was chosen, so nothing was approved: show it again",
            ));
        }
        Ok(())
    }
}

/// What a committed approval gave.
pub(crate) struct Recorded {
    pub(crate) message: String,
    pub(crate) gave: Gave,
}

/// The one thing that an approval gave, and when that ends, as a signed outcome says it.
pub(crate) enum Gave {
    /// The one call that was asked for.
    Call,
    /// A grant.
    Grant { not_after: UnixSeconds },
    /// The rule `id` that it saved, which may have no end.
    Rule { id: Id, ends: Option<UnixSeconds> },
    /// A role for an app.
    Role { ends_at: UnixSeconds },
}

/// The end `at` of what an approval gives, for [`Gave`]. It is made before the commit, as nothing
/// may fail after that.
pub(super) fn end(at: i64) -> Result<UnixSeconds, RequestError> {
    UnixSeconds::try_from(at).map_err(|_| RequestError::Internal("access that ends before 1970"))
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
        return Err(Refusal::new(
            StatusCode::CONFLICT,
            changed_since(&view, &binding.destination_digest),
        ));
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
    let (requests, window) = (&state.requests, binding.window);
    let rule = match permission::plan(requests, now, &view, window, binding.releases).await {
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

/// As [`check`], for what the owner chose on an approver device: what that showed of the request
/// behind `link` still holds too. The rule that the approval saves is one of those that the text says,
/// made here from what the broker has now. The device and the challenge only name its scope.
///
/// # Errors
/// The refusal of the first check that fails.
pub(crate) async fn check_shown(
    state: &AppState,
    chosen: &Chosen,
    link: LinkHash,
) -> Result<Checked, Refusal> {
    let mut checked = check(state, chosen.binding(link)).await?;
    // Read once: the text that is compared and the rule that is saved come from the same plans.
    let rules = state.requests.rules_on_offer(&checked.view).await;
    let rules = rules.map_err(|e| match e {
        // It could be approved when this was checked.
        RequestError::Rejected(message) => Refusal::new(StatusCode::CONFLICT, message),
        e => Refusal::from(&e),
    })?;
    checked.shows(chosen, &rules)?;
    if let Some(rule) = rules.into_plan(checked.binding.scope) {
        checked.rule = Some(rule);
    }
    Ok(checked)
}

/// Whether a decision for `scope` saves a rule for later calls.
const fn saves_a_rule(scope: DecisionScope) -> bool {
    match scope {
        DecisionScope::Once => false,
        DecisionScope::Session | DecisionScope::Repository | DecisionScope::Project => true,
    }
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
/// The refusal, if it cannot be built or something changed since [`check`], and that of
/// [`RequestError::PasskeyOnly`] for an approver device that could not show the request.
pub(crate) async fn record(
    state: &AppState,
    checked: Checked,
    proof: impl Into<Proof>,
) -> Result<Recorded, Refusal> {
    let proof = proof.into();
    let Checked {
        view,
        binding,
        rule,
        now,
    } = checked;
    let (link, expires_at) = (binding.link.clone(), binding.request_expires_at);
    // Asked again here, whatever the approver device was given to show before.
    if let Err(e) = proof.check_device(&view.id, || display(&view).is_err()) {
        return Err(not_approved(state, &link, expires_at, e).await);
    }
    if saves_a_rule(binding.scope) && rule.is_none() {
        let e = RequestError::Internal("a decision for later calls without a rule");
        return Err(Refusal::from(&e));
    }
    let recorded = if let Some(review) = view.operation {
        record_call(state, &link, &view.id, review, proof).await
    } else if let (Access::Call(access), Destination::Call(held)) =
        (&view.request.access, &view.destination)
    {
        let of = (&link, &view.id, view.is_left);
        Box::pin(record_app_call(
            state,
            of,
            (held.clone(), access),
            proof,
            rule,
        ))
        .await
    } else if let Some(rule) = rule {
        permission::approve(state, (&link, &view.id), binding.window, rule, proof).await
    } else if let Destination::TrustedApp(terms) = &view.destination {
        match proof {
            Proof::Passkey(assertion) => {
                let window = binding.window;
                trusted_app::approve(state, (&link, &view.id), window, terms, assertion).await
            }
            Proof::Device(_) => Err(RequestError::PasskeyOnly),
        }
    } else {
        let grant = grant::build_grant(state, &view, binding.window, now).await?;
        let grant_id = grant.grant_id.clone();
        let not_after = end(grant.not_after).map_err(|e| Refusal::from(&e))?;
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
                    gave: Gave::Grant { not_after },
                }
            })
    };
    match recorded {
        Ok(recorded) => Ok(recorded),
        Err(e) => Err(not_approved(state, &link, expires_at, e).await),
    }
}

/// Approve `held`, the one call that a trusted app asks for with the request `id` behind `link` and
/// that this stores as `access`, and save `rule` with that, if there is one.
async fn record_app_call(
    state: &AppState,
    (link, id, is_left): (&LinkHash, &Id, bool),
    (held, access): (Arc<AppCall>, &CallAccess),
    proof: Proof,
    rule: Option<RulePlan>,
) -> Result<Recorded, RequestError> {
    let approved_left = is_left.then(|| approved_left(access, held.call()));
    let saved = state
        .requests
        .approve_call(state, (link, id, is_left), held, access, proof, rule)
        .await?;
    let rule = saved.as_ref().map(Id::as_str);
    tracing::info!(request = %id, rule, "the call of an app approved");
    Ok(match saved {
        Some(id) => Recorded {
            message: (if is_left { RULE_SAVED } else { SAVED_TOO }).to_owned(),
            // Only an approver device saves one here, and that offers no end date.
            gave: Gave::Rule { id, ends: None },
        },
        None => Recorded {
            message: approved_left.unwrap_or_else(|| {
                format!("Approved for {}.", extent(access).to_ascii_lowercase())
            }),
            gave: Gave::Call,
        },
    })
}

const ONE_CALL: &str = "Approved for one call.";

/// Approve the one call of the request `id` behind `link`.
async fn record_call(
    state: &AppState,
    link: &LinkHash,
    id: &Id,
    review: Arc<Review>,
    proof: Proof,
) -> Result<Recorded, RequestError> {
    let message = if review.deployment() {
        "Approved for one deployment."
    } else {
        ONE_CALL
    };
    state
        .requests
        .approve_operation(state, link, id, review, proof, None)
        .await?;
    tracing::info!(request = %id, "call approved");
    Ok(Recorded {
        message: message.to_owned(),
        gave: Gave::Call,
    })
}
