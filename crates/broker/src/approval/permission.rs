//! Approving a permission that an agent asked for ahead of any call: it saves a rule, which
//! ends after the time that the owner chose or, from the review of a rule, when they say.

use warden_broker_proto::{Id, Window};

use super::automatic::rule_from_request;
use super::checked::Recorded;
use super::grant::validity;
use super::passkeys::Assertion;
use crate::AppState;
use crate::requests::automatic::RulePlan;
use crate::requests::{Destination, LinkHash, PendingView, RequestError, Requests};

/// The rule that approving `view` for `window` from `now` saves, or `None` if it does not ask for
/// a permission.
///
/// # Errors
/// [`RequestError::Rejected`] if the rule cannot be saved; storage failures.
pub(super) async fn plan(
    requests: &Requests,
    now: i64,
    view: &PendingView,
    window: Window,
) -> Result<Option<RulePlan>, RequestError> {
    if !matches!(view.destination, Destination::Permission(_)) {
        return Ok(None);
    }
    let (_, end) = validity(window, now).map_err(|(what, _)| RequestError::Internal(what))?;
    let input = rule_from_request(view, Window::M15, Some(end));
    let plan = requests.prepare_rule(&input, Some(view)).await?;
    Ok(Some(plan))
}

/// Approve the request `id` behind `link` by saving `rule`, which [`plan`] made for `window`.
///
/// # Errors
/// What the request or the rule is refused for, or a failure of the storage.
pub(super) async fn approve(
    state: &AppState,
    (link, id): (&LinkHash, &Id),
    window: Window,
    rule: RulePlan,
    assertion: Assertion,
) -> Result<Recorded, RequestError> {
    let ends = rule.scopes.iter().find_map(|scope| scope.expires_at);
    let rule = state
        .requests
        .approve_permission(link, id, rule, assertion)
        .await?;
    tracing::info!(request = %id, "permission approved");
    Ok(Recorded {
        message: format!("Approved for {window}."),
        not_after: None,
        rule: Some((rule, ends)),
        trusted_until: None,
    })
}
