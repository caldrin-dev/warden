//! Approving a permission that an agent asked for ahead of any call or release: it saves a rule,
//! which ends after the time that the owner chose or, from the review of a rule, when they say.

use warden_broker_proto::release::ReleaseCount;
use warden_broker_proto::{Id, Window};

use super::automatic::rule_from_request;
use super::checked::{Gave, Recorded, end};
use super::grant::validity;

use crate::AppState;
use crate::approver::Proof;
use crate::requests::automatic::{RuleInput, RulePlan};
use crate::requests::{LinkHash, PendingView, RequestError, Requests};

/// The rule that approving `view` for `window` from `now` saves, or `None` if it does not ask for
/// a permission. `releases` is the number of them that the owner chose, or `None` for the number
/// asked for.
///
/// # Errors
/// [`RequestError::Rejected`] if the rule cannot be saved; storage failures.
pub(crate) async fn plan(
    requests: &Requests,
    now: i64,
    view: &PendingView,
    window: Window,
    releases: Option<ReleaseCount>,
) -> Result<Option<RulePlan>, RequestError> {
    if !view.destination.saves_rule() {
        return Ok(None);
    }
    let (_, until) = validity(window, now).map_err(|(what, _)| RequestError::Internal(what))?;
    let input = RuleInput {
        releases,
        ..rule_from_request(view, Window::M15, Some(until))
    };
    let plan = requests.prepare_rule(&input, Some(view)).await?;
    Ok(Some(plan))
}

/// Approve the request `id` behind `link` by saving `rule`, which [`plan`] made for `window`.
///
/// # Errors
/// What the request or the rule is refused for, or a failure of the storage.
pub(crate) async fn approve(
    state: &AppState,
    (link, id): (&LinkHash, &Id),
    window: Window,
    rule: RulePlan,
    proof: Proof,
) -> Result<Recorded, RequestError> {
    let ends = rule.scopes.iter().find_map(|scope| scope.expires_at);
    let ends = ends.map(end).transpose()?;
    let requests = &state.requests;
    let saved = requests.approve_permission(link, id, rule, proof).await?;
    tracing::info!(request = %id, rule = %saved, "permission approved");
    Ok(Recorded {
        message: format!("Approved for {window}."),
        gave: Gave::Rule { id: saved, ends },
    })
}
