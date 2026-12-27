//! Approving a permission that an agent asked for ahead of any call: it saves a rule, which
//! ends after the time that the owner chose or, from the review of a rule, when they say.

use warden_broker_proto::Window;

use super::automatic::rule_from_request;
use super::grant::validity;
use crate::AppState;
use crate::requests::automatic::RulePlan;
use crate::requests::{Destination, PendingView, RequestError};

/// The rule that approving `view` for `window` from now saves, or `None` if it does not ask for
/// a permission.
///
/// # Errors
/// [`RequestError::Rejected`] if the rule cannot be saved; storage failures.
pub(super) async fn plan(
    state: &AppState,
    view: &PendingView,
    window: Window,
) -> Result<Option<RulePlan>, RequestError> {
    if !matches!(view.destination, Destination::Permission(_)) {
        return Ok(None);
    }
    let (_, end) =
        validity(window, state.clock.now()).map_err(|(what, _)| RequestError::Internal(what))?;
    let input = rule_from_request(view, Window::M15, Some(end));
    let plan = state.requests.prepare_rule(&input, Some(view)).await?;
    Ok(Some(plan))
}
