//! The rules that the owner can save on an approver device with the approval of a call: fewer than on
//! the approval page. A device never saves one for all sessions, and never enables one again that was
//! stopped. It saves none that has a call in common with a stopped rule.

use warden_broker_proto::Access;
use warden_broker_proto::approver::DecisionScope;

use super::call::key_of_app;
use super::{
    CallScope, Eligibility, ReachKind, RulePlan, RuleScope, RuleTarget, StoppedRules, offered,
};
use crate::requests::{Destination, PendingView, RequestError, Requests};

/// What each scope of a decision about one request saves beside its approval, as the broker makes it
/// from its own state. A decision for the request only, which is always possible, saves nothing and is
/// not in here.
#[derive(Debug, Default)]
pub(crate) struct OnOffer(Vec<(DecisionScope, RulePlan)>);

impl OnOffer {
    /// The scopes, the narrowest first.
    pub(crate) fn plans(&self) -> impl Iterator<Item = (DecisionScope, &RulePlan)> {
        self.0.iter().map(|(scope, plan)| (*scope, plan))
    }

    /// The plan of `scope`, if it is one of these.
    pub(crate) fn into_plan(self, scope: DecisionScope) -> Option<RulePlan> {
        let mut plans = self.0.into_iter();
        plans
            .find(|(offered, _)| *offered == scope)
            .map(|(_, plan)| plan)
    }

    /// These `plans`, for the tests of what is shown of them.
    #[cfg(test)]
    pub(crate) const fn of(plans: Vec<(DecisionScope, RulePlan)>) -> Self {
        Self(plans)
    }
}

impl ReachKind {
    /// The scope of a decision that saves a rule with this reach. Only the approval page saves one
    /// for all sessions.
    pub(crate) const fn on_a_device(self) -> Option<DecisionScope> {
        match self {
            Self::Session => Some(DecisionScope::Session),
            Self::Repository => Some(DecisionScope::Repository),
            Self::Project => Some(DecisionScope::Project),
            Self::AllSessions => None,
        }
    }
}

/// The reach of a rule for the calls of a trusted app, whose scope is `stored`.
///
/// # Errors
/// [`RequestError::Corrupt`] if it is none, and [`RequestError::Encoding`].
pub(crate) fn reach_of(stored: &str) -> Result<ReachKind, RequestError> {
    match RuleScope::decode(stored)?.target {
        RuleTarget::Call(scope) => Ok(scope.reach.kind()),
        _ => Err(RequestError::Corrupt(
            "a call was approved with a rule that is not for calls of an app".to_owned(),
        )),
    }
}

impl Requests {
    /// What an approver device can save now with the approval of `view`: nothing unless that is a call
    /// of a trusted app which is shown whole. No rule of these has an end date.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] if the call could not be approved now; storage failures.
    pub(crate) async fn rules_on_offer(&self, view: &PendingView) -> Result<OnOffer, RequestError> {
        let (Access::Call(access), Destination::Call(held)) =
            (&view.request.access, &view.destination)
        else {
            return Ok(OnOffer::default());
        };
        // The device signs in place of a passkey, so it does not matter whether there is one.
        if Eligibility::of(view, true) != Eligibility::Offered {
            return Ok(OnOffer::default());
        }
        let now = self.clock.now();
        // The one that the owner approves the call for. The transaction that saves the rule refuses
        // both if the call goes elsewhere by then.
        let destination = &held.op.scope().destination;
        let (enrolment, newest) = self
            .enrolled_for((&held.op, access), destination, now)
            .await?;
        let mut conn = self.pool.acquire().await?;
        let stopped = StoppedRules::of(&mut conn, &access.app).await?;
        let key = key_of_app(&mut conn, &access.app).await?;
        let mut plans = Vec::new();
        for (reach, scope) in offered(access)
            .iter()
            .filter_map(|reach| reach.on_a_device().map(|scope| (*reach, scope)))
        {
            let enrolled = (&enrolment, newest);
            let Some(covered) = CallScope::of(access, reach, enrolled, destination.clone()) else {
                continue;
            };
            let of = (view.agent.clone(), key.clone());
            match RulePlan::for_app(&mut conn, covered, of, None, now).await {
                Ok(plan) if stopped.overlap(&plan) => {}
                Ok(plan) => plans.push((scope, plan)),
                // It has to be removed before another one can be saved in its place.
                Err(RequestError::Corrupt(_) | RequestError::Encoding(_)) => {
                    tracing::warn!(%scope, "a rule that cannot be read is in the way of this scope");
                }
                Err(e) => return Err(e),
            }
        }
        Ok(OnOffer(plans))
    }
}
