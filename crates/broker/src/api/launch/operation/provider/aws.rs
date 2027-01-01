//! What a call of a launch to AWS is, and what an approval of it is bound to.

use warden_broker_proto::TargetName;
use warden_broker_proto::aws::ORIGIN;
use warden_broker_proto::operation::{Digest, Provider, Request};

use super::super::Shown;
use super::{AppState, Failure, Launch, Policy, denied, refused, unavailable};
use crate::operation::aws;
use crate::policy::{AwsTarget, PolicyError};
use crate::requests::{Place, RequestError};

impl Policy {
    /// What `request` is at `target`.
    ///
    /// # Errors
    /// A call that warden does not send.
    pub(in crate::api::launch::operation) fn aws(
        request: Request<'_>,
        target: &AwsTarget,
    ) -> Result<Self, Failure> {
        let found = aws::classify(request, target).map_err(refused)?;
        Ok(Self {
            provider: found.provider,
            job: None,
            authority: found.authority,
            output: found.output,
            effects: found.effects,
            disclosure: found.disclosure.to_owned(),
            permission: found.permission,
            told_for: Some(target.destination.clone()),
        })
    }

    /// What the owner is shown of `request`, which this is of: what is sent. The digest of a call to
    /// AWS also has the headers that only its launcher and warden read.
    pub(in crate::api::launch::operation) fn shown(&self, request: Request<'_>) -> Shown {
        let action = &self.permission.action;
        if !matches!(self.provider, Provider::Aws { .. }) {
            return Shown::of(request, action);
        }
        let headers: Vec<_> = aws::sent_headers(request).collect();
        let sent = Request {
            headers: &headers,
            ..request
        };
        Shown::of(sent, action)
    }

    /// [`Self::proposed`] for a launch to AWS. Reads the backend as that does for a tailnet: only if
    /// warden knows nothing of the target yet or would refuse the call for what it knows, and with
    /// a place among the requests of the agent.
    pub(super) async fn proposed_to_aws(
        state: &AppState,
        launch: &Launch,
        request: Request<'_>,
    ) -> Result<(Self, Option<Place>), Failure> {
        aws::check(request).map_err(refused)?;
        if let Some(known) = state.requests.known_aws_target(&launch.target)
            && let Ok(policy) = Self::aws(request, &known)
        {
            return Ok((policy, None));
        }
        let place = state.requests.take_place(&launch.agent).await?;
        let target = read(state, &launch.target).await?;
        Ok((Self::aws(request, &target)?, Some(place)))
    }
}

/// The target `name` as it is now. If it changed, the rules for what it was are in review first.
///
/// # Errors
/// It is no AWS target, or it or those rules cannot be read.
async fn read(state: &AppState, name: &TargetName) -> Result<AwsTarget, Failure> {
    let read = state.requests.aws_target_for_call(name).await;
    read.map_err(|e| match e {
        RequestError::UnknownTarget(_) => denied(),
        _ => unavailable(),
    })
}

/// What an approval for a call of `launch` as the role of `provider` is bound to, for one that is
/// being proposed: the rules for what the target was before are in review from then on.
///
/// # Errors
/// The target cannot be read, or is another role by now: the next try finds that.
pub(in crate::api::launch::operation) async fn proposed_at(
    state: &AppState,
    launch: &Launch,
    provider: &Provider,
) -> Result<Digest, Failure> {
    let target = read(state, &launch.target).await?;
    of(&target, launch, provider).map_err(|_| unavailable())
}

/// What an approval for a call of `launch` as the role of `provider` is bound to, as it is now.
///
/// # Errors
/// The target cannot be read, or is not the role that the call is for.
pub(super) async fn destination(
    state: &AppState,
    launch: &Launch,
    provider: &Provider,
) -> Result<Digest, Failure> {
    let target = state.backend.aws_target(&launch.target).await;
    let target = target.map_err(|e| match e {
        PolicyError::NotFound(_) => denied(),
        _ => unavailable(),
    })?;
    of(&target, launch, provider)
}

/// The region is part of the authority of the call, which the adapter checks.
fn of(target: &AwsTarget, launch: &Launch, provider: &Provider) -> Result<Digest, Failure> {
    let is_role = matches!(provider, Provider::Aws { account, role, .. }
        if account == target.role.account() && role == target.role.name());
    if launch.origin != ORIGIN || !is_role {
        return Err(denied());
    }
    target.destination.parse().map_err(|_| denied())
}
