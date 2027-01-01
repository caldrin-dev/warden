//! What a call of a launch is, whichever provider it goes to.

use http::StatusCode;
use warden_broker_proto::operation::{Digest, Provider, Request};
use warden_broker_proto::{AgentName, TargetName};

use super::{AppState, Failure, Launch, denied, unavailable};
use crate::operation::permission::Permission;
use crate::operation::tailscale::Needs;
use crate::operation::{Guard, Reply, Sent, nomad, tailscale};
use crate::policy::TailscaleTarget;
use crate::requests::Place;

mod aws;
pub(super) use aws::proposed_at as aws_proposed_at;

/// What the owner is told when warden does not know what it can give a call.
const NO_CEILING: &str =
    "Warden could not read what it may do in Tailscale. This call may be refused.";

/// The owner reviews this alongside the exact request.
pub(super) struct Policy {
    pub(super) provider: Provider,
    /// The job that a registration or a plan of Nomad's names.
    pub(super) job: Option<String>,
    pub(super) authority: Digest,
    pub(super) output: Digest,
    pub(super) effects: String,
    pub(super) disclosure: String,
    pub(super) permission: Permission,
    /// The destination of the tailnet that this was told for, which can have changed since.
    told_for: Option<String>,
}

impl From<nomad::Classification> for Policy {
    fn from(found: nomad::Classification) -> Self {
        Self {
            provider: found.provider,
            job: found.job,
            authority: found.authority,
            output: found.output,
            effects: found.effects,
            disclosure: found.disclosure,
            permission: found.permission,
            told_for: None,
        }
    }
}

impl Policy {
    pub(super) async fn cloudflare(
        state: &AppState,
        name: &TargetName,
        request: Request<'_>,
    ) -> Result<Self, Failure> {
        let target = state
            .backend
            .cloudflare(name)
            .await
            .map_err(|_| unavailable())?;
        Self::bound_cloudflare(request, target.binding)
    }

    fn bound_cloudflare(
        request: Request<'_>,
        binding: crate::policy::cloudflare::Binding,
    ) -> Result<Self, Failure> {
        let c = crate::operation::cloudflare::classify(request, &binding)
            .map_err(|e| refused(e.to_owned()))?;
        Ok(Self {
            provider: c.provider,
            job: None,
            authority: c.authority,
            output: c.output,
            effects: c.effects,
            disclosure: c.disclosure,
            permission: c.permission,
            told_for: Some(binding.destination),
        })
    }

    /// What `request` is, as Nomad's or as one to `tailnet`.
    ///
    /// # Errors
    /// A call that warden does not send.
    pub(super) fn of(
        request: Request<'_>,
        tailnet: Option<&TailscaleTarget>,
    ) -> Result<Self, Failure> {
        if !tailscale::is_call(request) {
            let found = nomad::classify(request).map_err(|_| denied())?;
            return Ok(found.into());
        }
        let target = tailnet.ok_or_else(unavailable)?;
        let found = tailscale::classify_for(request, target).map_err(|e| refused(e.to_string()))?;
        Ok(Self::to_tailnet(found, target))
    }

    fn to_tailnet(found: tailscale::Classification, target: &TailscaleTarget) -> Self {
        Self {
            provider: found.provider,
            job: None,
            authority: found.authority,
            output: found.output,
            effects: found.effects,
            disclosure: found.disclosure.to_owned(),
            permission: found.permission,
            told_for: Some(target.destination.clone()),
        }
    }

    /// What `request` of `launch` is, before the owner is asked. Reads the backend only if
    /// warden knows nothing of the tailnet yet or would refuse the call for what it knows, which
    /// the owner can have corrected since. It then takes a place among the requests of the agent
    /// first: one past its limits makes the broker read nothing.
    ///
    /// # Errors
    /// A call that warden does not send, or that needs more than it can give; the limits of the
    /// agent; failures to read the target.
    pub(super) async fn proposed(
        state: &AppState,
        launch: &Launch,
        request: Request<'_>,
    ) -> Result<(Self, Option<Place>), Failure> {
        // Before the other providers read what the call is: it is none of theirs.
        if launch.origin == warden_broker_proto::aws::ORIGIN {
            return Self::proposed_to_aws(state, launch, request).await;
        }
        if launch.origin == crate::policy::cloudflare::ORIGIN {
            // Classify using the public, pinned fields. Admission charges the
            // matching rule or reserves an ordinary place before destination()
            // reads the issuer. still() rejects a changed binding.
            let binding = state
                .backend
                .cloudflare_binding(&launch.target)
                .map_err(|_| unavailable())?;
            return Ok((Self::bound_cloudflare(request, binding)?, None));
        }
        if !tailscale::is_call(request) {
            let policy = Self::of(request, None)?;
            nomad::address(request, &launch.origin).map_err(|e| refused(e.to_string()))?;
            return Ok((policy, None));
        }
        if let Some(known) = state.ceilings.target(&launch.target)
            && let Ok(policy) = Self::within(state, &launch.target, request, &known)
        {
            return Ok((policy, None));
        }
        let place = state.requests.take_place(&launch.agent).await?;
        let target = tailnet(state, &launch.target, &launch.origin).await?;
        let policy = Self::within(state, &launch.target, request, &target)?;
        Ok((policy, Some(place)))
    }

    /// The same for the target as it is `now`, which was just read. The rule or the place that
    /// let the call in holds only if it still needs the same permission.
    ///
    /// # Errors
    /// Also a permission that is another one now: the next try finds it.
    pub(super) fn still(
        self,
        state: &AppState,
        launch: &Launch,
        request: Request<'_>,
        now: &Digest,
    ) -> Result<Self, Failure> {
        if self
            .told_for
            .as_ref()
            .is_none_or(|told| told == now.as_str())
        {
            return Ok(self);
        }
        if matches!(self.provider, Provider::Cloudflare { .. }) {
            return Err(unavailable());
        }
        let policy = if matches!(self.provider, Provider::Aws { .. }) {
            let target = state.requests.known_aws_target(&launch.target);
            Self::aws(request, &target.ok_or_else(unavailable)?)?
        } else {
            let target = state.ceilings.target(&launch.target);
            Self::within(
                state,
                &launch.target,
                request,
                &target.ok_or_else(unavailable)?,
            )?
        };
        let is_same = policy.permission == self.permission && policy.provider == self.provider;
        if !is_same || policy.told_for.as_deref() != Some(now.as_str()) {
            return Err(unavailable());
        }
        Ok(policy)
    }

    /// What `request` to the tailnet `target`, named `name`, is, if warden can give it what it
    /// needs.
    fn within(
        state: &AppState,
        name: &TargetName,
        request: Request<'_>,
        target: &TailscaleTarget,
    ) -> Result<Self, Failure> {
        let found = tailscale::classify_for(request, target).map_err(|e| refused(e.to_string()))?;
        if found.needs == Needs::Nothing {
            return Ok(Self::to_tailnet(found, target));
        }
        let ceiling = state.ceilings.get(name, &target.destination);
        let given = found.needs.given(ceiling.as_ref());
        let mut policy = Self::to_tailnet(found, target);
        let Some(ceiling) = ceiling else {
            if !policy.effects.is_empty() {
                policy.effects.push(' ');
            }
            policy.effects.push_str(NO_CEILING);
            return Ok(policy);
        };
        let (scopes, tags) = given.ok_or_else(unavailable)?;
        if let Err(missing) = ceiling.allows(&scopes, &tags) {
            let kind = if tags.contains(&missing) {
                "tags"
            } else {
                "scopes"
            };
            return Err(refused(format!(
                "Tailscale target {name} may not be given {missing}: it is not in the parent \
                 identity's {kind}."
            )));
        }
        Ok(policy)
    }
}

fn refused(why: String) -> Failure {
    Failure::Client(StatusCode::FORBIDDEN, why)
}

/// The tailnet `name` as it is now, which is kept for the next calls to it.
///
/// # Errors
/// It cannot be read, or is not at `origin`, where the launch goes.
async fn tailnet(
    state: &AppState,
    name: &TargetName,
    origin: &str,
) -> Result<TailscaleTarget, Failure> {
    let target = state.backend.tailscale(name).await;
    let target = target.map_err(|_| unavailable())?;
    if target.origin.origin().ascii_serialization() != origin {
        return Err(denied());
    }
    state.ceilings.keep_target(name, target.clone());
    Ok(target)
}

/// The name of the tailnet that a launch to the target `name` at `origin` goes to, or `None` if
/// it goes to a Nomad cluster. Only the first launch to a tailnet reads the backend: its name
/// sets the tool up, and what a call is does not depend on it. That takes a place among the
/// requests of `agent` first, as one that registers again and again would have a tailnet that
/// cannot be read tried each time.
///
/// # Errors
/// The limits of the agent, or a tailnet that cannot be read.
pub(in crate::api::launch) async fn tailnet_name(
    state: &AppState,
    agent: &AgentName,
    name: &TargetName,
    origin: &str,
) -> Result<Option<String>, Failure> {
    if !state.backend.is_tailscale(origin) {
        return Ok(None);
    }
    if let Some(known) = state.ceilings.target(name) {
        return Ok(Some(known.tailnet));
    }
    let place = state.requests.take_place(agent).await?;
    let read = tailnet(state, name, origin).await.map_err(|_| {
        let why = format!(
            "the Tailscale target {name} cannot be used now. `warden-server doctor` tells the \
             owner why"
        );
        Failure::Client(StatusCode::SERVICE_UNAVAILABLE, why)
    })?;
    // It is known from now on, so only a failed read counts.
    state.requests.give_place_up(agent, place).await?;
    Ok(Some(read.tailnet))
}

/// What an approval for a call of `launch` to `provider` is bound to, as it is now.
///
/// # Errors
/// The target cannot be read, or is not where the launch goes.
pub(super) async fn destination(
    state: &AppState,
    launch: &Launch,
    provider: &Provider,
) -> Result<Digest, Failure> {
    let destination = match provider {
        Provider::Aws { .. } => return aws::destination(state, launch, provider).await,
        Provider::Cloudflare { account } => {
            if launch.origin != crate::policy::cloudflare::ORIGIN {
                return Err(denied());
            }
            let target = state
                .backend
                .cloudflare(&launch.target)
                .await
                .map_err(|_| unavailable())?;
            if target.binding.account != *account {
                return Err(denied());
            }
            target.binding.destination
        }
        Provider::Nomad { .. } => {
            let management = state.backend.nomad_management(&launch.target).await;
            let management = management.map_err(|_| unavailable())?;
            if management.origin() != launch.origin {
                return Err(denied());
            }
            management.destination().to_owned()
        }
        Provider::Tailscale { .. } => {
            let target = tailnet(state, &launch.target, &launch.origin).await?;
            target.destination
        }
    };
    destination.parse().map_err(|_| denied())
}

/// Send the approved `request`.
pub(super) async fn send(
    guard: Guard<'_>,
    request: Request<'_>,
    payload: Option<reqwest::Body>,
) -> Sent<Reply> {
    match guard.scope().on_target() {
        Some((_, Provider::Nomad { .. })) => nomad::execute(guard, request).await,
        Some((_, Provider::Tailscale { .. })) => tailscale::execute(guard, request).await,
        Some((_, Provider::Cloudflare { .. })) => {
            crate::operation::cloudflare::execute(guard, request, payload).await
        }
        Some((_, Provider::Aws { .. })) => crate::operation::aws::execute(guard, request).await,
        None => Sent::Never(None),
    }
}
