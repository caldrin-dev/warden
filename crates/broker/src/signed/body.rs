//! Step 4 of [`super::verify`]: the body of a caller that is known by name, read within the bounds
//! that all of them share.

use axum::body::{Body, Bytes, HttpBody as _};
use axum::extract::{FromRequest as _, Request};
use axum::http::request::Parts;
use axum::response::Response;
use warden_broker_proto::AgentName;

use super::{Refusal, SignedRoute};
use crate::AppState;
use crate::load::{BodyReservation, BodyShare};

/// What a body takes of the budgets until it is dropped.
pub(super) struct Room {
    _share: BodyShare,
    _reservation: BodyReservation,
}

impl SignedRoute {
    pub(crate) const fn state(&self) -> &AppState {
        &self.state
    }

    /// The body of `req` by `signer`, within the limit the route's `DefaultBodyLimit` set and the
    /// time allowed for it, and only if the budget of bodies read before their
    /// signature is verified, and the signer's share of it, have room for it:
    /// as much as its length says, or the route's limit when it has none. A body also takes one of
    /// the signer's places while it is read, so that small slow ones cannot hold
    /// the listener's connections; an empty one has nothing to wait for and
    /// takes none. The body is read through a request carrying the same
    /// extensions, so the limit applies exactly as it would to the handler's
    /// extractor.
    pub(super) async fn read(
        &self,
        signer: &AgentName,
        req: Request,
    ) -> Result<(Parts, Bytes, Room), Refusal> {
        let (parts, body) = req.into_parts();
        let size = body
            .size_hint()
            .upper()
            .and_then(|upper| usize::try_from(upper).ok())
            .map_or(self.body_limit, |upper| upper.min(self.body_limit));
        let place = (size > 0)
            .then(|| {
                self.shares.try_place(signer).ok_or(Refusal::Busy(
                    "the signing key's agent has as many bodies being read as it may",
                ))
            })
            .transpose()?;
        let share = self.shares.try_reserve(signer, size).ok_or(Refusal::Busy(
            "the signing key's agent uses its whole share",
        ))?;
        let reservation = self
            .budget
            .try_reserve(size)
            .ok_or(Refusal::Busy("unverified bodies use the whole budget"))?;
        let body_timeout = self
            .state
            .limits
            .body_read_timeout
            .for_limit(self.body_limit);
        let mut body_req = Request::new(body);
        body_req.extensions_mut().clone_from(&parts.extensions);
        let bytes = tokio::time::timeout(body_timeout, Bytes::from_request(body_req, &()))
            .await
            .map_err(|_| Refusal::BodyTimeout)?
            .map_err(|rejection| Refusal::Body(rejection.status()))?;
        // Read: what follows must not keep the agent's next body out.
        drop(place);
        let room = Room {
            _share: share,
            _reservation: reservation,
        };
        Ok((parts, bytes, room))
    }

    /// `req` with its body read as that of a signed request is, for `agent`, which showed the
    /// credential of a launch instead of a signature.
    ///
    /// # Errors
    /// The answer to a body that is not taken.
    pub(crate) async fn read_for(
        &self,
        agent: &AgentName,
        req: Request,
    ) -> Result<Request, Response> {
        match self.read(agent, req).await {
            Ok((parts, bytes, _room)) => Ok(Request::from_parts(parts, Body::from(bytes))),
            Err(refusal) => Err(refusal.into_response(Some((agent, "none: a launch")))),
        }
    }
}
