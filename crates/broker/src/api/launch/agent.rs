//! Who calls by the launch of an agent. From launch protocol 3 on, that is whoever shows the
//! credential that the launch got when it was registered, as for [the launches of trusted
//! apps](super::auth). Before, the agent authenticates every call. A launch is called in one of the
//! two ways, for good. Only its end takes the agent's authentication in both. A credential that a
//! trusted device registered is taken from that device only, but for what ends something.
//!
//! Whose launch a credential is of says only its stored row. [`by_credential`] reads that before
//! any handler, so one of an agent reaches the handlers of agents alone.

use axum::Json;
use axum::extract::{FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse as _, Response};
use sqlx::Row as _;
use warden_broker_proto::launch::{Close, Renewed};
use warden_broker_proto::operation::Principal;
use warden_broker_proto::{AgentName, Id};

use super::app::{as_it_is, extend};
use super::operation::{Launch, current, current_at};
use super::{Failure, Identity, Launcher, auth, denied, failed, lease_end, unavailable};
use crate::AppState;
use crate::agents::DEVICE_IDENTITY_PREFIX;
use crate::api::coded::Nothing;
use crate::identity::RuleIdentity;
use crate::operation::{Error, Ledger, is_closed, principal};
use crate::requests::launches::Ending;
use crate::requests::{RequestError, begin_recorded, commit_recorded, parse};
use crate::signed::{SignedRoute, has_signing_headers};

/// Request extension: the launch of an agent whose credential came with the request, also if it is
/// over. Only for its end, and for what became of its calls and their end. Only [`by_credential`]
/// makes one.
#[derive(Clone)]
pub(super) struct HeldLaunch {
    agent: AgentName,
    /// The key or device that registered it.
    fingerprint: String,
    generation: Id,
    was_closed: bool,
    end_before: i64,
}

/// Request extension: as [`HeldLaunch`], and it was live, with its policy and its agent's key,
/// when the request came.
#[derive(Clone)]
pub(super) struct LiveLaunch(HeldLaunch);

/// What a route needs of a launch before it takes its credential.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Needs {
    /// Authenticate as live but let the streaming route read its own bounded body.
    Upload,
    /// That it is live. Its handler gets a [`LiveLaunch`], and any other a [`HeldLaunch`].
    Live,
    /// That its agent is enrolled as it was at the registration.
    Known,
    Nothing,
}

/// The state of [`by_credential`] on one route.
#[derive(Clone)]
pub(super) struct ByCredential {
    route: SignedRoute,
    needs: Needs,
}

impl ByCredential {
    pub(super) const fn upload(route: SignedRoute) -> Self {
        Self {
            route,
            needs: Needs::Upload,
        }
    }

    /// For a route that `route` verifies the signed requests of, and that gives something.
    pub(super) const fn live(route: SignedRoute) -> Self {
        let needs = Needs::Live;
        Self { route, needs }
    }

    /// For the route that only tells what became of a call. That stays true once the launch is over.
    pub(super) const fn known(route: SignedRoute) -> Self {
        let needs = Needs::Known;
        Self { route, needs }
    }

    /// For a route that only ends the launch or a call of it. So it takes the credential of any, from
    /// anywhere, at any time.
    pub(super) const fn ending(route: SignedRoute) -> Self {
        let needs = Needs::Nothing;
        Self { route, needs }
    }
}

/// What the row of a credential says.
enum Shown {
    /// It is of a launch of a trusted app, whose handlers check it.
    Apps,
    Agents(Found),
}

struct Found {
    launch: HeldLaunch,
    is_lapsed: bool,
    has_begun: bool,
}

/// Middleware: a request with the credential of an agent's launch goes on with that launch, and
/// with its body read within the bounds of signed ones. Any other goes on as it is, to be
/// authenticated by the handler, but one whose credential is of no launch ends here.
///
/// Must sit inside [`crate::signed::verify`] on the same [`SignedRoute`].
pub(super) async fn by_credential(
    State(by): State<ByCredential>,
    req: Request,
    next: Next,
) -> Response {
    // A request with a signature is of who signed it, or of nobody.
    if !super::shows_launch(&req) || has_signing_headers(req.headers()) {
        if by.needs == Needs::Upload {
            return auth::unauthorized().into_response();
        }
        return next.run(req).await;
    }
    match held(&by, req).await {
        Ok(req) => next.run(req).await,
        Err(refusal) => refusal,
    }
}

async fn held(by: &ByCredential, req: Request) -> Result<Request, Response> {
    let state = by.route.state();
    let hash = auth::credential_hash(req.uri(), req.headers());
    let shown = match hash {
        Some(hash) => find(state, &hash).await?,
        None => None,
    };
    let found = match shown {
        Some(Shown::Agents(found)) => found,
        _ if by.needs == Needs::Upload => return Err(auth::unauthorized().into_response()),
        Some(Shown::Apps) => return Ok(req),
        // The handlers for apps say first that the clock is unusable.
        None if state.clock.usable_now().is_none() => return Ok(req),
        None => {
            tracing::warn!("a call was refused: it shows no credential of a launch");
            return Err(auth::unauthorized().into_response());
        }
    };
    // The registration needed the device too, so the credential is worth nothing elsewhere, or once the
    // tailnet policy takes the capability away.
    if by.needs != Needs::Nothing && !found.launch.comes_from_its_device(state, req.headers()) {
        tracing::warn!(agent = %found.launch.agent, "the credential of a device's launch was refused: the call is not of that device");
        return Err(denied().into_response());
    }
    let checked = match by.needs {
        Needs::Live | Needs::Upload => check(state, &found).await,
        Needs::Known => check_agent(state, &found.launch).await,
        Needs::Nothing => Ok(()),
    };
    checked.map_err(Failure::into_response)?;
    // Only now, so that nobody without a launch has a body read.
    let mut req = if by.needs == Needs::Upload {
        req
    } else {
        by.route.read_for(&found.launch.agent, req).await?
    };
    if matches!(by.needs, Needs::Live | Needs::Upload) {
        req.extensions_mut().insert(LiveLaunch(found.launch));
    } else {
        req.extensions_mut().insert(found.launch);
    }
    Ok(req)
}

impl HeldLaunch {
    /// Whether a request with `headers` comes from the device that registered it, if a device did.
    fn comes_from_its_device(&self, state: &AppState, headers: &HeaderMap) -> bool {
        !self.fingerprint.starts_with(DEVICE_IDENTITY_PREFIX)
            || state.identity.device(headers).as_ref() == Some(&self.agent)
    }
}

/// The launch whose credential has the hash `hash`. If that cannot be read, nobody knows whose it is,
/// so the refusal has the code that an app is told.
async fn find(state: &AppState, hash: &str) -> Result<Option<Shown>, Response> {
    let row = sqlx::query(concat!(
        "SELECT l.launcher_app IS NOT NULL AS is_apps, l.agent, l.key_fingerprint, l.generation,
             l.confirmed_before, l.confirmed_before <= $2 AS is_lapsed, l.started <= $2 AS has_begun, ",
        is_closed!("l"),
        " AS was_closed FROM proxy_launches l WHERE l.credential_hash = $1"
    ))
    .bind(hash)
    .bind(state.clock.now())
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| auth::unavailable(e).into_response())?;
    let Some(row) = row else { return Ok(None) };
    let read = || -> Result<Shown, RequestError> {
        if row.try_get("is_apps")? {
            return Ok(Shown::Apps);
        }
        Ok(Shown::Agents(Found {
            launch: HeldLaunch {
                agent: parse(&row, "agent")?,
                fingerprint: row.try_get("key_fingerprint")?,
                generation: parse(&row, "generation")?,
                was_closed: row.try_get("was_closed")?,
                end_before: row.try_get("confirmed_before")?,
            },
            is_lapsed: row.try_get("is_lapsed")?,
            has_begun: row.try_get("has_begun")?,
        }))
    };
    read().map(Some).map_err(|e| {
        tracing::error!(error = %e, "the record of a launch is damaged");
        denied().into_response()
    })
}

/// Refuse a launch that is over, or whose policy or agent's key is not the one it was registered
/// with.
async fn check(state: &AppState, found: &Found) -> Result<(), Failure> {
    let launch = &found.launch;
    state.clock.usable_now().ok_or_else(unavailable)?;
    if launch.was_closed {
        return Err(denied());
    }
    if found.is_lapsed {
        return Err(lapsed(state, launch).await);
    }
    // The clock was set back since, so it does not say whether the lease goes on.
    if !found.has_begun {
        return Err(unavailable());
    }
    let who = (&launch.agent, launch.fingerprint.as_str());
    current(state, who.0, who.1, &launch.generation)
        .await
        .map(|_| ())
}

/// Refuse `launch` if its agent was revoked or has another key, which could not ask by a signature
/// either, or if nothing says the time. The launch may be over, and its policy withdrawn.
async fn check_agent(state: &AppState, launch: &HeldLaunch) -> Result<(), Failure> {
    state.clock.usable_now().ok_or_else(unavailable)?;
    let is_enrolled: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM agent_identities
             WHERE name = $1 AND key_fingerprint = $2 AND revoked_at IS NULL)",
    )
    .bind(launch.agent.as_str())
    .bind(&launch.fingerprint)
    .fetch_one(&state.pool)
    .await
    .map_err(|_| unavailable())?;
    is_enrolled.then_some(()).ok_or_else(denied)
}

/// The refusal of `launch`, whose lease was over. That ends it for good, so that no clock that is
/// set back makes it live again. It may have been renewed since.
async fn lapsed(state: &AppState, launch: &HeldLaunch) -> Failure {
    let who = Principal::Agent(launch.agent.clone());
    let ended = state
        .requests
        .end_launch(&who, &launch.generation, Ending::Lapsed);
    match ended.await {
        Ok(true) => denied(),
        Ok(false) => unavailable(),
        Err(e) => {
            tracing::error!(error = %e, "a launch whose lease is over could not be ended");
            unavailable()
        }
    }
}

/// Whether the credential of an agent's launch came with `req`.
pub(super) fn is_by_agents_launch(req: &Request) -> bool {
    req.extensions().get::<HeldLaunch>().is_some() || req.extensions().get::<LiveLaunch>().is_some()
}

/// Extractor: who makes a call of an agent's launch. Either the launch itself, by its credential, or
/// the agent, by its signature or device.
pub(in crate::api) struct Caller {
    identity: Identity,
    /// The one launch that the credential is of.
    held: Option<Id>,
}

impl Caller {
    /// Whoever showed the credential of `launch`.
    fn of(launch: HeldLaunch) -> Self {
        Self {
            identity: Identity {
                name: launch.agent,
                binding: RuleIdentity(launch.fingerprint),
            },
            held: Some(launch.generation),
        }
    }

    pub(super) fn agent(&self) -> &AgentName {
        self.identity.agent()
    }

    pub(super) fn key_fingerprint(&self) -> &str {
        self.identity.key_fingerprint()
    }

    /// Whether it may make calls of its agent's launch `generation`, which has a credential or not.
    pub(super) fn may_act(&self, generation: &Id, has_credential: bool) -> bool {
        match &self.held {
            Some(own) => own == generation,
            None => !has_credential,
        }
    }

    /// Its agent's launch `generation`, if that is live and it may make calls of it, and when the
    /// lease ends.
    pub(super) async fn live(
        &self,
        state: &AppState,
        generation: &Id,
    ) -> Result<(Launch, i64), Failure> {
        let found = current(state, self.agent(), self.key_fingerprint(), generation).await?;
        if self.may_act(generation, found.0.has_credential) {
            Ok(found)
        } else {
            Err(denied())
        }
    }

    /// Refuse it if it may make no calls of its agent's launch `generation`, live or not.
    pub(super) async fn check(&self, state: &AppState, generation: &Id) -> Result<(), Failure> {
        let has_credential = match self.held {
            Some(_) => true,
            None => has_credential(state, self.agent(), generation)
                .await?
                .unwrap_or(false),
        };
        if self.may_act(generation, has_credential) {
            Ok(())
        } else {
            Err(denied())
        }
    }
}

impl FromRequestParts<AppState> for Caller {
    type Rejection = Failure;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Failure> {
        if let Some(LiveLaunch(launch)) = parts.extensions.remove() {
            return Ok(Self::of(launch));
        }
        let Launcher(identity) = Launcher::from_request_parts(parts, state).await?;
        Ok(Self {
            identity,
            held: None,
        })
    }
}

/// Extractor: as [`Caller`], and by the credential also of a launch that is over. Only for what became
/// of the calls of that launch, and for their end.
pub(in crate::api) struct AnyCaller(pub(super) Caller);

impl FromRequestParts<AppState> for AnyCaller {
    type Rejection = Failure;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Failure> {
        match parts.extensions.remove::<HeldLaunch>() {
            Some(launch) => Ok(Self(Caller::of(launch))),
            None => Caller::from_request_parts(parts, state).await.map(Self),
        }
    }
}

/// Whether the launch `generation` of `agent` has a credential, if there is one.
pub(super) async fn has_credential(
    state: &AppState,
    agent: &AgentName,
    generation: &Id,
) -> Result<Option<bool>, Failure> {
    sqlx::query_scalar(
        "SELECT credential_hash IS NOT NULL FROM proxy_launches
         WHERE principal = $1 AND generation = $2",
    )
    .bind(principal(&Principal::Agent(agent.clone())))
    .bind(generation.as_str())
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| unavailable())
}

/// `POST /v1/launch/close`, by the credential: that launch and no other, also if its policy was
/// withdrawn or its agent revoked, as this only ends access.
pub(super) async fn close(
    State(state): State<AppState>,
    axum::Extension(launch): axum::Extension<HeldLaunch>,
    body: super::operation::Body<Close>,
) -> Result<StatusCode, Failure> {
    let Json(Close { generation }) = body.map_err(|_| denied())?;
    if generation != launch.generation {
        return Err(denied());
    }
    // Whoever holds the credential cannot make others wait for the write lock again and again.
    if !launch.was_closed {
        end(&state, launch.agent, &generation).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/launch/renew`, by the credential: the lease goes on from now. As for the launch of an
/// app, one that was renewed just now stays as it is.
pub(super) async fn renew(
    State(state): State<AppState>,
    axum::Extension(LiveLaunch(launch)): axum::Extension<LiveLaunch>,
    body: super::operation::Body<Nothing>,
) -> Result<Json<Renewed>, Failure> {
    let Json(Nothing {}) = body.map_err(|_| denied())?;
    let now = state.clock.usable_now().ok_or_else(unavailable)?;
    if let Some(answer) = as_it_is(launch.end_before, now) {
        return Ok(answer);
    }
    let mut tx = begin_recorded(&state.audit, &state.pool, &[])
        .await
        .map_err(|_| unavailable())?;
    // Only with the write lock held: all of it may have ended while this waited.
    let now = state.clock.usable_now().ok_or_else(unavailable)?;
    let who = (&launch.agent, launch.fingerprint.as_str());
    let end_before = match current_at(&mut tx, who, &launch.generation, now).await {
        Ok((_, end_before)) => end_before,
        Err(refusal) => {
            // The end of a lease needs the lock.
            drop(tx);
            return Err(if launch.end_before <= now {
                lapsed(&state, &launch).await
            } else {
                refusal
            });
        }
    };
    // Another call may have renewed it meanwhile.
    if let Some(answer) = as_it_is(end_before, now) {
        return Ok(answer);
    }
    let end_before = lease_end(now).ok_or_else(unavailable)?;
    let who = Principal::Agent(launch.agent);
    let change = extend(&mut tx, who, launch.generation, end_before)
        .await
        .map_err(|_| unavailable())?;
    commit_recorded(&state.audit, tx, vec![change])
        .await
        .map_err(|e| {
            let look = "Renew it again: that changes only the end of the lease";
            failed(&Error::from(RequestError::from(e)), unavailable(), look)
        })?;
    Ok(Json(Renewed { end_before }))
}

/// Close the launch `generation` of `agent` for good.
pub(super) async fn end(
    state: &AppState,
    agent: AgentName,
    generation: &Id,
) -> Result<(), Failure> {
    let who = Principal::Agent(agent);
    let closed = Ledger::new(state).close(&who, generation).await;
    closed.map_err(|e| {
        let look = "Close it again to see: a closed launch stays closed";
        failed(&e, unavailable(), look)
    })
}
