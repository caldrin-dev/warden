//! The routes under `/v1/launch`, each with its limits and with what authenticates its callers.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse as _, Response};
use axum::routing::{MethodRouter, get, post};
use axum::{Extension, Router, middleware};
use tokio::sync::Semaphore;

use super::agent::{ByCredential, by_credential};
use super::{call, close, deploy, execute, read, register, renew, stream, upload};
use crate::AppState;
use crate::api::{BODY_LIMIT, PROXY_BODY_LIMIT};
use crate::load::{AppChecks, AppLookups, LaunchWaits, OwnPlaces, WaitSlots};
use crate::signed::SignedRoute;

/// Largest accepted body of the upload of a launch, in the form of a proxied call.
const UPLOAD_LIMIT: usize = 7 * 1024 * 1024;

/// `agent` makes a route that agents call, `ending` one that only ends access or checks the clock
/// itself, and `signed` the state of the signature check, each for bodies of at most so many bytes.
pub(in crate::api) fn routes(
    agent: impl Fn(MethodRouter<AppState>, usize) -> MethodRouter<AppState>,
    ending: impl Fn(MethodRouter<AppState>, usize) -> MethodRouter<AppState>,
    signed: impl Fn(usize) -> SignedRoute,
    waits: WaitSlots,
    lookups: AppLookups,
) -> Router<AppState> {
    // A route that takes the credential of an agent's launch too, with bodies of at most `limit`
    // bytes. This sits right inside what authenticates the agent.
    let shown = |route: MethodRouter<AppState>, by: ByCredential| -> MethodRouter<AppState> {
        route.layer(middleware::from_fn_with_state(by, by_credential))
    };
    let held = |route, limit| shown(route, ByCredential::live(signed(limit)));
    // One that only agents call for their launches, and one that the launch of an app calls too.
    let agents = |route, limit| agent(held(route, limit), limit);
    let shared = |route, limit| ending(held(route, limit), limit);
    // One that only ends something, also of a launch that is over.
    let ends = |route| {
        let by = ByCredential::ending(signed(BODY_LIMIT));
        ending(shown(route, by), BODY_LIMIT)
    };
    // Apart, so that an app which reads its lists can still stop a rule.
    let (reads, stops) = (OwnPlaces::default(), OwnPlaces::default());
    // The signed-body budget still applies. Share two slots across both phases
    // to bound the decoded requests, including requests from enrolled devices.
    let slots = Arc::new(Semaphore::new(2));
    let uploads = |route: MethodRouter<AppState>| {
        let layer = middleware::from_fn_with_state(slots.clone(), upload_slot);
        agents(route.layer(layer), UPLOAD_LIMIT)
    };
    let streamed = shown(
        post(super::operation::stream_upload)
            .layer(middleware::from_fn_with_state(slots.clone(), upload_slot)),
        ByCredential::upload(signed(BODY_LIMIT)),
    );
    Router::new()
        .route(
            warden_broker_proto::cloudflare::upload::PATH,
            agent(streamed, BODY_LIMIT),
        )
        .route("/v1/launch/cloudflare/create", uploads(post(upload)))
        .route("/v1/launch/cloudflare/use", uploads(post(execute::<true>)))
        .route(
            "/v1/launch/use/{operation}",
            // As for describing a call. The room is held until the call is answered, or
            // until a command starts. The route reads its body itself, and a request of
            // git can be longer than this.
            ending(post(call::use_call), PROXY_BODY_LIMIT).layer(Extension(call::UsePlaces::new())),
        )
        .route("/v1/launch/register", agent(post(register), BODY_LIMIT))
        .route(
            "/v1/launch/rules",
            agent(get(read::rules), BODY_LIMIT).layer(Extension(reads.clone())),
        )
        .route(
            "/v1/launch/rules/{id}/pause",
            ending(post(read::pause), BODY_LIMIT).layer(Extension(stops.clone())),
        )
        .route(
            "/v1/launch/rules/{id}/remove",
            ending(post(read::remove), BODY_LIMIT).layer(Extension(stops)),
        )
        .route(
            "/v1/launch/requests",
            agent(get(read::requests), BODY_LIMIT).layer(Extension(reads)),
        )
        // The check of the credential needs a usable clock, and says so with a code.
        .route("/v1/launch/renew", shared(post(renew), BODY_LIMIT))
        .route("/v1/launch/close", ends(post(close)))
        .route(
            "/v1/launch/describe",
            // As for a renewal. The route reads its body itself, within this room.
            ending(post(call::describe), PROXY_BODY_LIMIT)
                .layer(Extension(call::described_bodies())),
        )
        .route(
            "/v1/launch/create",
            // An app's body is read within this room, once its credential is checked. The route
            // checks the clock itself, to tell an app of it with a code.
            shared(post(call::create), PROXY_BODY_LIMIT).layer(Extension(call::asked_bodies())),
        )
        .route(
            "/v1/launch/check",
            // 20 calls with the longest paths are longer than other bodies.
            agent(post(call::check), call::CREATE_LIMIT).layer(Extension(AppChecks::default())),
        )
        .route(
            "/v1/launch/deploy",
            agents(post(deploy), PROXY_BODY_LIMIT * 2),
        )
        .route("/v1/launch/status", {
            // As for asking for a call, but the launch may be over.
            let by = ByCredential::known(signed(BODY_LIMIT));
            ending(shown(post(call::status), by), BODY_LIMIT).layer(Extension(waits.clone()))
        })
        .route(
            "/v1/launch/stream/{digest}",
            agents(get(stream), BODY_LIMIT).layer(Extension(waits)),
        )
        .route("/v1/launch/cancel", ends(post(call::cancel)))
        .route("/v1/launch/abandon", ends(post(call::abandon)))
        .route(
            "/v1/launch/use",
            agents(post(execute::<false>), PROXY_BODY_LIMIT),
        )
        .layer(Extension(lookups))
        .layer(Extension(LaunchWaits::default()))
}

async fn upload_slot(
    State(slots): State<Arc<Semaphore>>,
    request: Request,
    next: middleware::Next,
) -> Response {
    let Ok(_slot) = slots.try_acquire() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    next.run(request).await
}
