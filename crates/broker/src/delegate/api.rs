//! The delegate API, `/v1/delegate/…`: for delegates only (see
//! [`super::auth::AuthedDelegate`]), on the agent API listener.

use axum::routing::{get, post};
use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{Path, Request, State},
    middleware,
};
use serde_json::{Value, json};
use std::time::Duration;

use super::{Failure, auth::AuthedDelegate, intent::Intent, requests, run};
use crate::{
    AppState,
    identity::require_usable_clock,
    load::{BodyBudget, BodyReservation},
    upstream,
};

/// The delegate routes use separate body budgets. [`crate::api::router`]
/// supplies the shared ingress checks, and `state` to the handlers.
pub fn routes(state: &AppState) -> Router<AppState> {
    // Long Git, SSH and API operations cannot reserve memory needed by
    // ordinary agent authentication or the controller's revocation path. These
    // end access, so an unusable clock does not stop them: `decide` refuses to
    // approve by one.
    let control = Router::new()
        .route("/v1/delegate/native/{nonce}/decision", post(decide))
        .route("/v1/delegate/native/close/{generation}", post(close))
        .layer(Extension(BodyBudget::new(128 * 1024)));
    let uses = Router::new()
        .route("/v1/delegate/native/{nonce}/use", post(execute))
        .layer(Extension(BodyBudget::new(32 * 1024 * 1024)));
    Router::new()
        .route("/v1/delegate/requests", get(pending))
        .route("/v1/delegate/native", post(create))
        .route("/v1/delegate/classify", post(classify))
        .route("/v1/delegate/permissions/preview", post(preview))
        .route("/v1/delegate/github/permissions", post(permissions))
        .route("/v1/delegate/native/{nonce}", get(status))
        .layer(Extension(BodyBudget::new(8 * 1024 * 1024)))
        .merge(uses)
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_usable_clock,
        ))
        .merge(control)
}

/// The body of `request`, of at most `limit` bytes that `budget` has room for, within 15 seconds.
/// The room is held until the reservation is dropped.
async fn body(
    budget: &BodyBudget,
    request: Request,
    limit: usize,
) -> Result<(Bytes, BodyReservation), Failure> {
    let permit = budget.try_reserve(limit).ok_or(Failure::Busy)?;
    Ok((read_body(request, limit).await?, permit))
}

/// The body of `request`, of at most `limit` bytes, within 15 seconds. The caller has room for it.
pub(crate) async fn read_body(request: Request, limit: usize) -> Result<Bytes, Failure> {
    tokio::time::timeout(
        Duration::from_secs(15),
        axum::body::to_bytes(request.into_body(), limit),
    )
    .await
    .map_err(|_| Failure::Invalid)?
    .map_err(|_| Failure::Invalid)
}

/// Only typed controller envelopes are visible. No ordinary agent requests
/// can be approved through these endpoints.
async fn pending(
    AuthedDelegate(name): AuthedDelegate,
    State(s): State<AppState>,
) -> Result<Json<Value>, Failure> {
    Ok(Json(json!({"requests":requests::pending(&s,&name).await?})))
}

async fn preview(
    AuthedDelegate(name): AuthedDelegate,
    State(s): State<AppState>,
    Extension(b): Extension<BodyBudget>,
    request: Request,
) -> Result<Json<Value>, Failure> {
    let (data, _permit) = body(&b, request, 16384).await?;
    Ok(Json(super::limit::preview(&s, &name, &data).await?))
}

async fn permissions(
    AuthedDelegate(name): AuthedDelegate,
    State(s): State<AppState>,
    Extension(b): Extension<BodyBudget>,
    request: Request,
) -> Result<Json<Value>, Failure> {
    let (data, _permit) = body(&b, request, 1024).await?;
    Ok(Json(super::catalogue::discover(&s, &name, &data).await?))
}

async fn classify(
    AuthedDelegate(_): AuthedDelegate,
    Extension(b): Extension<BodyBudget>,
    request: Request,
) -> Result<Json<Value>, Failure> {
    let (data, _permit) = body(&b, request, 2 * 1024 * 1024).await?;
    let call = upstream::github::parse(&data)?;
    Ok(Json(
        json!({"repository":call.repository(),"action":call.action(),"digest":requests::digest(&data)}),
    ))
}

async fn create(
    AuthedDelegate(name): AuthedDelegate,
    State(s): State<AppState>,
    Extension(b): Extension<BodyBudget>,
    request: Request,
) -> Result<Json<requests::Entry>, Failure> {
    let (data, _permit) = body(&b, request, 16384).await?;
    let intent = Intent::parse(&data).ok_or(Failure::Invalid)?;
    match requests::create(&s, &name, &intent).await {
        Ok(entry) => Ok(Json(entry)),
        Err(e) => {
            s.requests
                .native_refusal(&name, intent.event(&name, "request_refused"))
                .await;
            Err(e)
        }
    }
}

async fn status(
    AuthedDelegate(name): AuthedDelegate,
    State(s): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<requests::Entry>, Failure> {
    Ok(Json(requests::get(&s, &name, &id).await?))
}

async fn decide(
    AuthedDelegate(name): AuthedDelegate,
    State(s): State<AppState>,
    Extension(b): Extension<BodyBudget>,
    Path(id): Path<String>,
    request: Request,
) -> Result<Json<requests::Entry>, Failure> {
    let (data, _permit) = body(&b, request, 1024).await?;
    let choice = serde_json::from_slice(&data).map_err(|_| Failure::Invalid)?;
    Ok(Json(requests::decide(&s, &name, &id, choice).await?))
}

async fn close(
    AuthedDelegate(name): AuthedDelegate,
    State(s): State<AppState>,
    Path(generation): Path<String>,
) -> Result<Json<Value>, Failure> {
    requests::close(&s, &name, &generation).await?;
    Ok(Json(json!({"closed":generation})))
}

async fn execute(
    AuthedDelegate(name): AuthedDelegate,
    State(s): State<AppState>,
    Extension(b): Extension<BodyBudget>,
    Path(id): Path<String>,
    request: Request,
) -> Result<axum::response::Response, Failure> {
    use axum::response::IntoResponse as _;
    let e = requests::get(&s, &name, &id).await?;
    let claims = [
        ("x-controller-session", &e.intent.session),
        ("x-controller-generation", &e.intent.generation),
        ("x-operation", &e.fingerprint),
    ];
    for (header, expected) in claims {
        let mut values = request.headers().get_all(header).iter();
        if values
            .next()
            .is_none_or(|v| v.as_bytes() != expected.as_bytes())
            || values.next().is_some()
        {
            s.requests
                .native_refusal(&name, e.intent.event(&name, "mismatched_use"))
                .await;
            return Err(Failure::Denied);
        }
    }
    let (data, permit) = body(&b, request, e.intent.action.profile().body_limit).await?;
    let (response, outcome) =
        match tokio::time::timeout_at(e.deadline, run::run(&s, &name, &e, data))
            .await
            .unwrap_or(Err(Failure::Expired))
            .and_then(|response| {
                let outcome = e.intent.action.profile().outcome.label(&response)?;
                Ok((response, outcome))
            }) {
            Ok(result) => result,
            Err(error) => {
                s.requests
                    .native_refusal(&name, e.intent.event(&name, "use_refused_or_failed"))
                    .await;
                return Err(error);
            }
        };
    s.audit.append(e.intent.event(&name, &outcome)).await?;
    if !matches!(
        tokio::time::timeout_at(e.deadline, requests::live(&s, &name, &e)).await,
        Ok(Ok(()))
    ) || tokio::time::Instant::now() >= e.deadline
    {
        s.audit
            .append_late(e.intent.event(&name, "response_withheld"))
            .await;
        return Err(Failure::Expired);
    }
    Ok(match response {
        run::Reply::Data(v) => Json(v).into_response(),
        run::Reply::Git(stream) => stream.relay(s, name, e, permit),
    })
}
