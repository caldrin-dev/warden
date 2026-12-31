//! An enrolled device or signed agent must match explicit launcher policy.
//! A device authenticates the whole machine, including every local process.
//!
//! A trusted app with the role `launcher` registers and closes launches of its own on the same
//! routes, see [`app`].

use super::Failure;
pub(super) mod app;
mod auth;
pub(super) mod call;
mod operation;
pub(super) mod read;
mod reviews;
use crate::{
    AppState,
    audit::AuditEvent,
    identity::{AuthRejection, AuthedAgent, RuleIdentity, refuse_signed_by_no_agent},
    operation::{Error, Ledger, principal},
    requests::{FAR_FUTURE, automatic::launcher_policy, begin, commit_recorded},
    signed::SignedApp,
};
pub(crate) use auth::AppLaunch;
use axum::{
    Json,
    extract::{FromRequestParts, Request, State},
    handler::Handler as _,
    http::{StatusCode, header::AUTHORIZATION, request::Parts},
    response::Response,
};
pub(crate) use operation::Step;
pub(super) use operation::{deploy, execute, stream, upload};
pub(crate) use reviews::{APP_COUNT, AppCall, Review, Reviews};
#[cfg(test)]
pub(crate) use reviews::{Extent, Texts};
use url::Url;
use warden_broker_proto::{
    Goal,
    launch::{Close, LAUNCH_PROTOCOL, Register, Registered},
    operation::Principal,
};

/// How long a launch lives from its registration or its last renewal, in seconds.
const LEASE: i64 = 900;

fn denied() -> Failure {
    Failure::Client(StatusCode::FORBIDDEN, "launch refused".into())
}

fn unavailable() -> Failure {
    Failure::Client(
        StatusCode::SERVICE_UNAVAILABLE,
        "launch state unavailable".into(),
    )
}

pub(super) struct Launcher(Identity);

struct Identity {
    name: warden_broker_proto::AgentName,
    binding: RuleIdentity,
}

impl Identity {
    fn agent(&self) -> &warden_broker_proto::AgentName {
        &self.name
    }

    fn key_fingerprint(&self) -> &str {
        &self.binding.0
    }
}

impl FromRequestParts<AppState> for Launcher {
    type Rejection = Failure;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Failure> {
        // A trusted app is refused before anything of the launch protocol is looked at.
        refuse_signed_by_no_agent(parts)?;
        let auth = parts.headers.get("authorization");
        if parts.uri.query().is_some()
            || auth.is_some_and(|v| !v.as_bytes().starts_with(b"WardenDevice "))
        {
            return Err(denied());
        }
        let AuthedAgent(name) = AuthedAgent::from_request_parts(parts, state)
            .await
            .map_err(|e| match e {
                AuthRejection::Internal => unavailable(),
                _ => denied(),
            })?;
        let binding = parts
            .extensions
            .remove::<RuleIdentity>()
            .ok_or_else(denied)?;
        Ok(Self(Identity { name, binding }))
    }
}

fn valid_origin(origin: &str) -> bool {
    Url::parse(origin).is_ok_and(|url| {
        url.scheme() == "https"
            && url.port() != Some(0)
            && url.origin().ascii_serialization() == origin
    })
}

/// When a lease that starts at `now` ends, if it does.
fn lease_end(now: i64) -> Option<i64> {
    now.checked_add(LEASE).filter(|end| *end < FAR_FUTURE)
}

/// Whether a trusted app signed `req`. Only that decides whose call it is, never what is in it.
fn is_of_app(req: &Request) -> bool {
    req.extensions().get::<SignedApp>().is_some()
}

/// Whether `req` shows a credential of a launch, or tries to.
fn is_by_launch(req: &Request) -> bool {
    let mut values = req.headers().get_all(AUTHORIZATION).iter();
    values.any(|value| {
        matches!(
            value.as_bytes().strip_prefix(auth::SCHEME.as_bytes()),
            Some([] | [b' ', ..])
        )
    })
}

/// `POST /v1/launch/register`.
pub(super) async fn register(State(state): State<AppState>, req: Request) -> Response {
    if is_of_app(&req) {
        app::register.call(req, state).await
    } else {
        register_agents.call(req, state).await
    }
}

/// `POST /v1/launch/close`.
pub(super) async fn close(State(state): State<AppState>, req: Request) -> Response {
    if is_of_app(&req) {
        app::close.call(req, state).await
    } else if is_by_launch(&req) {
        app::close_own.call(req, state).await
    } else {
        close_agents.call(req, state).await
    }
}

/// Registers or renews a launch of an agent.
async fn register_agents(
    State(state): State<AppState>,
    Launcher(signer): Launcher,
    body: Result<Json<Register>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<Registered>, Failure> {
    let Json(request) = body.map_err(|_| denied())?;
    let protocol = request.protocol.unwrap_or(1);
    if !(1..=LAUNCH_PROTOCOL).contains(&protocol)
        || request.session == request.generation
        || request.session == request.project
        || request.project == request.generation
        || request
            .repository
            .as_str()
            .bytes()
            .any(|b| b.is_ascii_uppercase())
        || request.goal.as_str().parse::<Goal>().is_err()
    {
        return Err(denied());
    }
    let mut tx = begin(&state.pool).await.map_err(|_| unavailable())?;
    let agent = signer.agent().as_str();
    let place = (&request.project, &request.repository, &request.target);
    let (revision, origin) =
        launcher_policy(&mut tx, signer.agent(), signer.key_fingerprint(), place)
            .await
            .map_err(|_| unavailable())?
            .ok_or_else(denied)?;
    if !valid_origin(&origin) {
        return Err(denied());
    }
    let now = state.clock.usable_now().ok_or_else(unavailable)?;
    let end_before = lease_end(now).ok_or_else(unavailable)?;
    // Renewal changes only the lease deadline. Never revive a past lease or
    // retarget its generation, even if the previous policy was withdrawn.
    let inserted = sqlx::query(
        "INSERT INTO proxy_launches AS l (agent,generation,session_id,project,repository,target,goal,revision,origin,started,end_before,confirmed_before,protocol)
         SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$11,$13
         WHERE NOT EXISTS (SELECT 1 FROM proxy_closed WHERE principal=$12 AND generation=$2)
         ON CONFLICT(agent,generation) DO UPDATE SET end_before=EXCLUDED.end_before,confirmed_before=EXCLUDED.confirmed_before
         WHERE (l.session_id,l.project,l.repository,l.target,l.goal,l.revision,l.origin,l.protocol)
             = (EXCLUDED.session_id,EXCLUDED.project,EXCLUDED.repository,EXCLUDED.target,EXCLUDED.goal,EXCLUDED.revision,EXCLUDED.origin,EXCLUDED.protocol)
           AND l.started <= $10 AND l.confirmed_before > $10 AND l.end_before <= $11")
        .bind(agent).bind(request.generation.as_str()).bind(request.session.as_str())
        .bind(request.project.as_str()).bind(request.repository.as_str()).bind(request.target.as_str())
        .bind(request.goal.as_str()).bind(revision).bind(&origin).bind(now).bind(end_before)
        .bind(format!("agent:{agent}")).bind(i64::from(protocol)).execute(&mut *tx).await.map_err(|_| unavailable())?;
    if inserted.rows_affected() != 1 {
        return Err(denied());
    }
    let change = AuditEvent::ProxyLaunchRegistered {
        agent: signer.agent().clone(),
        generation: request.generation.clone(),
        project: request.project,
        target: request.target.clone(),
        revision,
        end_before,
    };
    // Only the confirmed deadline can authorize a subsequent operation. It commits with its
    // entry, so a blocked or failed audit cannot make a lease live or extend it.
    commit_recorded(&state.audit, tx, vec![change])
        .await
        .map_err(|e| {
            let look = "Register it again to see: that changes only its deadline";
            failed(&e.into(), unavailable(), look)
        })?;
    // Registered all the same if this fails: a launcher then closes the launch, or renews it
    // again if it runs already.
    let tailnet = operation::tailnet_name(&state, signer.agent(), &request.target, &origin).await?;
    Ok(Json(Registered {
        cloudflare_account: if origin == crate::policy::cloudflare::ORIGIN {
            Some(
                state
                    .backend
                    .cloudflare(&request.target)
                    .await
                    .map_err(|_| unavailable())?
                    .account,
            )
        } else {
            None
        },
        origin,
        end_before,
        tailnet,
    }))
}

/// What the launcher is told of a change that failed with `e`: `known`, unless it may have
/// been made all the same. `look` then says how to find out.
fn failed(e: &Error, known: Failure, look: &str) -> Failure {
    if matches!(e, Error::Unconfirmed) {
        Failure::Client(StatusCode::SERVICE_UNAVAILABLE, format!("{e}. {look}"))
    } else {
        known
    }
}

/// Closes a launch of an agent.
async fn close_agents(
    State(state): State<AppState>,
    Launcher(signer): Launcher,
    body: Result<Json<Close>, axum::extract::rejection::JsonRejection>,
) -> Result<StatusCode, Failure> {
    let Json(request) = body.map_err(|_| denied())?;
    // A withdrawn policy must not block closure of its existing generations.
    let who = Principal::Agent(signer.agent().clone());
    let registered: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM proxy_launches WHERE principal=$1 AND generation=$2)",
    )
    .bind(principal(&who))
    .bind(request.generation.as_str())
    .fetch_one(&state.pool)
    .await
    .map_err(|_| unavailable())?;
    if !registered {
        return Err(denied());
    }
    Ledger::new(&state)
        .close(&who, &request.generation)
        .await
        .map_err(|e| {
            let look = "Close it again to see: a closed launch stays closed";
            failed(&e, unavailable(), look)
        })?;
    Ok(StatusCode::NO_CONTENT)
}
