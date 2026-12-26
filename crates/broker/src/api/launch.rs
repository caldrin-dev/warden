//! An enrolled device or signed agent must match explicit launcher policy.
//! A device authenticates the whole machine, including every local process.

use super::Failure;
mod operation;
use crate::{
    AppState,
    audit::AuditEvent,
    identity::{AuthRejection, AuthedAgent, RuleIdentity},
    operation::Ledger,
    requests::{AuditOutcome, FAR_FUTURE, begin, revocation::commit_with_entries},
};
use axum::{
    Json,
    extract::{FromRequestParts, State},
    http::{StatusCode, request::Parts},
};
pub(crate) use operation::Reviews;
pub(crate) use operation::Step;
pub(super) use operation::{cancel, create, deploy, execute, status, stream};
use sqlx::Row as _;
use url::Url;
use warden_broker_proto::{
    Goal,
    launch::{Close, Register, Registered},
    operation::Principal,
};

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

pub(super) async fn register(
    State(state): State<AppState>,
    Launcher(signer): Launcher,
    body: Result<Json<Register>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<Registered>, Failure> {
    let Json(request) = body.map_err(|_| denied())?;
    if request.session == request.generation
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
    let policy = sqlx::query(
        "SELECT p.revision,p.origin FROM proxy_launcher_policy p
        JOIN agent_identities a ON a.name=p.agent AND a.key_fingerprint=p.fingerprint
        WHERE a.name=$1 AND a.auth_kind IN ('ssh-key','device') AND a.revoked_at IS NULL
          AND p.fingerprint=$2 AND p.project=$3 AND p.repository=$4 AND p.target=$5",
    )
    .bind(agent)
    .bind(signer.key_fingerprint())
    .bind(request.project.as_str())
    .bind(request.repository.as_str())
    .bind(request.target.as_str())
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| unavailable())?
    .ok_or_else(denied)?;
    let origin: String = policy.try_get("origin").map_err(|_| unavailable())?;
    let revision: i64 = policy.try_get("revision").map_err(|_| unavailable())?;
    if !valid_origin(&origin) {
        return Err(denied());
    }
    let now = state.clock.usable_now().ok_or_else(unavailable)?;
    let end_before = now
        .checked_add(LEASE)
        .filter(|end| *end < FAR_FUTURE)
        .ok_or_else(unavailable)?;
    // Renewal changes only the lease deadline. Never revive a past lease or
    // retarget its generation, even if the previous policy was withdrawn.
    let inserted = sqlx::query(
        "INSERT INTO proxy_launches AS l (agent,generation,session_id,project,repository,target,goal,revision,origin,started,end_before)
         SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11
         WHERE NOT EXISTS (SELECT 1 FROM proxy_closed WHERE principal=$12 AND generation=$2)
         ON CONFLICT(agent,generation) DO UPDATE SET end_before=EXCLUDED.end_before
         WHERE (l.session_id,l.project,l.repository,l.target,l.goal,l.revision,l.origin)
             = (EXCLUDED.session_id,EXCLUDED.project,EXCLUDED.repository,EXCLUDED.target,EXCLUDED.goal,EXCLUDED.revision,EXCLUDED.origin)
           AND l.started <= $10 AND l.confirmed_before > $10 AND l.end_before <= $11")
        .bind(agent).bind(request.generation.as_str()).bind(request.session.as_str())
        .bind(request.project.as_str()).bind(request.repository.as_str()).bind(request.target.as_str())
        .bind(request.goal.as_str()).bind(revision).bind(&origin).bind(now).bind(end_before)
        .bind(format!("agent:{agent}")).execute(&mut *tx).await.map_err(|_| unavailable())?;
    if inserted.rows_affected() != 1 {
        return Err(denied());
    }
    let change = AuditEvent::ProxyLaunchRegistered {
        agent: signer.agent().clone(),
        generation: request.generation.clone(),
        project: request.project,
        target: request.target,
        revision,
        end_before,
    };
    let entries = commit_with_entries(tx, vec![change], now)
        .await
        .map_err(|_| unavailable())?;
    if state.requests.settle_entries(&entries).await != AuditOutcome::Recorded
        || state.requests.outcome_of(&entries).await != AuditOutcome::Recorded
    {
        return Err(unavailable());
    }
    // Only the confirmed deadline can authorize a subsequent operation.
    // A blocked or failed audit cannot make a lease live or extend it.
    let mut tx = begin(&state.pool).await.map_err(|_| unavailable())?;
    let current = state.clock.usable_now().ok_or_else(unavailable)?;
    let confirmed = sqlx::query(
        "UPDATE proxy_launches l SET confirmed_before=l.end_before
         FROM proxy_launcher_policy p JOIN agent_identities a ON a.name=p.agent AND a.key_fingerprint=p.fingerprint
         WHERE l.agent=$1 AND l.generation=$2 AND l.end_before=$3 AND l.revision=$4
           AND l.started <= $5 AND l.end_before > $5
           AND (l.confirmed_before=0 OR l.confirmed_before > $5)
           AND (p.revision,p.agent,p.project,p.repository,p.target,p.origin)
             = (l.revision,l.agent,l.project,l.repository,l.target,l.origin)
           AND p.fingerprint=$6 AND a.revoked_at IS NULL
           AND NOT EXISTS (SELECT 1 FROM proxy_closed WHERE principal=$7 AND generation=$2)")
        .bind(agent).bind(request.generation.as_str()).bind(end_before).bind(revision).bind(current)
        .bind(signer.key_fingerprint()).bind(format!("agent:{agent}"))
        .execute(&mut *tx).await.map_err(|_| unavailable())?;
    if confirmed.rows_affected() != 1 {
        return Err(denied());
    }
    tx.commit().await.map_err(|_| unavailable())?;
    Ok(Json(Registered { origin, end_before }))
}

pub(super) async fn close(
    State(state): State<AppState>,
    Launcher(signer): Launcher,
    body: Result<Json<Close>, axum::extract::rejection::JsonRejection>,
) -> Result<StatusCode, Failure> {
    let Json(request) = body.map_err(|_| denied())?;
    // A withdrawn policy must not block closure of its existing generations.
    let registered: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM proxy_launches WHERE agent=$1 AND generation=$2)",
    )
    .bind(signer.agent().as_str())
    .bind(request.generation.as_str())
    .fetch_one(&state.pool)
    .await
    .map_err(|_| unavailable())?;
    if !registered {
        return Err(denied());
    }
    Ledger::new(&state)
        .close(
            &Principal::Agent(signer.agent().clone()),
            &request.generation,
        )
        .await
        .map_err(|_| unavailable())?;
    Ok(StatusCode::NO_CONTENT)
}
