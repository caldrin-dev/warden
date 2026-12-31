//! The one check of whether an agent's launch is live, for every call of it, whoever makes it.

use sqlx::{PgConnection, Row as _};
use warden_broker_proto::{AgentName, Id, TargetName};

use super::super::{AppState, Failure, denied, unavailable};
use super::Launch;

/// The live launch `generation` of `agent`, and when its lease ends.
pub(in crate::api::launch) async fn current(
    state: &AppState,
    agent: &AgentName,
    fingerprint: &str,
    generation: &Id,
) -> Result<(Launch, i64), Failure> {
    let now = state.clock.usable_now().ok_or_else(unavailable)?;
    let mut conn = state.pool.acquire().await.map_err(|_| unavailable())?;
    current_at(&mut conn, (agent, fingerprint), generation, now).await
}

/// As [`current`], at `now` and as `conn` sees it. A launch with a credential is only of the key or
/// device that registered it, also if a policy was changed in its place since.
pub(in crate::api::launch) async fn current_at(
    conn: &mut PgConnection,
    (agent, fingerprint): (&AgentName, &str),
    generation: &Id,
    now: i64,
) -> Result<(Launch, i64), Failure> {
    let row = sqlx::query(
        "SELECT l.session_id,l.project,l.repository,l.target,l.goal,l.origin,l.revision,l.protocol,l.confirmed_before,
                l.credential_hash IS NOT NULL AS has_credential
           FROM proxy_launches l
           JOIN proxy_launcher_policy p ON (p.revision,p.agent,p.project,p.repository,p.target,p.origin)
             = (l.revision,l.agent,l.project,l.repository,l.target,l.origin)
           JOIN agent_identities a ON a.name=p.agent AND a.key_fingerprint=p.fingerprint
          WHERE l.agent=$1 AND l.generation=$2 AND p.fingerprint=$3
            AND (l.credential_hash IS NULL OR l.key_fingerprint IS NOT DISTINCT FROM $3)
            AND a.auth_kind IN ('ssh-key','device') AND a.revoked_at IS NULL
            AND l.started <= $4 AND l.confirmed_before > $4
            AND NOT EXISTS (SELECT 1 FROM proxy_closed WHERE principal=$5 AND generation=$2)")
        .bind(agent.as_str()).bind(generation.as_str()).bind(fingerprint).bind(now)
        .bind(format!("agent:{agent}")).fetch_optional(conn).await.map_err(|_|unavailable())?.ok_or_else(denied)?;
    let field = |column: &str| row.try_get::<String, _>(column).map_err(|_| unavailable());
    let target: TargetName = field("target")?.parse().map_err(|_| denied())?;
    let origin = field("origin")?;
    Ok((
        Launch {
            agent: agent.clone(),
            fingerprint: fingerprint.to_owned(),
            session: field("session_id")?.parse().map_err(|_| denied())?,
            project: field("project")?.parse().map_err(|_| denied())?,
            repository: field("repository")?.parse().map_err(|_| denied())?,
            target,
            goal: field("goal")?.parse().map_err(|_| denied())?,
            origin,
            revision: row.try_get("revision").map_err(|_| unavailable())?,
            protocol: row.try_get("protocol").map_err(|_| unavailable())?,
            has_credential: row.try_get("has_credential").map_err(|_| unavailable())?,
        },
        row.try_get("confirmed_before").map_err(|_| unavailable())?,
    ))
}
