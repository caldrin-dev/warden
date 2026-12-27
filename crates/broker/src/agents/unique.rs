//! A name and a key are each of one agent or of one trusted app, never of both.

use warden_broker_proto::AgentName;

use super::{AgentError, AgentPublicKey};

/// Whether an agent has `name`, also a revoked one.
pub(crate) async fn is_agent_name(
    conn: &mut sqlx::PgConnection,
    name: &AgentName,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM agents WHERE name = $1)")
        .bind(name.as_str())
        .fetch_one(conn)
        .await
}

/// Whether an agent has `key`, also a revoked one.
pub(crate) async fn is_agent_key(
    conn: &mut sqlx::PgConnection,
    key: &AgentPublicKey,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM agents WHERE key_fingerprint = $1)")
        .bind(key.fingerprint())
        .fetch_one(conn)
        .await
}

/// Refuse `name` for an agent if a trusted app has it, also a removed one.
pub(super) async fn check_not_app_name(
    conn: &mut sqlx::PgConnection,
    name: &AgentName,
) -> Result<(), AgentError> {
    let is_app: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM trusted_apps WHERE name = $1)")
            .bind(name.as_str())
            .fetch_one(conn)
            .await?;
    if is_app {
        return Err(AgentError::AlreadyExists);
    }
    Ok(())
}

/// The same for a `key`.
async fn check_not_app_key(
    conn: &mut sqlx::PgConnection,
    key: &AgentPublicKey,
) -> Result<(), AgentError> {
    let is_app: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM trusted_apps WHERE key_fingerprint = $1)")
            .bind(key.fingerprint())
            .fetch_one(conn)
            .await?;
    if is_app {
        return Err(AgentError::KeyTaken);
    }
    Ok(())
}

/// The agent other than `name` that has registered `key`, if any. Revoked
/// agents keep their key, so they count.
async fn other_key_owner(
    tx: &mut sqlx::PgConnection,
    name: &AgentName,
    key: &AgentPublicKey,
) -> Result<Option<AgentName>, AgentError> {
    let owner: Option<String> =
        sqlx::query_scalar("SELECT name FROM agents WHERE key_fingerprint = $1 AND name <> $2")
            .bind(key.fingerprint())
            .bind(name.as_str())
            .fetch_optional(tx)
            .await?;
    owner
        .map(|owner| {
            AgentName::try_from(owner).map_err(|e| AgentError::Db(sqlx::Error::Decode(Box::new(e))))
        })
        .transpose()
}

/// Refuse `key` for the agent `name` if another agent or a trusted app has it.
pub(super) async fn check_key_free(
    conn: &mut sqlx::PgConnection,
    name: &AgentName,
    key: &AgentPublicKey,
) -> Result<(), AgentError> {
    if let Some(owner) = other_key_owner(conn, name, key).await? {
        return Err(AgentError::KeyInUse(owner));
    }
    check_not_app_key(conn, key).await
}
