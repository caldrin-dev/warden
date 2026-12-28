//! Who signs with a key: an agent, or an app that the owner trusts.

use std::error::Error;

use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row as _};
use ssh_key::PublicKey;
use warden_broker_proto::{AgentName, AppName, Id};

use crate::agents::AgentError;

/// Whom a signing key belongs to.
pub(crate) enum Signer {
    /// An agent that is not revoked.
    Agent(AgentName),
    /// A trusted app that is not removed, whether or not it holds a role now.
    App {
        /// Its ID, which no other app has, also not a later one with the same name.
        id: Id,
        /// Its name.
        name: AppName,
        /// The name it signs its calls with.
        signer: AgentName,
    },
}

impl Signer {
    /// The name that `Warden-Agent` must carry.
    pub(crate) fn name(&self) -> &AgentName {
        match self {
            Self::Agent(name) => name,
            Self::App { signer, .. } => signer,
        }
    }
}

fn unreadable(cause: impl Into<Box<dyn Error + Send + Sync>>) -> AgentError {
    AgentError::Db(sqlx::Error::Decode(cause.into()))
}

/// The agent or the app of `row`, which has not ended.
fn signer_of(row: &PgRow) -> Result<Signer, AgentError> {
    let name: String = row.try_get("name")?;
    let Some(id) = row.try_get::<Option<String>, _>("app_id")? else {
        return Ok(Signer::Agent(
            AgentName::try_from(name).map_err(unreadable)?,
        ));
    };
    let name = AppName::try_from(name).map_err(unreadable)?;
    Ok(Signer::App {
        id: Id::try_from(id).map_err(unreadable)?,
        signer: name.signer(),
        name,
    })
}

/// The agent or live app that signs with the key of this `fingerprint` (`SHA256:…`), and that
/// key. A key is of one of them. One statement looks in both tables, whichever has the key, so
/// neither the answer nor its time says more than the key does.
///
/// # Errors
/// [`AgentError::Unknown`] if nobody has this key, [`AgentError::Revoked`] if its agent is revoked
/// or its app removed; [`AgentError::Db`] on database failure, a key that more than one has, or a
/// stored value that does not parse.
pub(crate) async fn signer(
    pool: &PgPool,
    fingerprint: &str,
) -> Result<(Signer, PublicKey), AgentError> {
    let rows = sqlx::query(
        "SELECT NULL AS app_id, name, public_key, revoked_at AS ended_at FROM agents
         WHERE auth_kind = 'ssh-key' AND key_fingerprint = $1
         UNION ALL
         SELECT id, name, public_key, removed_at FROM trusted_apps
         WHERE key_fingerprint = $1",
    )
    .bind(fingerprint)
    .fetch_all(pool)
    .await?;
    let row = match rows.as_slice() {
        [] => return Err(AgentError::Unknown),
        [row] => row,
        _ => return Err(unreadable("more than one agent or app has this key")),
    };
    if row.try_get::<Option<i64>, _>("ended_at")?.is_some() {
        return Err(AgentError::Revoked);
    }
    let key: String = row.try_get("public_key")?;
    let key = PublicKey::from_openssh(&key).map_err(|e| unreadable(e.to_string()))?;
    Ok((signer_of(row)?, key))
}
