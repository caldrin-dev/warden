//! The apps that the owner trusts, and who signs with a key: an agent, or one of those apps.

use std::error::Error;

use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row as _};
use ssh_key::PublicKey;
use warden_broker_proto::{AgentName, AppName, AppRole, Id};

use crate::agents::AgentError;
use crate::requests::{given_roles, over_by};

/// A role as the last approval gave it to an app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GivenRole {
    /// The role.
    pub role: AppRole,
    /// When it ends by itself, or did, unix seconds.
    pub ends_at: i64,
    /// When it or its app was removed, unix seconds, if that ended it.
    pub revoked_at: Option<i64>,
    /// Whether no removal, of it or of its app, took its place. It can be over all the same.
    pub is_current: bool,
}

impl GivenRole {
    /// How it stands at `now`. By an unusable clock none has ended by itself, unless a removal
    /// came after its end: the owner must be able to end what may still hold.
    #[must_use]
    pub const fn state_at(&self, now: i64) -> RoleState {
        match self.revoked_at {
            Some(at) => RoleState::Removed(at),
            None if !self.is_current || self.ends_at <= over_by(now) => {
                RoleState::Ended(self.ends_at)
            }
            None => RoleState::Held(self.ends_at),
        }
    }
}

/// How a [`GivenRole`] stands at some time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleState {
    /// The app holds it until then.
    Held(i64),
    /// It ended by itself then.
    Ended(i64),
    /// The owner removed it then.
    Removed(i64),
}

/// Listing entry for a trusted app, also for one that was removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppInfo {
    /// Its ID.
    pub id: Id,
    /// Its name, which a removed app can share with a later one.
    pub name: AppName,
    /// The `SHA256:…` fingerprint of its key.
    pub key_fingerprint: String,
    /// When the owner first trusted it, unix seconds.
    pub created_at: i64,
    /// Removal time, unix seconds, if removed.
    pub removed_at: Option<i64>,
    /// Every role that it was ever given, by name.
    pub roles: Vec<GivenRole>,
}

/// Every app that is trusted, by name, then those that were removed, the last one first.
///
/// # Errors
/// Storage failures, and a stored value that does not parse: a list without that app would say
/// that it is not trusted.
pub async fn list(pool: &PgPool) -> Result<Vec<AppInfo>, sqlx::Error> {
    // The approval of a role that counts is the one that nothing took the place of, or else the
    // last one.
    let rows = sqlx::query(concat!(
        "SELECT app.id, app.name, app.key_fingerprint, app.created_at, app.removed_at,
                last.role, last.ends_at, last.revoked_at, last.is_current
         FROM trusted_apps app LEFT JOIN (
             SELECT DISTINCT ON (app_id, role) app_id, role, ends_at, revoked_at, is_current
             FROM ",
        given_roles!(),
        " given
             ORDER BY app_id, role, is_current DESC, approved_at DESC,
                 revoked_at DESC NULLS FIRST
         ) last ON last.app_id = app.id
         ORDER BY app.removed_at DESC NULLS FIRST, app.name, app.id, last.role"
    ))
    .fetch_all(pool)
    .await?;
    let mut apps: Vec<AppInfo> = Vec::new();
    for row in &rows {
        let id: String = row.try_get("id")?;
        let role = given_role(row)?;
        if let Some(app) = apps.last_mut().filter(|app| app.id.as_str() == id) {
            app.roles.extend(role);
            continue;
        }
        let name: String = row.try_get("name")?;
        apps.push(AppInfo {
            id: Id::try_from(id).map_err(damaged)?,
            name: AppName::try_from(name).map_err(damaged)?,
            key_fingerprint: row.try_get("key_fingerprint")?,
            created_at: row.try_get("created_at")?,
            removed_at: row.try_get("removed_at")?,
            roles: role.into_iter().collect(),
        });
    }
    Ok(apps)
}

/// The role in `row` of [`list`], if the app has any.
fn given_role(row: &PgRow) -> Result<Option<GivenRole>, sqlx::Error> {
    let Some(role) = row.try_get::<Option<String>, _>("role")? else {
        return Ok(None);
    };
    Ok(Some(GivenRole {
        role: role.parse().map_err(damaged)?,
        ends_at: row.try_get("ends_at")?,
        revoked_at: row.try_get("revoked_at")?,
        is_current: row.try_get("is_current")?,
    }))
}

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

fn damaged(cause: impl Into<Box<dyn Error + Send + Sync>>) -> sqlx::Error {
    sqlx::Error::Decode(cause.into())
}

fn unreadable(cause: impl Into<Box<dyn Error + Send + Sync>>) -> AgentError {
    AgentError::Db(damaged(cause))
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
