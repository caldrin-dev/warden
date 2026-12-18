//! Delegate approvers: apps the owner trusts to decide some pending requests
//! on the owner's behalf, such as a phone card app.
//!
//! A delegate authenticates with a bearer token, `wdd_` + base64url(32 random
//! bytes), of which only the lowercase hex SHA-256 is stored. A delegate is
//! never an agent: agent routes refuse its token, and delegate routes refuse
//! agents (see [`auth::AuthedDelegate`]).

pub mod api;
pub mod auth;
pub mod cli;
mod dispatch;
mod failure;
mod intent;
mod limit;
mod requests;
use failure::Failure;
pub use intent::valid_envelope;
pub use limit::configure;
pub(crate) use requests::expire;

/// Exercise wire parsers without connecting to any upstream service.
#[cfg(feature = "fuzzing")]
#[must_use]
pub fn transport_for_fuzzing(data: &[u8]) -> (bool, Option<&str>, Option<String>) {
    let (fetch, branch) = dispatch::packet_directions(data);
    (fetch, branch, dispatch::graph_right(data))
}

use std::fmt;

use secrecy::{ExposeSecret as _, SecretString};
use sqlx::{Row as _, SqlitePool};
use warden_broker_proto::DelegateName;

use crate::agents::{TokenError, key_hash, random_token};
use crate::audit::{AuditError, AuditEvent, AuditLog};
use crate::requests::revocation::commit_with_entries;
use crate::requests::{RequestError, begin};

/// Prefix of every delegate token.
const TOKEN_PREFIX: &str = "wdd_";

/// Whether `presented` has the form of a delegate token, valid or not.
#[must_use]
pub fn is_token(presented: &str) -> bool {
    presented.starts_with(TOKEN_PREFIX)
}

/// Failure of a delegate operation.
#[derive(Debug, thiserror::Error)]
pub enum DelegateError {
    /// A delegate with this name exists already (revoked ones keep their name).
    #[error("delegate already exists")]
    AlreadyExists,
    /// No delegate matches.
    #[error("unknown delegate")]
    Unknown,
    /// The delegate has been revoked.
    #[error("delegate revoked")]
    Revoked,
    /// The database failed.
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    /// Making a fresh token failed.
    #[error("{0}")]
    Token(#[source] TokenError),
    /// Storing a revocation failed, so it did not happen.
    #[error("the revocation could not be stored: {0}")]
    Revocation(#[source] RequestError),
    /// The delegate was created but recording that failed, so it was revoked.
    #[error("delegate creation could not be audited, so the delegate was revoked: {0}")]
    Unaudited(#[source] AuditError),
    /// Recording the creation failed and revoking the delegate failed as well.
    #[error(
        "delegate creation could not be audited ({audit}) and revoking it failed ({revoke}); \
         revoke it manually"
    )]
    UnauditedNotRevoked {
        /// Why the audit append failed.
        audit: AuditError,
        /// Why the revocation failed.
        revoke: sqlx::Error,
    },
}

/// A freshly generated delegate token. Never printed by `Debug`.
pub struct DelegateToken(SecretString);

impl DelegateToken {
    /// The token text; handle with care.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }
}

impl fmt::Debug for DelegateToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DelegateToken(<redacted>)")
    }
}

/// Listing entry for a delegate. Contains no token material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegateInfo {
    /// Delegate name.
    pub name: DelegateName,
    /// Creation time, unix seconds.
    pub created: i64,
    /// Revocation time, unix seconds, if revoked.
    pub revoked: Option<i64>,
}

/// Create a delegate at `now` (unix seconds), record
/// [`AuditEvent::DelegateAdded`], and return its token. If the audit entry
/// cannot be written, the delegate is revoked at once so no unaudited
/// credential stays usable.
///
/// # Errors
/// [`DelegateError::AlreadyExists`] if the name is taken, even by a revoked
/// delegate; [`DelegateError::Unaudited`] or
/// [`DelegateError::UnauditedNotRevoked`] if the audit append failed; token
/// or storage failures.
pub async fn add_audited(
    pool: &SqlitePool,
    audit: &AuditLog,
    name: &DelegateName,
    now: i64,
) -> Result<DelegateToken, DelegateError> {
    let token = DelegateToken(random_token(TOKEN_PREFIX).map_err(DelegateError::Token)?);
    let inserted = sqlx::query("INSERT INTO delegates (name, digest, created) VALUES (?, ?, ?)")
        .bind(name.as_str())
        .bind(key_hash(token.expose()))
        .bind(now)
        .execute(pool)
        .await;
    match inserted {
        Ok(_) => {}
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            return Err(DelegateError::AlreadyExists);
        }
        Err(e) => return Err(e.into()),
    }
    let added = AuditEvent::DelegateAdded {
        delegate: name.clone(),
    };
    if let Err(audit_error) = audit.append(added).await {
        let revoked = sqlx::query("UPDATE delegates SET revoked = ? WHERE name = ?")
            .bind(now)
            .bind(name.as_str())
            .execute(pool)
            .await;
        return Err(match revoked {
            Ok(_) => DelegateError::Unaudited(audit_error),
            Err(revoke) => DelegateError::UnauditedNotRevoked {
                audit: audit_error,
                revoke,
            },
        });
    }
    Ok(token)
}

/// The active delegate holding `presented`.
///
/// # Errors
/// [`DelegateError::Unknown`] if no delegate has this token,
/// [`DelegateError::Revoked`] if its delegate is revoked, or a storage failure.
pub async fn authenticate(
    pool: &SqlitePool,
    presented: &str,
) -> Result<DelegateName, DelegateError> {
    let row = sqlx::query("SELECT name, revoked FROM delegates WHERE digest = ?")
        .bind(key_hash(presented))
        .fetch_optional(pool)
        .await?
        .ok_or(DelegateError::Unknown)?;
    if row.try_get::<Option<i64>, _>("revoked")?.is_some() {
        return Err(DelegateError::Revoked);
    }
    parse_name(row.try_get("name")?)
}

/// All delegates, oldest first.
///
/// # Errors
/// Storage failures or a stored name that does not validate.
pub async fn list(pool: &SqlitePool) -> Result<Vec<DelegateInfo>, DelegateError> {
    sqlx::query("SELECT name, created, revoked FROM delegates ORDER BY created, name")
        .fetch_all(pool)
        .await?
        .iter()
        .map(|row| {
            Ok(DelegateInfo {
                name: parse_name(row.try_get("name")?)?,
                created: row.try_get("created")?,
                revoked: row.try_get("revoked")?,
            })
        })
        .collect()
}

/// Revoke a delegate at `now`: its token stops working at once. The
/// [`AuditEvent::DelegateRevoked`] entry is stored in the same transaction and
/// written to the log later (see [`crate::requests::write_entries`]), so the
/// log can neither stop the revocation nor lose its entry.
///
/// # Errors
/// [`DelegateError::Unknown`] if no such delegate exists;
/// [`DelegateError::Revoked`] if it was revoked already (nothing changes);
/// storage failures, which mean it did not happen.
pub async fn revoke(pool: &SqlitePool, name: &DelegateName, now: i64) -> Result<(), DelegateError> {
    let mut tx = begin(pool).await?;
    let revoked: Option<Option<i64>> =
        sqlx::query_scalar("SELECT revoked FROM delegates WHERE name = ?")
            .bind(name.as_str())
            .fetch_optional(&mut *tx)
            .await?;
    match revoked {
        None => return Err(DelegateError::Unknown),
        Some(Some(_)) => return Err(DelegateError::Revoked),
        Some(None) => {}
    }
    sqlx::query("UPDATE delegates SET revoked = ? WHERE name = ?")
        .bind(now)
        .bind(name.as_str())
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE native_requests SET state='revoked', changed=? WHERE delegate=? AND state IN ('pending','approved','consumed')")
        .bind(now).bind(name.as_str()).execute(&mut *tx).await?;
    let event = AuditEvent::DelegateRevoked {
        delegate: name.clone(),
    };
    commit_with_entries(tx, vec![event], now)
        .await
        .map_err(DelegateError::Revocation)
}

fn parse_name(stored: String) -> Result<DelegateName, DelegateError> {
    DelegateName::try_from(stored).map_err(|e| DelegateError::Db(sqlx::Error::Decode(Box::new(e))))
}

#[cfg(test)]
mod tests {
    use super::{TOKEN_PREFIX, is_token, random_token};
    use secrecy::ExposeSecret as _;

    #[test]
    fn tokens_are_prefixed_and_recognised() {
        let token = random_token(TOKEN_PREFIX).unwrap();
        assert!(is_token(token.expose_secret()));
        assert_eq!(token.expose_secret().len(), 47);
        assert!(!is_token("wdn_abc"));
    }
}
