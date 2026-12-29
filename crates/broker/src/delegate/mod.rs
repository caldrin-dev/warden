//! Delegate approvers: apps the owner trusts to decide some pending requests
//! on the owner's behalf, such as a phone card app.
//!
//! A delegate authenticates with a bearer token, `wdd_` + base64url(32 random
//! bytes), of which only the lowercase hex SHA-256 is stored. A delegate is
//! never an agent: agent routes refuse its token, and delegate routes refuse
//! agents (see [`auth::AuthedDelegate`]).

pub mod api;
pub mod auth;
mod catalogue;
pub mod cli;
pub(crate) mod intent;
mod limit;
pub(crate) use limit::names as limit_names;
mod profile;
pub(crate) mod requests;
pub(crate) mod run;
use crate::upstream::failure::Failure;
pub use intent::valid_envelope;
pub use limit::{LeftOut, configure, from_delegate};
pub(crate) use requests::expire;

/// Exercise wire parsers without connecting to any upstream service.
#[cfg(feature = "fuzzing")]
#[must_use]
pub fn transport_for_fuzzing(data: &[u8]) -> (bool, Option<&str>, Option<String>) {
    let (fetch, branch) = crate::upstream::packet_directions(data);
    (fetch, branch, crate::upstream::graph_right(data))
}

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sqlx::{PgPool, Row as _};
use warden_broker_proto::DelegateName;

use crate::agents::key_hash;
use crate::audit::Log;
use crate::audit::{AuditError, AuditEvent, AuditLog};
use crate::requests::{RequestError, begin, begin_recorded, commit_recorded};
use crate::requests::{StoredEntries, revocation::commit_ending};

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
    /// Names and digests are unique even after revocation.
    #[error("delegate already exists with this name or verifier")]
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
    /// The operator supplied an invalid verifier.
    #[error("expected the delegate's lowercase SHA-256 verifier on standard input")]
    InvalidDigest,
    /// Storing a revocation failed, so it did not happen, unless the database did not confirm
    /// it: the text says which.
    #[error("{}", match .0 {
        RequestError::Audit(e) if e.is_unconfirmed() => e.of_change("warden-server delegate list"),
        e => format!("the revocation could not be stored: {e}"),
    })]
    Revocation(#[source] RequestError),
    /// Adding the delegate and recording it, which is one commit, failed. It was not added,
    /// unless the database did not answer: the text says which.
    #[error("{}", .0.of_change("warden-server delegate list"))]
    Unaudited(#[source] AuditError),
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

/// Add the controller's verifier at `now` (unix seconds) and record
/// [`AuditEvent::DelegateAdded`], in one commit.
///
/// # Errors
/// [`DelegateError::AlreadyExists`] if the name or verifier is taken, even by a revoked
/// delegate; [`DelegateError::Unaudited`] if the entry or the commit failed; an
/// invalid digest or a storage failure.
pub async fn add_audited(
    pool: &PgPool,
    audit: &AuditLog,
    name: &DelegateName,
    digest: &str,
    now: i64,
) -> Result<(), DelegateError> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(DelegateError::InvalidDigest);
    }
    let taken: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM delegates WHERE name=$1 OR digest=$2)")
            .bind(name.as_str())
            .bind(digest)
            .fetch_one(pool)
            .await?;
    if taken {
        return Err(DelegateError::AlreadyExists);
    }
    let added = AuditEvent::DelegateAdded {
        delegate: name.clone(),
    };

    let events = vec![added];
    let mut tx = begin_recorded(audit, pool, &events)
        .await
        .map_err(DelegateError::Unaudited)?;
    let inserted = sqlx::query("INSERT INTO delegates (name, digest, created) VALUES ($1, $2, $3)")
        .bind(name.as_str())
        .bind(digest)
        .bind(now)
        .execute(&mut *tx)
        .await;
    match inserted {
        Ok(_) => {}
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            return Err(DelegateError::AlreadyExists);
        }
        Err(e) => return Err(e.into()),
    }
    commit_recorded(audit, tx, events)
        .await
        .map_err(DelegateError::Unaudited)
}

/// The active delegate holding `presented`.
///
/// # Errors
/// [`DelegateError::Unknown`] if no delegate has this token,
/// [`DelegateError::Revoked`] if its delegate is revoked, or a storage failure.
pub async fn authenticate(pool: &PgPool, presented: &str) -> Result<DelegateName, DelegateError> {
    let encoded = presented
        .strip_prefix(TOKEN_PREFIX)
        .ok_or(DelegateError::Unknown)?;
    let mut decoded = zeroize::Zeroizing::new([0u8; 32]);
    if URL_SAFE_NO_PAD.decode_slice(encoded, decoded.as_mut_slice()) != Ok(32) {
        return Err(DelegateError::Unknown);
    }
    let row = sqlx::query("SELECT name, revoked FROM delegates WHERE digest = $1")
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
pub async fn list(pool: &PgPool) -> Result<Vec<DelegateInfo>, DelegateError> {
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
/// log can neither stop the revocation nor lose its entry. Returns which entry that is.
///
/// # Errors
/// [`DelegateError::Unknown`] if no such delegate exists;
/// [`DelegateError::Revoked`] if it was revoked already (nothing changes);
/// storage failures, which mean it did not happen.
pub async fn revoke(
    pool: &PgPool,
    name: &DelegateName,
    now: i64,
) -> Result<StoredEntries, DelegateError> {
    let mut tx = begin(pool).await?;
    let revoked: Option<Option<i64>> =
        sqlx::query_scalar("SELECT revoked FROM delegates WHERE name = $1")
            .bind(name.as_str())
            .fetch_optional(&mut *tx)
            .await?;
    match revoked {
        None => return Err(DelegateError::Unknown),
        Some(Some(_)) => return Err(DelegateError::Revoked),
        Some(None) => {}
    }
    sqlx::query("UPDATE delegates SET revoked = $1 WHERE name = $2")
        .bind(now)
        .bind(name.as_str())
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE native_requests SET state='revoked', changed=$1 WHERE delegate=$2 AND state IN ('pending','approved','consumed')")
        .bind(now).bind(name.as_str()).execute(&mut *tx).await?;
    let event = AuditEvent::DelegateRevoked {
        delegate: name.clone(),
    };
    commit_ending(&Log::Waiting, tx, vec![event], now)
        .await
        .map_err(DelegateError::Revocation)
}

fn parse_name(stored: String) -> Result<DelegateName, DelegateError> {
    DelegateName::try_from(stored).map_err(|e| DelegateError::Db(sqlx::Error::Decode(Box::new(e))))
}

#[cfg(test)]
mod tests {
    use super::{TOKEN_PREFIX, is_token};
    use crate::agents::random_token;
    use secrecy::ExposeSecret as _;

    #[test]
    fn tokens_are_prefixed_and_recognised() {
        let token = random_token(TOKEN_PREFIX).unwrap();
        assert!(is_token(token.expose_secret()));
        assert_eq!(token.expose_secret().len(), 47);
        assert!(!is_token("wdn_abc"));
    }

    #[tokio::test]
    async fn failed_enrollment_audit_does_not_activate_or_reserve_a_controller() {
        use super::{
            AuditLog, DelegateError, DelegateName, add_audited, authenticate, key_hash, list,
        };

        let dir = tempfile::tempdir().unwrap();
        let pool = crate::store::open(&dir.path().join("db.sqlite"))
            .await
            .unwrap();
        let audit = AuditLog::open(&pool).await.unwrap();
        audit.set_max_line(1);
        let name = DelegateName::try_from("controller".to_owned()).unwrap();
        let bearer = random_token(TOKEN_PREFIX).unwrap();
        let digest = key_hash(bearer.expose_secret());
        let result = add_audited(&pool, &audit, &name, &digest, 10).await;
        assert!(matches!(result, Err(DelegateError::Unaudited(_))));
        assert_eq!(list(&pool).await.unwrap(), []);
        let repaired = AuditLog::open(&pool).await.unwrap();
        add_audited(&pool, &repaired, &name, &digest, 11)
            .await
            .unwrap();
        assert_eq!(
            authenticate(&pool, bearer.expose_secret()).await.unwrap(),
            name
        );
    }
}
