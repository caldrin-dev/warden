//! Agents: creation, bearer-key verification, SSH public keys, listing and
//! revocation.
//!
//! An agent authenticates either with a bearer key (`wdn_` +
//! base64url(32 random bytes), of which only the lowercase hex SHA-256 is
//! stored) or by signing its requests with an SSH key whose public half the
//! owner registered ([`AgentPublicKey`]). Verifying signatures is the job of
//! the request-signing layer; this module only stores and validates the keys.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use secrecy::{ExposeSecret as _, SecretString};
use sha2::{Digest as _, Sha256};
use sqlx::{PgExecutor, PgPool, Row as _};
use ssh_key::PublicKey;
use warden_broker_proto::AgentName;
use warden_broker_proto::signing::{SigningKeyError, SigningPublicKey};
use zeroize::Zeroizing;

use crate::audit::{AuditError, AuditEvent, AuditLog};
use crate::requests::{Clock as _, SystemClock, begin, note_if_not_applied, record};

/// Prefix of every agent key.
const KEY_PREFIX: &str = "wdn_";

/// Random bytes in a key.
const KEY_BYTES: usize = 32;

/// Length of base64url without padding of [`KEY_BYTES`] bytes.
const KEY_ENCODED_LEN: usize = 43;

/// Why a public key line was refused at enrollment. Messages never echo the
/// line.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PublicKeyError {
    /// Not a single OpenSSH public key line.
    #[error("not an OpenSSH public key: expected one line such as 'ssh-ed25519 AAAA… comment'")]
    Malformed,
    /// A security key (`sk-*`).
    #[error(
        "security keys (sk-ssh-ed25519@openssh.com, sk-ecdsa-sha2-nistp256@openssh.com) are \
         refused: they need a touch for every signature, and every API call is signed"
    )]
    SecurityKey,
    /// An OpenSSH certificate.
    #[error(
        "certificates are refused: enroll the plain public key (ssh-ed25519 or ecdsa-sha2-nistp256)"
    )]
    Certificate,
    /// Any other key type, including RSA and other ECDSA curves; carries the
    /// algorithm name as written.
    #[error("unsupported key type {0}; use ssh-ed25519 or ecdsa-sha2-nistp256")]
    Unsupported(String),
    /// A P-256 key whose point is not in uncompressed form.
    #[error(
        "this P-256 key's point is not in uncompressed form: give the public key line as \
         OpenSSH writes it (ssh-keygen -y, or the .pub file)"
    )]
    CompressedPoint,
    /// The key is the published test key of the protocol document.
    #[error("this is the published test key from the protocol document; generate your own")]
    PublishedTestKey,
}

impl From<SigningKeyError> for PublicKeyError {
    fn from(e: SigningKeyError) -> Self {
        match e {
            SigningKeyError::Malformed => Self::Malformed,
            SigningKeyError::SecurityKey => Self::SecurityKey,
            SigningKeyError::Certificate => Self::Certificate,
            SigningKeyError::Unsupported(algorithm) => Self::Unsupported(algorithm),
            SigningKeyError::CompressedPoint => Self::CompressedPoint,
            SigningKeyError::PublishedTestKey => Self::PublishedTestKey,
        }
    }
}

/// A validated agent signing key: an Ed25519 or ECDSA P-256 public key in
/// normalised OpenSSH form (comment dropped) with its `SHA256:…` fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentPublicKey {
    openssh: String,
    fingerprint: String,
}

impl AgentPublicKey {
    /// Validate an OpenSSH public key line.
    ///
    /// # Errors
    ///
    /// [`PublicKeyError`] saying why the line is refused: malformed, a
    /// security key, a certificate, another key type (RSA, other curves), or
    /// a published test key.
    pub fn parse(line: &str) -> Result<Self, PublicKeyError> {
        let key = SigningPublicKey::parse(line)?;
        Ok(Self {
            fingerprint: key.fingerprint(),
            openssh: key.openssh().to_owned(),
        })
    }

    /// The key as an OpenSSH line without a comment.
    #[must_use]
    pub fn openssh(&self) -> &str {
        &self.openssh
    }

    /// The key's fingerprint, `SHA256:…` (as `ssh-keygen -lf` prints it).
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

/// How an agent proves its identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthKind {
    /// A `wdn_` bearer key.
    Bearer,
    /// Requests signed with a registered SSH key.
    SshKey,
    /// A Tailscale Serve app capability assigned to one trusted device.
    Device,
}

impl AuthKind {
    /// The name stored in the database and shown by `agent list`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::Bearer => "bearer",
            Self::SshKey => "ssh-key",
        }
    }

    fn from_stored(value: &str) -> Result<Self, AgentError> {
        match value {
            "device" => Ok(Self::Device),
            "bearer" => Ok(Self::Bearer),
            "ssh-key" => Ok(Self::SshKey),
            // Without the value: what is stored is not quoted in logs.
            _ => Err(AgentError::Db(sqlx::Error::Decode(
                "unknown auth kind".into(),
            ))),
        }
    }
}

/// Failure of an agent key operation.
#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    /// A device may only be revoked, never converted.
    #[error("revoke the device and enrol a new agent instead")]
    Device,
    /// An agent with this name exists already (revoked agents keep their name).
    #[error("agent already exists")]
    AlreadyExists,
    /// No agent matches.
    #[error("unknown agent")]
    Unknown,
    /// The agent's key has been revoked.
    #[error("agent key revoked")]
    Revoked,
    /// The public key is refused.
    #[error("{0}")]
    PublicKey(#[from] PublicKeyError),
    /// Another agent has registered this public key.
    #[error("this key is already registered to agent {0} (revoked agents keep their key)")]
    KeyInUse(AgentName),
    /// Recording the key change failed, so the change was not made.
    #[error("the key change could not be audited, so it was not made: {0}")]
    Audit(#[from] AuditError),
    /// The database failed.
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    /// The operating system could not provide randomness for a key.
    #[error("OS random number generator unavailable: {0}")]
    Random(#[source] getrandom::Error),
    /// Encoding a fresh key failed.
    #[error("agent key encoding failed: {0}")]
    Encoding(#[source] base64::EncodeSliceError),
    /// The agent was created but recording that failed, so it was revoked.
    #[error("agent creation could not be audited, so the agent was revoked: {0}")]
    Unaudited(#[source] AuditError),
    /// Recording the creation failed and revoking the agent failed as well.
    #[error(
        "agent creation could not be audited ({audit}) and revoking it failed ({revoke}); \
         revoke it manually"
    )]
    UnauditedNotRevoked {
        /// Why the audit append failed.
        audit: AuditError,
        /// Why the revocation failed.
        revoke: Box<AgentError>,
    },
}

/// A freshly generated agent key. Never printed by `Debug`.
pub struct AgentKey(SecretString);

impl AgentKey {
    /// A fresh key, made by [`random_token`].
    fn generate() -> Result<Self, AgentError> {
        match random_token(KEY_PREFIX) {
            Ok(key) => Ok(Self(key)),
            Err(TokenError::Random(e)) => Err(AgentError::Random(e)),
            Err(TokenError::Encoding(e)) => Err(AgentError::Encoding(e)),
        }
    }

    /// The key text; handle with care.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }
}

impl fmt::Debug for AgentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AgentKey(<redacted>)")
    }
}

/// Listing entry for an agent. Contains no key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentInfo {
    /// Agent name.
    pub name: AgentName,
    /// Creation time, unix seconds.
    pub created_at: i64,
    /// Revocation time, unix seconds, if revoked.
    pub revoked_at: Option<i64>,
    /// How the agent authenticates.
    pub auth: AuthKind,
    /// The registered public key's fingerprint, for key-signed agents.
    pub fingerprint: Option<String>,
}

/// Why a fresh bearer token could not be made.
#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    /// The operating system could not provide randomness.
    #[error("OS random number generator unavailable: {0}")]
    Random(#[source] getrandom::Error),
    /// Encoding the token failed.
    #[error("token encoding failed: {0}")]
    Encoding(#[source] base64::EncodeSliceError),
}

/// A fresh bearer token: `prefix` + base64url(32 random bytes). Every
/// intermediate buffer holding token material is zeroized, and the text is
/// built in a `String` of exactly its final length, so turning it into a
/// [`SecretString`] does not reallocate and leave a copy behind.
pub(crate) fn random_token(prefix: &str) -> Result<SecretString, TokenError> {
    let mut bytes = Zeroizing::new([0_u8; KEY_BYTES]);
    getrandom::fill(bytes.as_mut_slice()).map_err(TokenError::Random)?;
    let mut encoded = Zeroizing::new([0_u8; KEY_ENCODED_LEN]);
    let written = URL_SAFE_NO_PAD
        .encode_slice(bytes.as_slice(), encoded.as_mut_slice())
        .map_err(TokenError::Encoding)?;
    let mut token = String::with_capacity(prefix.len() + KEY_ENCODED_LEN);
    token.push_str(prefix);
    // base64url output is ASCII; each byte is pushed as its own char so no
    // temporary `str` copy is made.
    token.extend(encoded[..written].iter().copied().map(char::from));
    Ok(SecretString::from(token))
}

/// Lowercase hex SHA-256 of a bearer token, the only form stored.
pub(crate) fn key_hash(key: &str) -> String {
    hex::encode(Sha256::digest(key.as_bytes()))
}

/// The creation time of a new agent. An unusable clock makes none: its audit entry
/// could not be written either.
fn created_at() -> Result<i64, AgentError> {
    SystemClock
        .usable_now()
        .ok_or(AgentError::Audit(AuditError::Clock))
}

/// A single literal, parameterless GET approved during device enrolment.
#[derive(Clone, Debug)]
pub struct DeviceRead(warden_broker_proto::SecretName, String);

impl std::str::FromStr for DeviceRead {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        const INVALID: &str =
            "expected secret=https://host/path with an exact, non-root path and no parameters";
        let (secret, raw) = value.split_once('=').ok_or(INVALID)?;
        let url = url::Url::parse(raw).map_err(|_| INVALID)?;
        if url.scheme() != "https"
            || url.path() == "/"
            || url.path().ends_with('/')
            || !url
                .path()
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b))
            || raw != format!("{}{}", url.origin().ascii_serialization(), url.path())
        {
            return Err(INVALID);
        }
        Ok(Self(secret.parse().map_err(|_| INVALID)?, raw.to_owned()))
    }
}

/// Enrol a Serve capability under a fresh name. No credential is generated.
///
/// # Errors
/// Refuses reused names, audit failure and database errors.
pub async fn add_device(
    pool: &PgPool,
    audit: &AuditLog,
    name: &AgentName,
) -> Result<(), AgentError> {
    add_device_with_reads(pool, audit, name, &[]).await
}

/// Enrol a new device with the operator's explicit GET allowlist.
///
/// # Errors
/// As for [`add_device`]. Duplicate entries abort the entire enrolment.
pub async fn add_device_with_reads(
    pool: &PgPool,
    audit: &AuditLog,
    name: &AgentName,
    reads: &[DeviceRead],
) -> Result<(), AgentError> {
    let transition = format!("device enrolment for {name}");
    record(
        audit,
        vec![AuditEvent::DeviceAdded {
            agent: name.clone(),
            reads: reads
                .iter()
                .map(|DeviceRead(secret, url)| format!("{secret}={url}"))
                .collect(),
        }],
        &transition,
    )
    .await?;
    let applied = async {
        let mut tx = begin(pool).await?;
        let result =
            sqlx::query("INSERT INTO agents(name, key_hash, created_at) VALUES ($1, $2, $3)")
                .bind(name.as_str())
                .bind(format!("device:{name}"))
                .bind(created_at()?)
                .execute(&mut *tx)
                .await;
        match result {
            Ok(_) => {}
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
                return Err(AgentError::AlreadyExists);
            }
            Err(e) => return Err(e.into()),
        }
        for DeviceRead(secret, url) in reads {
            sqlx::query("INSERT INTO device_reads(agent, secret, url) VALUES ($1,$2,$3)")
                .bind(name.as_str())
                .bind(secret.as_str())
                .bind(url)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }
    .await;
    note_if_not_applied(audit, &applied, &transition).await;
    applied
}

/// Create an agent and return its key. The key cannot be recovered later.
///
/// # Errors
///
/// [`AgentError::AlreadyExists`] if the name is taken, even by a revoked
/// agent; [`AgentError::Db`] on database failure; [`AgentError::Random`] if
/// no randomness is available.
pub async fn add(pool: &PgPool, name: &AgentName) -> Result<AgentKey, AgentError> {
    let key = AgentKey::generate()?;
    let result = sqlx::query(
        "INSERT INTO agents (name, auth_kind, key_hash, created_at) VALUES ($1, 'bearer', $2, $3)",
    )
    .bind(name.as_str())
    .bind(key_hash(key.expose()))
    .bind(created_at()?)
    .execute(pool)
    .await;
    match result {
        Ok(_) => Ok(key),
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => Err(AgentError::AlreadyExists),
        Err(e) => Err(e.into()),
    }
}

/// Create an agent, record [`AuditEvent::AgentAdded`], and return its key.
/// If the audit entry cannot be written, the agent is revoked at once so no
/// unaudited credential stays usable.
///
/// # Errors
/// Those of [`add`]; [`AgentError::Unaudited`] if the audit append failed
/// (the agent is revoked); [`AgentError::UnauditedNotRevoked`] if revoking it
/// failed too.
pub async fn add_audited(
    pool: &PgPool,
    audit: &AuditLog,
    name: &AgentName,
) -> Result<AgentKey, AgentError> {
    let key = add(pool, name).await?;
    let added = AuditEvent::AgentAdded {
        agent: name.clone(),
    };
    if let Err(audit_error) = audit.append(added).await {
        return Err(match revoke(pool, name, SystemClock.now()).await {
            Ok(()) => AgentError::Unaudited(audit_error),
            Err(revoke_error) => AgentError::UnauditedNotRevoked {
                audit: audit_error,
                revoke: Box::new(revoke_error),
            },
        });
    }
    Ok(key)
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

/// Create a key-signed agent registered with `key`, recording
/// [`AuditEvent::AgentAdded`] and [`AuditEvent::AgentKeySet`]. The agent
/// exists only if both entries were written.
///
/// # Errors
///
/// [`AgentError::AlreadyExists`] if the name is taken, even by a revoked
/// agent; [`AgentError::KeyInUse`] if another agent, revoked or not, has this key;
/// [`AgentError::Audit`] if the audit log could not be written (nothing is
/// created); [`AgentError::Db`] on database failure.
pub async fn add_key_audited(
    pool: &PgPool,
    audit: &AuditLog,
    name: &AgentName,
    key: &AgentPublicKey,
) -> Result<(), AgentError> {
    // Checked here so a refusal writes nothing, and again where it is stored.
    let mut conn = pool.acquire().await?;
    if let Some(owner) = other_key_owner(&mut conn, name, key).await? {
        return Err(AgentError::KeyInUse(owner));
    }
    let taken = sqlx::query("SELECT 1 FROM agents WHERE name = $1")
        .bind(name.as_str())
        .fetch_optional(&mut *conn)
        .await?;
    drop(conn);
    if taken.is_some() {
        return Err(AgentError::AlreadyExists);
    }
    let events = vec![
        AuditEvent::AgentAdded {
            agent: name.clone(),
        },
        AuditEvent::AgentKeySet {
            agent: name.clone(),
            fingerprint: key.fingerprint().to_owned(),
        },
    ];
    let transition = format!("creation of agent {name}");
    record(audit, events, &transition).await?;
    let applied: Result<(), AgentError> = async {
        let mut tx = begin(pool).await?;
        if let Some(owner) = other_key_owner(&mut tx, name, key).await? {
            return Err(AgentError::KeyInUse(owner));
        }
        let inserted = sqlx::query(
            "INSERT INTO agents (name, auth_kind, public_key, key_fingerprint, created_at) \
                         VALUES ($1, 'ssh-key', $2, $3, $4)",
        )
        .bind(name.as_str())
        .bind(key.openssh())
        .bind(key.fingerprint())
        .bind(created_at()?)
        .execute(&mut *tx)
        .await;
        match inserted {
            Ok(_) => {}
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
                return Err(AgentError::AlreadyExists);
            }
            Err(e) => return Err(e.into()),
        }
        tx.commit().await?;
        Ok(())
    }
    .await;
    note_if_not_applied(audit, &applied, &transition).await;
    applied
}

/// Switch an existing agent to signing with `key`, recording
/// [`AuditEvent::AgentKeySet`]. Its bearer key (if it had one) is deleted,
/// so it stops working at once. The change is made only if the audit entry
/// was written.
///
/// # Errors
///
/// [`AgentError::Unknown`] if no such agent exists; [`AgentError::Revoked`]
/// if it is revoked; [`AgentError::KeyInUse`] if another agent, revoked or not, has this key;
/// [`AgentError::Audit`] if the audit log could not be written (nothing is
/// changed); [`AgentError::Db`] on database failure.
pub async fn set_key_audited(
    pool: &PgPool,
    audit: &AuditLog,
    name: &AgentName,
    key: &AgentPublicKey,
) -> Result<(), AgentError> {
    // Checked here so a refusal writes nothing, and again where it is stored.
    let mut conn = pool.acquire().await?;
    check_can_set_key(&mut conn, name, key).await?;
    drop(conn);
    let event = AuditEvent::AgentKeySet {
        agent: name.clone(),
        fingerprint: key.fingerprint().to_owned(),
    };
    let transition = format!("key change of agent {name}");
    record(audit, vec![event], &transition).await?;
    let applied: Result<(), AgentError> = async {
        let mut tx = begin(pool).await?;
        check_can_set_key(&mut tx, name, key).await?;
        sqlx::query(
            "UPDATE agents SET auth_kind = 'ssh-key', key_hash = NULL, public_key = $1, \
                         key_fingerprint = $2 WHERE name = $3",
        )
        .bind(key.openssh())
        .bind(key.fingerprint())
        .bind(name.as_str())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
    .await;
    note_if_not_applied(audit, &applied, &transition).await;
    applied
}

/// Refuse switching agent `name` to `key` if it does not exist or is revoked, or
/// if another agent has the key.
async fn check_can_set_key(
    conn: &mut sqlx::PgConnection,
    name: &AgentName,
    key: &AgentPublicKey,
) -> Result<(), AgentError> {
    let revoked_at: Option<(Option<i64>, String)> =
        sqlx::query_as("SELECT revoked_at, auth_kind FROM agent_identities WHERE name = $1")
            .bind(name.as_str())
            .fetch_optional(&mut *conn)
            .await?;
    match revoked_at {
        None => return Err(AgentError::Unknown),
        Some((Some(_), _)) => return Err(AgentError::Revoked),
        Some((None, kind)) if kind == "device" => return Err(AgentError::Device),
        Some((None, _)) => {}
    }
    if let Some(owner) = other_key_owner(conn, name, key).await? {
        return Err(AgentError::KeyInUse(owner));
    }
    Ok(())
}

/// Resolve a presented bearer key to its agent. Key-signed agents have no
/// bearer key and are never resolved here.
///
/// # Errors
///
/// [`AgentError::Unknown`] if no agent has this key, [`AgentError::Revoked`]
/// if its agent is revoked.
pub async fn authenticate(pool: &PgPool, presented: &str) -> Result<AgentName, AgentError> {
    let row = sqlx::query(
        "SELECT name, revoked_at FROM agents WHERE auth_kind = 'bearer' AND key_hash = $1",
    )
    .bind(key_hash(presented))
    .fetch_optional(pool)
    .await?
    .ok_or(AgentError::Unknown)?;
    let revoked_at: Option<i64> = row.try_get("revoked_at")?;
    if revoked_at.is_some() {
        return Err(AgentError::Revoked);
    }
    let name: String = row.try_get("name")?;
    AgentName::try_from(name).map_err(|e| AgentError::Db(sqlx::Error::Decode(Box::new(e))))
}

/// The agent that signs with the key of this `fingerprint` (`SHA256:…`), and
/// that key. A key belongs to one agent.
///
/// # Errors
///
/// [`AgentError::Unknown`] if no agent has this key, [`AgentError::Revoked`]
/// if its agent is revoked; [`AgentError::Db`] on database failure or a stored
/// name or key that does not parse.
pub async fn signer(
    pool: &PgPool,
    fingerprint: &str,
) -> Result<(AgentName, PublicKey), AgentError> {
    let row = sqlx::query(
        "SELECT name, revoked_at, public_key FROM agents \
                 WHERE auth_kind = 'ssh-key' AND key_fingerprint = $1",
    )
    .bind(fingerprint)
    .fetch_optional(pool)
    .await?
    .ok_or(AgentError::Unknown)?;
    let revoked_at: Option<i64> = row.try_get("revoked_at")?;
    if revoked_at.is_some() {
        return Err(AgentError::Revoked);
    }
    let name: String = row.try_get("name")?;
    let name =
        AgentName::try_from(name).map_err(|e| AgentError::Db(sqlx::Error::Decode(Box::new(e))))?;
    let key: String = row.try_get("public_key")?;
    let key = PublicKey::from_openssh(&key)
        .map_err(|e| AgentError::Db(sqlx::Error::Decode(e.to_string().into())))?;
    Ok((name, key))
}

/// List all agents, oldest first.
///
/// # Errors
///
/// Fails on database error or a stored name that does not validate.
pub async fn list(pool: &PgPool) -> Result<Vec<AgentInfo>, AgentError> {
    let rows = sqlx::query(
        "SELECT name, created_at, revoked_at, auth_kind, key_fingerprint FROM agent_identities \
         ORDER BY created_at, name",
    )
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|row| {
            let name: String = row.try_get("name")?;
            let auth: String = row.try_get("auth_kind")?;
            Ok(AgentInfo {
                name: AgentName::try_from(name)
                    .map_err(|e| AgentError::Db(sqlx::Error::Decode(Box::new(e))))?,
                created_at: row.try_get("created_at")?,
                revoked_at: row.try_get("revoked_at")?,
                auth: AuthKind::from_stored(&auth)?,
                fingerprint: row.try_get("key_fingerprint")?,
            })
        })
        .collect()
}

/// Mark an agent's key revoked at `now` (unix seconds). Revoking an already
/// revoked agent keeps the original revocation time. Runs on any executor so
/// the cascade to the agent's requests and grants
/// ([`crate::requests::revoke_agent`]) can share its transaction.
///
/// # Errors
///
/// [`AgentError::Unknown`] if no such agent exists.
pub async fn revoke<'e, E>(executor: E, name: &AgentName, now: i64) -> Result<(), AgentError>
where
    E: PgExecutor<'e>,
{
    let result =
        sqlx::query("UPDATE agents SET revoked_at = COALESCE(revoked_at, $1) WHERE name = $2")
            .bind(now)
            .bind(name.as_str())
            .execute(executor)
            .await?;
    if result.rows_affected() == 0 {
        return Err(AgentError::Unknown);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{AgentKey, KEY_PREFIX, key_hash};

    #[test]
    fn generated_key_is_prefixed_base64url_of_32_bytes() {
        let key = AgentKey::generate().unwrap();
        let encoded = key.expose().strip_prefix(KEY_PREFIX).unwrap();
        assert_eq!(encoded.len(), 43);
        assert!(
            encoded
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
        let other = AgentKey::generate().unwrap();
        assert_ne!(key_hash(key.expose()), key_hash(other.expose()));
    }
}
