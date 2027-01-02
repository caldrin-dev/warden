//! The keys of the service, in its state directory: one directory for each deployment, named by
//! its ID. They are made once, at the first start of a deployment. Each phone pins them, so lost
//! ones are never made again: a new key would look like an attack.
//!
//! What a crash leaves, step by step:
//!
//! - Before the new directory has its name, a `.new-*` directory. It was never used, and the next
//!   start removes it.
//! - Once it has its name, and before the database has its fingerprints, a directory without a row.
//!   The next start checks the files and adds the row with its entry, which are one transaction.
//! - While the directory of a former deployment is deleted, what is left of it under the same
//!   name. The next start deletes that, with another entry.
//!
//! The [mark] is beside the keys. It is made with them, so a directory without one
//! lost it.

use std::fmt;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::encoding::AsDer as _;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use ssh_key::{Algorithm, PrivateKey};
use tokio::time::timeout;
use warden_broker_proto::Id;
use zeroize::Zeroizing;

use self::files::StateDirectory;
use super::mark;
use crate::approver::ReceiptKey;
use crate::audit::{
    AuditError, AuditEvent, AuditLog, FormerSecretsRemoving, Position, ServiceKeysMade,
};
use crate::requests::{begin, commit_recorded};
use crate::store::Deployment;

pub(super) mod files;

/// How long one query may take.
const QUERY_TAKES: Duration = Duration::from_secs(10);

/// The keys of this service. `Debug` shows the fingerprints alone.
#[derive(Debug)]
pub struct Keys {
    receipt: ReceiptKey,
    listener: ListenerKey,
}

impl Keys {
    /// The fingerprint of the key that signs what warden tells a phone (`SHA256:…`).
    #[must_use]
    pub fn receipt_fingerprint(&self) -> &str {
        self.receipt.fingerprint()
    }

    /// The fingerprint of the key of the TLS listener: the SHA-256 of its
    /// `SubjectPublicKeyInfo`, in hex, which a phone computes from the certificate.
    #[must_use]
    pub fn listener_fingerprint(&self) -> &str {
        &self.listener.fingerprint
    }

    /// The key of the TLS listener.
    #[must_use]
    pub const fn listener(&self) -> &ListenerKey {
        &self.listener
    }

    /// The keys in the content of the two files.
    fn parse(receipt: &[u8], listener: Zeroizing<Vec<u8>>) -> Result<Self, KeysError> {
        let receipt = PrivateKey::from_openssh(receipt)
            .ok()
            .filter(|key| !key.is_encrypted() && key.algorithm() == Algorithm::Ed25519)
            .map(ReceiptKey::new)
            .ok_or(KeysError::Lost(
                "receipt.key does not hold an OpenSSH Ed25519 key",
            ))?;
        let listener = ListenerKey::parse(listener).ok_or(KeysError::Lost(
            "listener.key does not hold a PKCS#8 key for ECDSA P-256",
        ))?;
        Ok(Self { receipt, listener })
    }

    fn fingerprints(&self) -> Fingerprints {
        Fingerprints {
            receipt: self.receipt_fingerprint().to_owned(),
            listener: self.listener_fingerprint().to_owned(),
        }
    }
}

/// The key of the TLS listener: ECDSA P-256. It holds PKCS#8 in memory that is wiped.
pub struct ListenerKey {
    pkcs8: Zeroizing<Vec<u8>>,
    fingerprint: String,
}

impl fmt::Debug for ListenerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListenerKey")
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl ListenerKey {
    /// For the TLS listener of the next part.
    #[must_use]
    pub fn pkcs8(&self) -> &[u8] {
        &self.pkcs8
    }

    /// `None` if `pkcs8` is no such key.
    fn parse(pkcs8: Zeroizing<Vec<u8>>) -> Option<Self> {
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8).ok()?;
        let info = pair.public_key().as_der().ok()?;
        let fingerprint = hex::encode(Sha256::digest(info.as_ref()));
        Some(Self { pkcs8, fingerprint })
    }
}

/// What a row of `warden_standalone.service_keys` says of the keys.
#[derive(PartialEq, Eq)]
struct Fingerprints {
    receipt: String,
    listener: String,
}

/// What is wrong with a file or directory of the service that can be corrected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fault {
    says: &'static str,
    remedy: Remedy,
}

/// What helps against a [`Fault`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Remedy {
    /// To correct it, and no more.
    Correct,
    /// To correct it. But another user could read a key, which stays in use.
    MayBeCopied,
    /// To make the state directory, or to bring it back. Whether keys were in it is not known.
    BringBack,
}

impl Fault {
    const fn new(says: &'static str, remedy: Remedy) -> Self {
        Self { says, remedy }
    }

    pub(super) const fn remedy(self) -> Remedy {
        self.remedy
    }
}

/// One that only has to be corrected.
impl From<&'static str> for Fault {
    fn from(says: &'static str) -> Self {
        Self::new(says, Remedy::Correct)
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.says)
    }
}

/// The former deployments whose deletion this process has put in the log. Each has how far the log
/// had come right after its entry: the entry counts only for a log that still holds it. `None` until
/// that could be read.
#[derive(Debug, Default)]
pub struct Announced(Vec<(Id, Option<Position>)>);

/// Why there are no keys. No text has a path, or anything from a file.
#[derive(Debug, thiserror::Error)]
pub enum KeysError {
    /// A file or directory is not as the service needs it, which can be corrected. No key is known
    /// to be lost.
    #[error("{0}")]
    Refused(Fault),
    /// The keys of this deployment are missing, damaged or others than it had, or the mark beside
    /// them is missing or damaged. Only a backup brings them back, and without one warden has to
    /// be started over.
    #[error("{0}")]
    Lost(&'static str),
    /// The database does not hold the mark.
    #[error(
        "the database does not hold all that this service saw in it, as after a restore from an \
         older copy"
    )]
    Restored,
    /// The state directory has the keys of a deployment that the database does not know.
    #[error(
        "the state directory has the keys of the deployment {0}, which the database does not know"
    )]
    Unknown(Id),
    /// The database failed.
    #[error("the database failed: {0}")]
    Database(#[from] sqlx::Error),
    /// The audit log did not take the entry, so nothing was done that needs one.
    #[error(transparent)]
    Audit(#[from] AuditError),
    /// Reading or writing in the state directory failed, which can pass.
    #[error("reading or writing in the state directory failed: {}", .0.kind())]
    Files(io::Error),
}

/// Load the keys of `deployment`, or make them if the service never had any. Before that, delete
/// the secrets of each deployment that was started over. The caller holds the lease of
/// `deployment`, so nobody else does this at the same time.
///
/// Each former deployment gets one entry from a process, which `announced` is for, also where the
/// deletion fails and every try begins it again.
///
/// Where there are keys, the database must hold the mark beside them before anything is deleted,
/// added or loaded. At the end the mark is moved on.
///
/// # Errors
/// As [`KeysError`] says. No key was made in place of a lost one. A key that was made is used only
/// once the database has its fingerprint and the audit log its entry, and the next call goes on
/// from what this one left.
pub async fn open(
    state_dir: &Path,
    deployment: &Deployment,
    pool: &PgPool,
    audit: &AuditLog,
    announced: &mut Announced,
) -> Result<Keys, KeysError> {
    let path = state_dir.to_owned();
    let state = Arc::new(blocking(move || StateDirectory::open(&path)).await?);
    let there = on(&state, StateDirectory::deployments).await?;
    let own = deployment.id();
    let started_over = started_over(pool).await?;
    let former: Vec<_> = there.iter().filter(|id| *id != own).collect();
    // Before anything is deleted: a database that does not know one of them may be the wrong one.
    if let Some(unknown) = former.iter().find(|id| !started_over.contains(id)) {
        return Err(KeysError::Unknown((*unknown).clone()));
    }
    let is_there = there.contains(own);
    // Nor is anything deleted on the word of one that was restored.
    if is_there {
        let id = own.clone();
        let mark = on(&state, move |state| state.own(&id)?.mark()).await?;
        if !mark::holds(pool, &mark).await? {
            return Err(KeysError::Restored);
        }
    }
    on(&state, StateDirectory::remove_unfinished).await?;
    for id in former {
        let remove = StateDirectory::remove_former;
        forget(&state, id.clone(), pool, audit, announced, remove).await?;
    }

    let stored = stored(pool, own).await?;
    // Keys that are known and not there are lost, and to load them says so.
    let is_known = stored.is_some();
    let first_mark = if is_known || is_there {
        None
    } else {
        Some(mark::position(pool).await?)
    };
    let id = own.clone();
    // Also new ones are read back, so that the row is about what the disk has.
    let keys = on(&state, move |state| {
        if let Some(mark) = first_mark {
            state.make(&id, &mark)?;
        }
        if !is_known {
            state.sync()?;
        }
        state.own(&id)?.keys()
    })
    .await?;
    let found = keys.fingerprints();
    match stored {
        Some(stored) if stored == found => {}
        Some(_) => {
            return Err(KeysError::Lost(
                "the keys in the state directory are others than this deployment had",
            ));
        }
        None => record(own, found, pool, audit).await?,
    }
    mark::advance(state_dir, deployment, pool).await?;
    Ok(keys)
}

/// Whether `state_dir` holds the keys of any deployment. No database is asked. This blocks.
pub(crate) fn has_any(state_dir: &Path) -> Result<bool, KeysError> {
    let there = StateDirectory::open(state_dir)?.deployments()?;
    Ok(!there.is_empty())
}

/// [`has_any`], for a caller that may not block.
pub(crate) async fn are_there(state_dir: &Path) -> Result<bool, KeysError> {
    let path = state_dir.to_owned();
    blocking(move || has_any(&path)).await
}

/// Delete the secrets of the deployment `id`, which was started over, once the log says so. That is
/// once for each ID in this process, which `announced` has from then on, and once more if the
/// database was restored from before that entry. `remove` is [`StateDirectory::remove_former`], but
/// in a test.
async fn forget(
    state: &Arc<StateDirectory>,
    id: Id,
    pool: &PgPool,
    audit: &AuditLog,
    announced: &mut Announced,
    remove: impl FnOnce(&StateDirectory, &Id) -> Result<(), KeysError> + Send + 'static,
) -> Result<(), KeysError> {
    let former = id.clone();
    // What the service would not delete is refused before the entry, which would not be true.
    on(state, move |state| state.check_former(&former)).await?;
    let entry = announced.0.iter().find(|(known, _)| *known == id);
    let has_entry = match entry {
        Some((_, Some(position))) => mark::holds(pool, position).await?,
        // It was just added, and only its place is not known yet.
        Some((_, None)) => true,
        None => false,
    };
    if !has_entry {
        announced.0.retain(|(known, _)| *known != id);
        let event = FormerSecretsRemoving {
            deployment: id.clone(),
        };
        audit
            .append(AuditEvent::FormerSecretsRemoving(event))
            .await?;
        announced.0.push((id.clone(), None));
    }
    for (known, position) in &mut announced.0 {
        if *known == id && position.is_none() {
            *position = Some(mark::position(pool).await?);
        }
    }
    on(state, move |state| remove(state, &id)).await
}

/// Store the fingerprints `found` of the keys of `deployment`, with the entry that says so.
async fn record(
    deployment: &Id,
    found: Fingerprints,
    pool: &PgPool,
    audit: &AuditLog,
) -> Result<(), KeysError> {
    let mut tx = begin(pool).await?;
    sqlx::query(
        "INSERT INTO warden_standalone.service_keys \
             (deployment, receipt_key, listener_key, made_at) VALUES ($1, $2, $3, $4)",
    )
    .bind(deployment.as_str())
    .bind(&found.receipt)
    .bind(&found.listener)
    .bind(audit.now())
    .execute(&mut *tx)
    .await?;
    let made = ServiceKeysMade {
        receipt_key: found.receipt,
        listener_key: found.listener,
    };
    commit_recorded(audit, tx, vec![AuditEvent::ServiceKeysMade(made)]).await?;
    Ok(())
}

/// The fingerprints of the keys that `deployment` had, if it ever had any.
async fn stored(pool: &PgPool, deployment: &Id) -> Result<Option<Fingerprints>, sqlx::Error> {
    let row: Option<(String, String)> = in_time(
        sqlx::query_as(
            "SELECT receipt_key, listener_key FROM warden_standalone.service_keys \
             WHERE deployment = $1",
        )
        .bind(deployment.as_str())
        .fetch_optional(pool),
    )
    .await?;
    Ok(row.map(|(receipt, listener)| Fingerprints { receipt, listener }))
}

/// The deployments that were started over.
async fn started_over(pool: &PgPool) -> Result<Vec<Id>, sqlx::Error> {
    let ids: Vec<String> = in_time(
        sqlx::query_scalar(
            "SELECT id FROM warden_standalone.deployments WHERE started_over_at IS NOT NULL",
        )
        .fetch_all(pool),
    )
    .await?;
    // The table takes nothing else. What is no ID names no directory either.
    Ok(ids
        .into_iter()
        .filter_map(|id| Id::try_from(id).ok())
        .collect())
}

async fn in_time<T>(query: impl Future<Output = Result<T, sqlx::Error>>) -> Result<T, sqlx::Error> {
    timeout(QUERY_TAKES, query)
        .await
        .unwrap_or_else(|_| Err(sqlx::Error::Io(io::ErrorKind::TimedOut.into())))
}

/// Do `work` on `state`, off the threads that answer.
async fn on<T: Send + 'static>(
    state: &Arc<StateDirectory>,
    work: impl FnOnce(&StateDirectory) -> Result<T, KeysError> + Send + 'static,
) -> Result<T, KeysError> {
    let state = Arc::clone(state);
    blocking(move || work(&state)).await
}

/// Do `work`, which blocks, off the threads that answer.
pub(super) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, KeysError> + Send + 'static,
) -> Result<T, KeysError> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|error| Err(KeysError::Files(io::Error::other(error))))
}

/// The content of the files of two new keys: that of the receipt key, and that of the listener's.
fn new_files() -> Result<(Zeroizing<String>, impl AsRef<[u8]>), KeysError> {
    let receipt = ReceiptKey::generate()
        .and_then(|key| key.file_content())
        .map_err(|_| not_made())?;
    let listener =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
            .map_err(|_| not_made())?;
    Ok((receipt, listener))
}

/// The system gave no random numbers.
fn not_made() -> KeysError {
    KeysError::Files(io::Error::other("no key could be made"))
}

#[cfg(test)]
mod tests;
