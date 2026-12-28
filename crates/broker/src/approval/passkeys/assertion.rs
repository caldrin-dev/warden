//! From a verified assertion to a recorded decision.
//!
//! An assertion is verified before the transaction that records what it decided, and its
//! passkey can be removed in between. So a verified [`Assertion`] does not say which
//! passkey made it: a decision names its passkey, in the database or in the audit log, only
//! by a check, in the write transaction, that the passkey is still enrolled.

use sqlx::PgPool;

use crate::approver::proof::Approver;
use crate::audit::{AuditEvent, AuditLog};
use crate::requests::{RequestError, WriteTx, begin_recorded};

/// An assertion that verified. It authorises one decision, if its passkey is still
/// enrolled when that is recorded. A function that takes this, and not a
/// [`Proof`](crate::approver::Proof), is for what only a passkey can decide.
#[derive(Debug)]
pub struct Assertion {
    passkey_id: String,
}

/// Check that the passkey `id` is enrolled now that `tx` holds the write lock. Removing a
/// passkey takes that lock too, so it stays enrolled until the commit.
///
/// # Errors
/// [`RequestError::PasskeyRemoved`], and the caller must not commit `tx`; storage failures.
pub(crate) async fn check_enrolled(tx: &mut WriteTx, id: &str) -> Result<(), RequestError> {
    let found = sqlx::query("SELECT 1 FROM passkeys WHERE id = $1")
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?;
    if found.is_none() {
        tracing::warn!("a decision was refused: its passkey was removed meanwhile");
        return Err(RequestError::PasskeyRemoved);
    }
    Ok(())
}

impl Assertion {
    /// Only for an assertion by passkey `passkey_id` that has just been verified.
    pub(super) fn verified(passkey_id: String) -> Self {
        Self { passkey_id }
    }

    /// Only for [`Proof::begin_recorded`](crate::approver::Proof::begin_recorded), which checks
    /// that the passkey is still enrolled.
    pub(crate) fn into_approver(self) -> Approver {
        Approver::Passkey(self.passkey_id)
    }

    /// [`begin_recorded`] for a decision that only a passkey makes, whose entries are known
    /// before its transaction: `entries` makes them from the id of the passkey. Returns that id
    /// too.
    ///
    /// # Errors
    /// Nothing was changed: those of [`begin_recorded`] and of [`check_enrolled`].
    pub(crate) async fn begin_recorded(
        self,
        audit: &AuditLog,
        pool: &PgPool,
        entries: impl FnOnce(&str) -> Vec<AuditEvent>,
    ) -> Result<(WriteTx, String, Vec<AuditEvent>), RequestError> {
        let Self { passkey_id } = self;
        let events = entries(&passkey_id);
        let mut tx = begin_recorded(audit, pool, &events).await?;
        check_enrolled(&mut tx, &passkey_id).await?;
        Ok((tx, passkey_id, events))
    }

    /// An assertion by the passkey `id`, which is enrolled if it was not. It cannot sign:
    /// this is for tests that record a decision without a ceremony.
    ///
    /// # Panics
    /// If the passkey cannot be stored.
    #[cfg(feature = "testkit")]
    #[expect(clippy::expect_used, reason = "only tests call this")]
    pub async fn by_test_passkey(pool: &PgPool, id: &str) -> Self {
        sqlx::query(
            "INSERT INTO passkeys (id, label, credential, created_at) \
             VALUES ($1, 'test', '{}', 1) ON CONFLICT (id) DO NOTHING",
        )
        .bind(id)
        .execute(pool)
        .await
        .expect("enroll a test passkey");
        Self::verified(id.to_owned())
    }
}
