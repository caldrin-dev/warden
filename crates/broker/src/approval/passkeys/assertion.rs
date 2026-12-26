//! From a verified assertion to a recorded decision.
//!
//! An assertion is verified before the transaction that records what it decided, and its
//! passkey can be removed in between. So a verified [`Assertion`] does not say which
//! passkey made it: that comes only out of a check, in the write transaction, that the
//! passkey is still enrolled. A decision cannot name its passkey, in the database or in
//! the audit log, without that check.

use sqlx::PgPool;

use crate::audit::{AuditEvent, AuditLog};
use crate::requests::{RequestError, WriteTx, begin_recorded};

/// An assertion that verified. It authorises one decision, if its passkey is still
/// enrolled when that is recorded.
#[derive(Debug)]
pub struct Assertion {
    passkey_id: String,
}

/// The passkey that authorises the change of a write transaction. Removing a passkey takes
/// the write lock, which that transaction holds, so it stays enrolled until the commit.
pub(crate) struct Enrolled {
    passkey_id: String,
}

impl Enrolled {
    pub(crate) fn id(&self) -> &str {
        &self.passkey_id
    }
}

impl Assertion {
    /// Only for an assertion by passkey `passkey_id` that has just been verified.
    pub(super) fn verified(passkey_id: String) -> Self {
        Self { passkey_id }
    }

    /// The passkey, if it is enrolled now that `tx` holds the write lock.
    ///
    /// # Errors
    /// [`RequestError::PasskeyRemoved`], and the caller must not commit `tx`; storage
    /// failures.
    pub(crate) async fn still_enrolled(self, tx: &mut WriteTx) -> Result<Enrolled, RequestError> {
        let Self { passkey_id } = self;
        let found = sqlx::query("SELECT 1 FROM passkeys WHERE id = $1")
            .bind(&passkey_id)
            .fetch_optional(&mut **tx)
            .await?;
        if found.is_none() {
            tracing::warn!("a decision was refused: its passkey was removed meanwhile");
            return Err(RequestError::PasskeyRemoved);
        }
        Ok(Enrolled { passkey_id })
    }

    /// [`begin_recorded`] for a decision whose entries are known before its transaction:
    /// `entries` makes them from the id of the passkey.
    ///
    /// # Errors
    /// Nothing was changed: those of [`begin_recorded`] and of
    /// [`Assertion::still_enrolled`].
    pub(crate) async fn begin_recorded(
        self,
        audit: &AuditLog,
        pool: &PgPool,
        entries: impl FnOnce(&str) -> Vec<AuditEvent>,
    ) -> Result<(WriteTx, Enrolled, Vec<AuditEvent>), RequestError> {
        let events = entries(&self.passkey_id);
        let mut tx = begin_recorded(audit, pool, &events).await?;
        let passkey = self.still_enrolled(&mut tx).await?;
        Ok((tx, passkey, events))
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
