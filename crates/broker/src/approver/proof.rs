//! What proves that the owner approved something: their passkey, or an approver device that they
//! enrolled. The two end in the same approval, and nothing says which it was before the
//! transaction that records it found it still enrolled.

use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row as _};
use warden_broker_proto::{AppName, Id};

use crate::approval::passkeys::{Assertion, check_enrolled};
use crate::audit::{AuditEvent, AuditLog};
use crate::requests::{RequestError, WriteTx, begin_recorded};

/// Who stands behind an approval, a rule or a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Approver {
    /// The passkey with this id.
    Passkey(String),
    /// The approver device with this id.
    Device(Id),
}

impl Approver {
    /// The passkey, for the column or the field that names one.
    pub(crate) fn passkey_id(&self) -> Option<&str> {
        match self {
            Self::Passkey(id) => Some(id),
            Self::Device(_) => None,
        }
    }

    /// The approver device, for the column or the field that names one.
    pub(crate) const fn device_id(&self) -> Option<&Id> {
        match self {
            Self::Passkey(_) => None,
            Self::Device(id) => Some(id),
        }
    }

    /// From the columns `passkey_id` and `approver_device_id` of `row`.
    ///
    /// # Errors
    /// Unless it has exactly one of them, which the database checks too.
    pub(crate) fn stored(row: &PgRow) -> Result<Self, sqlx::Error> {
        let passkey: Option<String> = row.try_get("passkey_id")?;
        let device: Option<String> = row.try_get("approver_device_id")?;
        match (passkey, device) {
            (Some(id), None) => Ok(Self::Passkey(id)),
            (None, Some(id)) => {
                let id = Id::try_from(id).map_err(|e| sqlx::Error::Decode(e.into()))?;
                Ok(Self::Device(id))
            }
            _ => Err(sqlx::Error::Decode("not one approver".into())),
        }
    }

    /// This one, if it is enrolled now that `tx` holds the write lock.
    ///
    /// # Errors
    /// [`RequestError::PasskeyRemoved`] or [`RequestError::ApproverDeviceRemoved`], and the caller
    /// must not commit `tx`; storage failures.
    async fn still_enrolled(self, tx: &mut WriteTx) -> Result<Enrolled, RequestError> {
        match &self {
            Self::Passkey(id) => check_enrolled(tx, id).await?,
            Self::Device(id) => {
                let found = sqlx::query(
                    "SELECT 1 FROM approver_devices WHERE id = $1 AND removed_at IS NULL",
                )
                .bind(id.as_str())
                .fetch_optional(&mut **tx)
                .await?;
                if found.is_none() {
                    tracing::warn!("a decision was refused: its approver device was removed");
                    return Err(RequestError::ApproverDeviceRemoved);
                }
            }
        }
        Ok(Enrolled { approver: self })
    }
}

/// Who authorises the change of a write transaction. Removing a passkey or an approver device
/// takes the write lock, which that transaction holds, so it stays enrolled until the commit.
pub(crate) struct Enrolled {
    approver: Approver,
}

impl Enrolled {
    pub(crate) const fn approver(&self) -> &Approver {
        &self.approver
    }
}

/// The signature of an approver device under one decision, which verified.
#[derive(Debug)]
pub struct DeviceProof {
    device: Id,
    /// The app that carried the decision.
    app: AppName,
    /// The request that the decision approves.
    request: Id,
    /// The text that was signed.
    message: String,
    /// The signature, base64.
    signature: String,
}

impl DeviceProof {
    /// Only for a signature by the approver device `device` that has just been verified.
    #[cfg_attr(
        not(feature = "testkit"),
        expect(
            dead_code,
            reason = "called by the check of a signature, which comes next"
        )
    )]
    const fn verified(
        device: Id,
        app: AppName,
        request: Id,
        message: String,
        signature: String,
    ) -> Self {
        Self {
            device,
            app,
            request,
            message,
            signature,
        }
    }

    /// The entry that keeps what was signed.
    fn entry(self) -> (Approver, AuditEvent) {
        let decision = AuditEvent::DeviceDecision {
            id: self.request,
            device_id: self.device.clone(),
            app: self.app,
            message: self.message,
            signature: self.signature,
        };
        (Approver::Device(self.device), decision)
    }

    /// A decision about `request` by the approver device `device`, which is enrolled if it never
    /// was, by the app `phone-app`. Nothing was signed: this is for tests that record a decision
    /// without a ceremony.
    ///
    /// # Panics
    /// If the approver device cannot be stored.
    #[cfg(feature = "testkit")]
    #[expect(clippy::expect_used, reason = "only tests call this")]
    pub async fn by_test_device(pool: &PgPool, device: &Id, request: &Id) -> Self {
        sqlx::query(
            "INSERT INTO trusted_apps (id, name, public_key, key_fingerprint, created_at)
             VALUES ('phone-app', 'phone-app', 'none', 'none', 1) ON CONFLICT DO NOTHING",
        )
        .execute(pool)
        .await
        .expect("store a test app");
        let key = crate::testkit::SoftDevice::new().public();
        sqlx::query(
            "INSERT INTO approver_devices
                 (id, kind, label, public_key, receipt_key, app_id, passkey_id, created_at)
             VALUES ($1, 'phone', 'test', $2, 'none', 'phone-app', 'none', 1)
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(device.as_str())
        .bind(key.sec1().as_slice())
        .execute(pool)
        .await
        .expect("enroll a test approver device");
        Self::verified(
            device.clone(),
            "phone-app".parse().expect("an app name"),
            request.clone(),
            "what was signed\n".to_owned(),
            "its signature".to_owned(),
        )
    }
}

/// What authorises one approval, if whoever gave it is still enrolled when that is recorded.
#[derive(Debug)]
pub enum Proof {
    /// The owner's passkey, which can approve everything.
    Passkey(Assertion),
    /// An approver device, which cannot approve what [`RequestError::PasskeyOnly`] refuses.
    Device(DeviceProof),
}

impl From<Assertion> for Proof {
    fn from(assertion: Assertion) -> Self {
        Self::Passkey(assertion)
    }
}

impl From<DeviceProof> for Proof {
    fn from(proof: DeviceProof) -> Self {
        Self::Device(proof)
    }
}

impl Proof {
    /// Refuse an approver device, for what only the passkey approves, and one that decided about
    /// another request than `request`.
    ///
    /// # Errors
    /// [`RequestError::PasskeyOnly`] if `only_passkey`; [`RequestError::Internal`].
    pub(crate) fn check_device(
        &self,
        request: &Id,
        only_passkey: impl FnOnce() -> bool,
    ) -> Result<(), RequestError> {
        let Self::Device(proof) = self else {
            return Ok(());
        };
        if only_passkey() {
            return Err(RequestError::PasskeyOnly);
        }
        if proof.request != *request {
            return Err(RequestError::Internal("a decision about another request"));
        }
        Ok(())
    }

    /// [`begin_recorded`] for a decision whose entries are known before its transaction:
    /// `entries` makes them from who approved. Before them comes what an approver device signed.
    ///
    /// # Errors
    /// Nothing was changed: those of [`begin_recorded`], and [`RequestError::PasskeyRemoved`] or
    /// [`RequestError::ApproverDeviceRemoved`].
    pub(crate) async fn begin_recorded(
        self,
        audit: &AuditLog,
        pool: &PgPool,
        entries: impl FnOnce(&Approver) -> Vec<AuditEvent>,
    ) -> Result<(WriteTx, Enrolled, Vec<AuditEvent>), RequestError> {
        let (approver, mut events) = match self {
            Self::Passkey(assertion) => (assertion.into_approver(), Vec::new()),
            Self::Device(proof) => {
                let (approver, decision) = proof.entry();
                (approver, vec![decision])
            }
        };
        events.extend(entries(&approver));
        let mut tx = begin_recorded(audit, pool, &events).await?;
        let enrolled = approver.still_enrolled(&mut tx).await?;
        Ok((tx, enrolled, events))
    }
}
