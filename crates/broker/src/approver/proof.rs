//! What proves that the owner approved something: their passkey, or an approver device that they
//! enrolled. The two end in the same approval, and nothing says which it was before the
//! transaction that records it found it still enrolled.

use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row as _};
use warden_broker_proto::approver::{Decision, UnixSeconds};
use warden_broker_proto::signing::Audience;
use warden_broker_proto::{AppName, AppRole, Id};

use super::challenge::{ApproverError, Challenge};
use super::device_key::signature_in;
use crate::approval::passkeys::{Assertion, check_enrolled};
use crate::audit::{AuditEvent, AuditLog};
use crate::identity::is_held;
use crate::requests::{Clock, RequestError, WriteTx, begin_recorded};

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

    /// This one, if it is enrolled now that `tx` holds the write lock. For an approver device, its
    /// app must be an approval screen too, by `clock`, which is read only now: waiting for the
    /// lock may have taken long.
    ///
    /// # Errors
    /// [`RequestError::PasskeyRemoved`], [`RequestError::ApproverDeviceRemoved`] or
    /// [`RequestError::NoApprovalScreen`], and the caller must not commit `tx`; storage failures.
    async fn still_enrolled(
        self,
        tx: &mut WriteTx,
        clock: &dyn Clock,
    ) -> Result<Enrolled, RequestError> {
        match &self {
            Self::Passkey(id) => check_enrolled(tx, id).await?,
            Self::Device(id) => {
                let found = sqlx::query(
                    "SELECT app_id FROM approver_devices WHERE id = $1 AND removed_at IS NULL",
                )
                .bind(id.as_str())
                .fetch_optional(&mut **tx)
                .await?;
                let Some(row) = found else {
                    tracing::warn!("a decision was refused: its approver device was removed");
                    return Err(RequestError::ApproverDeviceRemoved);
                };
                let app: String = row.try_get("app_id")?;
                let app = Id::try_from(app).map_err(|e| sqlx::Error::Decode(e.into()))?;
                if !is_held(&mut **tx, &app, AppRole::ApprovalScreen, clock.now()).await? {
                    tracing::warn!("a decision was refused: its app is no approval screen");
                    return Err(RequestError::NoApprovalScreen);
                }
            }
        }
        Ok(Enrolled { approver: self })
    }
}

/// Who authorises the change of a write transaction. Removing a passkey, an approver device or a
/// role of its app takes the write lock, which that transaction holds, so it stays enrolled until
/// the commit.
pub(crate) struct Enrolled {
    approver: Approver,
}

impl Enrolled {
    pub(crate) const fn approver(&self) -> &Approver {
        &self.approver
    }
}

/// How far the time that an approver device signed at can be from the broker's, in seconds,
/// before or after it.
const MAX_SKEW_SECS: u64 = 30;

/// The decision that the approver device of `challenge` signed, with the proof that it did, which
/// the app `app` carried. `signed_at` is when it signed, by its own word, and `signature` is that
/// of the message, as it was sent. The message is made here, from what the broker kept with the
/// challenge, so whoever carried the decision had no say in it.
///
/// This checks nothing that can have changed since the challenge: neither the approver device nor
/// the request.
///
/// # Errors
/// [`ApproverError::Stale`] if `signed_at` is more than [`MAX_SKEW_SECS`] from `now`, and
/// [`ApproverError::BadSignature`].
pub(crate) fn verify<'a>(
    challenge: &'a Challenge,
    app: AppName,
    (signed_at, signature): (i64, &str),
    audience: &'a Audience,
    now: i64,
) -> Result<(Decision<'a>, DeviceProof), ApproverError> {
    if now.abs_diff(signed_at) > MAX_SKEW_SECS {
        return Err(ApproverError::Stale);
    }
    let Challenge { chosen, value, .. } = challenge;
    let decision = Decision {
        audience,
        device: &chosen.device.id,
        request: &chosen.request,
        fingerprint: &chosen.fingerprint,
        destination: chosen.destination,
        window: chosen.window,
        scope: chosen.scope,
        display_sha256: chosen.display_sha256,
        challenge: *value,
        // No time before 1970 can be written in a decision.
        signed_at: UnixSeconds::try_from(signed_at).map_err(|_| ApproverError::Stale)?,
    };
    let message = decision.message();
    let bytes = signature_in(signature).ok_or(ApproverError::BadSignature)?;
    if !chosen.device.key.verifies(&message, &bytes) {
        return Err(ApproverError::BadSignature);
    }
    let (device, request) = (chosen.device.id.clone(), chosen.request.clone());
    let proof = DeviceProof::verified(device, app, request, message, signature.to_owned());
    Ok((decision, proof))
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
    /// was, by the approval screen `phone-app`. Nothing was signed: this is for tests that record
    /// a decision without a ceremony.
    ///
    /// # Panics
    /// If the approver device cannot be stored, or no request is there to name as the one that
    /// gave the app its role.
    #[cfg(feature = "testkit")]
    #[expect(clippy::expect_used, reason = "only tests call this")]
    pub async fn by_test_device(pool: &PgPool, device: &Id, request: &Id) -> Self {
        sqlx::raw_sql(
            "INSERT INTO trusted_apps (id, name, public_key, key_fingerprint, created_at)
             VALUES (repeat('5', 32), 'phone-app', 'none', 'none', 1) ON CONFLICT DO NOTHING;
             INSERT INTO trusted_app_roles
                 (request_id, app_id, role, passkey_id, approved_at, ends_at)
             SELECT (SELECT id FROM requests WHERE id NOT IN
                         (SELECT request_id FROM trusted_app_roles) LIMIT 1),
                    repeat('5', 32), 'approval_screen', 'none', 1, 253402300000
             WHERE NOT EXISTS (SELECT 1 FROM trusted_app_roles WHERE app_id = repeat('5', 32))",
        )
        .execute(pool)
        .await
        .expect("store a test app and its role");
        let key = crate::testkit::SoftDevice::new().public();
        sqlx::query(
            "INSERT INTO approver_devices
                 (id, kind, label, public_key, receipt_key, app_id, passkey_id, created_at)
             VALUES ($1, 'phone', 'test', $2, 'none', repeat('5', 32), 'none', 1)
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
    /// Nothing was changed: those of [`begin_recorded`], and [`RequestError::PasskeyRemoved`],
    /// [`RequestError::ApproverDeviceRemoved`] or [`RequestError::NoApprovalScreen`].
    pub(crate) async fn begin_recorded(
        self,
        (audit, pool): (&AuditLog, &PgPool),
        clock: &dyn Clock,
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
        let enrolled = approver.still_enrolled(&mut tx, clock).await?;
        Ok((tx, enrolled, events))
    }
}
