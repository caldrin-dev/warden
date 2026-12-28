//! The approver devices that the owner enrolled, as stored. A stored key is checked again
//! whenever it is read. `requests::approver_device` adds and removes them.

use std::error::Error;

use sha2::{Digest as _, Sha256};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row as _};
use warden_broker_proto::approver::DeviceKey;
use warden_broker_proto::{AppName, Id};

use super::ReceiptKey;
use super::device_key::CheckedDeviceKey;

/// An approver device that the broker trusts now.
pub(crate) struct ApproverDevice {
    /// Its ID.
    pub(crate) id: Id,
    /// Its key.
    pub(crate) key: CheckedDeviceKey,
    /// The app that carried its enrolment.
    pub(crate) app_id: Id,
    /// When it was enrolled, unix seconds.
    pub(crate) created_at: i64,
}

/// Listing entry for an approver device, also for one that was removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    /// Its ID.
    pub id: Id,
    /// What its app calls it.
    pub label: String,
    /// The app that carried its enrolment.
    pub app: AppName,
    /// Lowercase hex SHA-256 of its public key.
    pub key_sha256: String,
    /// The `SHA256:…` fingerprint of the receipt key it learned. It ended if that is not the
    /// broker's now.
    pub receipt_key: String,
    /// When it was enrolled, unix seconds.
    pub created_at: i64,
    /// Removal time, unix seconds, if removed.
    pub removed_at: Option<i64>,
}

fn damaged(cause: impl Into<Box<dyn Error + Send + Sync>>) -> sqlx::Error {
    sqlx::Error::Decode(cause.into())
}

/// The key in `row`, which is refused if it is no point on the curve.
fn read_key(row: &PgRow) -> Result<CheckedDeviceKey, sqlx::Error> {
    let bytes: Vec<u8> = row.try_get("public_key")?;
    let wire = DeviceKey::try_from(bytes.as_slice()).map_err(damaged)?;
    CheckedDeviceKey::try_from(wire).map_err(damaged)
}

fn read_id(row: &PgRow, column: &str) -> Result<Id, sqlx::Error> {
    Id::try_from(row.try_get::<String, _>(column)?).map_err(damaged)
}

/// The approver device `id`, or `None` if it is unknown, was removed, or learned another receipt
/// key than `receipt`: it could then verify nothing that the broker signs.
///
/// # Errors
/// Storage failures, and a stored value that does not parse.
pub(crate) async fn live(
    pool: &PgPool,
    id: &Id,
    receipt: &ReceiptKey,
) -> Result<Option<ApproverDevice>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT public_key, app_id, created_at FROM approver_devices
         WHERE id = $1 AND receipt_key = $2 AND removed_at IS NULL",
    )
    .bind(id.as_str())
    .bind(receipt.fingerprint())
    .fetch_optional(pool)
    .await?;
    row.map(|row| {
        Ok(ApproverDevice {
            id: id.clone(),
            key: read_key(&row)?,
            app_id: read_id(&row, "app_id")?,
            created_at: row.try_get("created_at")?,
        })
    })
    .transpose()
}

/// Every approver device, or only those whose enrolment the app `app_id` carried: those that are
/// not removed first, as they were enrolled, then the others, the last removed first.
///
/// # Errors
/// Storage failures, and a stored value that does not parse: a list without that approver device
/// would say that it is not trusted.
pub async fn list(pool: &PgPool, app_id: Option<&Id>) -> Result<Vec<DeviceInfo>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT device.id, device.label, device.public_key, device.receipt_key,
                device.created_at, device.removed_at, app.name AS app
         FROM approver_devices device JOIN trusted_apps app ON app.id = device.app_id
         WHERE $1::text IS NULL OR device.app_id = $1
         ORDER BY device.removed_at DESC NULLS FIRST, device.created_at, device.id",
    )
    .bind(app_id.map(Id::as_str))
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(DeviceInfo {
                id: read_id(row, "id")?,
                label: row.try_get("label")?,
                app: AppName::try_from(row.try_get::<String, _>("app")?).map_err(damaged)?,
                key_sha256: hex::encode(sha256(&read_key(row)?)),
                receipt_key: row.try_get("receipt_key")?,
                created_at: row.try_get("created_at")?,
                removed_at: row.try_get("removed_at")?,
            })
        })
        .collect()
}

/// SHA-256 of the 65 bytes of `key`.
pub(crate) fn sha256(key: &CheckedDeviceKey) -> [u8; 32] {
    Sha256::digest(key.wire().sec1()).into()
}
