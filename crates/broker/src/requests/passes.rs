//! A call of a trusted app whose command stopped waiting for the owner. The request waits on, marked as
//! left.

use sqlx::PgConnection;
use warden_broker_proto::Id;

use super::{RequestError, over_by};
use crate::audit::{AuditEvent, LaunchCallLeft};

/// Mark in the transaction of `conn` that the command behind the call of `request` stopped waiting at
/// `now`. Returns the audit entry for that, and `None` if the request is not of a trusted app, does not
/// wait any more or was left before. It expires when it would have.
///
/// # Errors
/// Storage failures.
pub(super) async fn mark_left(
    conn: &mut PgConnection,
    request: &Id,
    now: i64,
) -> Result<Option<AuditEvent>, RequestError> {
    let app: Option<String> = sqlx::query_scalar(
        "UPDATE requests SET left_at = $1 \
         WHERE id = $2 AND launcher_app IS NOT NULL AND status = 'pending' AND left_at IS NULL \
           AND expires_at > $3 \
         RETURNING launcher_app",
    )
    .bind(now)
    .bind(request.as_str())
    .bind(over_by(now))
    .fetch_optional(conn)
    .await?;
    let Some(app) = app else {
        return Ok(None);
    };
    Ok(Some(AuditEvent::LaunchCallLeft(LaunchCallLeft {
        app_id: id_of(app)?,
        request_id: request.clone(),
    })))
}

fn id_of(stored: String) -> Result<Id, RequestError> {
    let id = Id::try_from(stored);
    id.map_err(|_| RequestError::Corrupt("the ID of an app or a request cannot be read".to_owned()))
}
