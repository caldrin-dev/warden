//! What an approval screen is told of the calls that the launches of its app ask the owner for
//! (`docs/approver-devices.md`). There is one row for each call that had to wait, stored with its
//! request. There is no log of events: what is open now is all that a new stream needs.

use sqlx::postgres::PgRow;
use sqlx::{PgConnection, PgPool, Row as _};
use warden_broker_proto::Id;
use warden_broker_proto::approver::asks::{AckedEvent, AskEnd, AskScope, EndedAsk};
use warden_broker_proto::launch::ToolName;
use warden_broker_proto::launch::call::CallAccess;
use warden_broker_proto::operation::Principal;

use crate::operation::principal;
use crate::requests::automatic::{ReachKind, reach_of};
use crate::requests::{RequestError, parse};

/// How long the end of an ask is told if nobody acknowledges it, in seconds.
const TOLD_FOR: i64 = 7 * 86_400;

/// How long an approval screen has to acknowledge an ask before the broker rings, in seconds.
pub(crate) const ACK_WITHIN_SECS: i64 = 10;

/// Store, in the transaction that stores the call `request` of `app` at `now`, that it asks the owner.
/// With `is_screened` the broker does not ring now, and [`claim_due`] finds it after
/// [`ACK_WITHIN_SECS`] unless a screen acknowledged it.
///
/// # Errors
/// Storage failures.
pub(crate) async fn store(
    conn: &mut PgConnection,
    request: &Id,
    app: &Id,
    now: i64,
    is_screened: bool,
) -> Result<(), sqlx::Error> {
    let ring_at = if is_screened {
        now.saturating_add(ACK_WITHIN_SECS)
    } else {
        now
    };
    sqlx::query(
        "INSERT INTO launch_asks (request_id, launcher_app, ring_at, rung_at) VALUES ($1, $2, $3, $4)",
    )
    .bind(request.as_str())
    .bind(app.as_str())
    .bind(ring_at)
    .bind((!is_screened).then_some(now))
    .execute(conn)
    .await?;
    Ok(())
}

/// Claim for ringing each waiting ask that nobody acknowledged and that is due at `now`, or with
/// `all` each that nobody acknowledged. None is returned twice.
///
/// # Errors
/// Storage failures.
pub(crate) async fn claim_due(pool: &PgPool, now: i64, all: bool) -> Result<Vec<Id>, sqlx::Error> {
    let rows = sqlx::query(
        "UPDATE launch_asks a SET rung_at = $1 FROM requests r
         WHERE a.rung_at IS NULL AND a.acknowledged_at IS NULL AND (a.ring_at <= $1 OR $2)
             AND r.id = a.request_id AND r.status = 'pending'
         RETURNING a.request_id",
    )
    .bind(now)
    .bind(all)
    .fetch_all(pool)
    .await?;
    let mut due = Vec::with_capacity(rows.len());
    for row in &rows {
        // A damaged one is left out, so that it does not take the ring of the others.
        match parse::<Id>(row, "request_id") {
            Ok(request) => due.push(request),
            Err(e) => tracing::warn!(error = %e, "an ask cannot be read, so it is not rung for"),
        }
    }
    Ok(due)
}

/// Why an acknowledgement is refused.
pub(crate) enum NotAcked {
    /// The app has no such ask.
    NotFound,
    /// It names the end of an ask that waits.
    Waits,
}

/// Store at `now` that `app` has the `event` of its ask `request`. That decides nothing about the
/// request, and only the first one counts. Returns whether this is why the broker will not ring.
///
/// # Errors
/// Storage failures.
pub(crate) async fn acknowledge(
    pool: &PgPool,
    (app, request): (&Id, &Id),
    event: AckedEvent,
    now: i64,
) -> Result<Result<bool, NotAcked>, sqlx::Error> {
    // An ask that is over keeps when it was acknowledged, or that it never was.
    let update = match event {
        AckedEvent::Waiting => {
            "UPDATE launch_asks a SET acknowledged_at = $3 FROM requests r
             WHERE a.request_id = $1 AND a.launcher_app = $2 AND a.acknowledged_at IS NULL
                 AND r.id = a.request_id AND r.status = 'pending'
             RETURNING a.rung_at IS NULL"
        }
        AckedEvent::Ended => {
            "UPDATE launch_asks a SET end_acknowledged_at = $3 FROM requests r
             WHERE a.request_id = $1 AND a.launcher_app = $2 AND a.end_acknowledged_at IS NULL
                 AND r.id = a.request_id AND r.status <> 'pending'
             RETURNING false"
        }
    };
    let silences: Option<bool> = sqlx::query_scalar(update)
        .bind(request.as_str())
        .bind(app.as_str())
        .bind(now)
        .fetch_optional(pool)
        .await?;
    if let Some(silences) = silences {
        return Ok(Ok(silences));
    }
    let has_its_end: Option<bool> = sqlx::query_scalar(
        "SELECT end_acknowledged_at IS NOT NULL FROM launch_asks
         WHERE request_id = $1 AND launcher_app = $2",
    )
    .bind(request.as_str())
    .bind(app.as_str())
    .fetch_optional(pool)
    .await?;
    Ok(match (event, has_its_end) {
        (_, None) => Err(NotAcked::NotFound),
        (AckedEvent::Ended, Some(false)) => Err(NotAcked::Waits),
        (AckedEvent::Waiting, Some(_)) | (AckedEvent::Ended, Some(true)) => Ok(false),
    })
}

/// An ask of which its approval screen has not acknowledged the end.
pub(crate) struct OpenAsk {
    pub(crate) request: Id,
    pub(crate) state: AskState,
}

/// Where an ask stands.
pub(crate) enum AskState {
    /// It waits for the owner.
    Waiting {
        /// Whether the command behind the call stopped waiting.
        is_left: bool,
    },
    /// Its time is over, which the next sweep stores.
    Overdue,
    Ended(EndedAsk),
}

/// The open asks of `app` at `now`, the oldest first. One whose record is damaged is left out, and the
/// log names it.
///
/// # Errors
/// Storage failures.
pub(crate) async fn open(pool: &PgPool, app: &Id, now: i64) -> Result<Vec<OpenAsk>, sqlx::Error> {
    // Without `ended_by` the owner approved it. What took an approval back is in the ledger.
    let rows = sqlx::query(
        "SELECT r.id, r.status, r.expires_at <= $2 AS is_overdue, r.left_at IS NOT NULL AS is_left,
                COALESCE(r.ended_by, CASE r.status WHEN 'revoked' THEN
                    (SELECT o.ended_by FROM proxy_operations o WHERE o.request_id = r.id) END,
                    'owner') AS ended_by,
                saved.rule_id, saved.scope
         FROM launch_asks a JOIN requests r ON r.id = a.request_id
         LEFT JOIN LATERAL (
             SELECT d.rule_id, v.scope FROM automatic_decisions d
             JOIN automatic_rule_versions v ON (v.rule_id, v.revision) = (d.rule_id, d.revision)
             WHERE d.request_id = r.id LIMIT 1) saved ON true
         WHERE a.launcher_app = $1 AND a.end_acknowledged_at IS NULL
             AND (r.status = 'pending' OR COALESCE(r.decided_at, r.expires_at) > $2 - $3)
         ORDER BY r.created_at, r.id",
    )
    .bind(app.as_str())
    .bind(now)
    .bind(TOLD_FOR)
    .fetch_all(pool)
    .await?;
    let mut asks = Vec::with_capacity(rows.len());
    for row in &rows {
        match read(row) {
            Ok(ask) => asks.push(ask),
            Err(RequestError::Db(e)) => return Err(e),
            Err(e) => {
                let request = parse::<Id>(row, "id").ok();
                let request = request.as_ref().map(Id::as_str);
                tracing::warn!(request, error = %e, "an ask cannot be read, so no screen is told of it");
            }
        }
    }
    Ok(asks)
}

fn read(row: &PgRow) -> Result<OpenAsk, RequestError> {
    let request: Id = parse(row, "id")?;
    let status = match row.try_get::<&str, _>("status")? {
        "pending" => {
            let state = if row.try_get("is_overdue")? {
                AskState::Overdue
            } else {
                AskState::Waiting {
                    is_left: row.try_get("is_left")?,
                }
            };
            return Ok(OpenAsk { request, state });
        }
        "approved" => AskEnd::Approved,
        "denied" => AskEnd::Denied,
        "expired" => AskEnd::Expired,
        "cancelled" => AskEnd::Cancelled,
        "revoked" => AskEnd::Revoked,
        "error" => AskEnd::Error,
        _ => {
            return Err(RequestError::Corrupt(
                "unknown state of a request".to_owned(),
            ));
        }
    };
    let (mut rule, mut scope) = (None, None);
    if matches!(status, AskEnd::Approved | AskEnd::Revoked) {
        scope = Some(AskScope::Once);
        if let Some(saved) = row.try_get::<Option<&str>, _>("scope")? {
            rule = Some(parse(row, "rule_id")?);
            scope = Some(match reach_of(saved)? {
                ReachKind::Session => AskScope::Session,
                ReachKind::Repository => AskScope::Repository,
                ReachKind::Project => AskScope::Project,
                ReachKind::AllSessions => AskScope::AllSessions,
            });
        }
    }
    let ended = EndedAsk {
        request: request.clone(),
        status,
        by: row.try_get("ended_by")?,
        rule,
        scope,
    };
    Ok(OpenAsk {
        request,
        state: AskState::Ended(ended),
    })
}

/// The tool that runs the launch which asked for `access`.
///
/// # Errors
/// Storage failures, and [`RequestError::Corrupt`] if the launch cannot be read.
pub(crate) async fn provider_of(
    pool: &PgPool,
    access: &CallAccess,
) -> Result<ToolName, RequestError> {
    let stored: Option<String> = sqlx::query_scalar(
        "SELECT provider FROM proxy_launches WHERE principal = $1 AND generation = $2",
    )
    .bind(principal(&Principal::Launcher(access.app.clone())))
    .bind(access.generation.as_str())
    .fetch_optional(pool)
    .await?
    .flatten();
    let provider = stored.and_then(|stored| ToolName::try_from(stored).ok());
    provider.ok_or_else(|| RequestError::Corrupt("the launch of a call cannot be read".to_owned()))
}
