//! The operations behind which an automatic approval rule stands.

use sqlx::PgConnection;
use warden_broker_proto::{Id, operation::Operation};

use super::{EndedBy, entry, stopped_event};
use crate::audit::AuditEvent;
use crate::requests::{RequestError, over_by};

/// The entry for the approval of `request`, which asks for `op`, by version `rule` of a rule.
pub(crate) fn approved_by_rule(op: &Operation, request: &Id, rule: (&Id, i64)) -> AuditEvent {
    let mut event = entry(op, "approved", None, Some(request.clone()), None);
    if let AuditEvent::ProxyOperation {
        rule_id, revision, ..
    } = &mut event
    {
        *rule_id = Some(rule.0.clone());
        *revision = Some(rule.1);
    }
    event
}

/// Stop, in the transaction of `conn`, what the rule `rule` approved: calls that were not
/// sent, those that run, and the steps that its deployments have left. Returns the entries.
///
/// # Errors
/// Storage failures.
pub(crate) async fn stop_of_rule(
    conn: &mut PgConnection,
    rule: &Id,
    now: i64,
) -> Result<Vec<AuditEvent>, RequestError> {
    let by = EndedBy::Rule;
    let stopped = sqlx::query(stop_those!(
        "((operation IN (SELECT operation FROM automatic_decisions WHERE rule_id=$4)
            AND (phase IN ('approved','consumed') OR (phase='completed' AND EXISTS (
                SELECT 1 FROM requests r WHERE r.id=proxy_operations.request_id AND
                CASE WHEN json_valid(r.body) THEN json_extract(r.body, '$.access.deployment') END
                    = 'true'))))
          OR (parent IN (SELECT operation FROM automatic_decisions WHERE rule_id=$4)
            AND phase IN ('approved','consumed')))"
    ))
    .bind(now)
    .bind(over_by(now))
    .bind(by.as_str())
    .bind(rule.as_str())
    .fetch_all(conn)
    .await?;
    stopped.iter().map(|row| stopped_event(row, by)).collect()
}
