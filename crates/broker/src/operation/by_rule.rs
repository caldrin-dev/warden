//! The operations that an automatic approval rule approved, as the audit log has them.

use sqlx::PgConnection;
use warden_broker_proto::{Id, operation::Operation};

use super::{Error, entry};
use crate::audit::AuditEvent;

/// The entry for the approval of `request`, which asks for `op`, by version `rule` of a rule.
pub(crate) fn approved_by_rule(op: &Operation, request: &Id, rule: (&Id, i64)) -> AuditEvent {
    let approved = entry(op, "approved", None, Some(request.clone()), None);
    with_rule(approved, rule)
}

/// `event` for something that version `rule` of a rule allowed, and no passkey by itself.
pub(super) fn with_rule(mut event: AuditEvent, rule: (&Id, i64)) -> AuditEvent {
    if let AuditEvent::ProxyOperation {
        rule_id, revision, ..
    } = &mut event
    {
        *rule_id = Some(rule.0.clone());
        *revision = Some(rule.1);
    }
    event
}

/// The rule that approved the operation `id` and its version, or `None` if the owner did, also
/// one who saved a rule with that.
pub(super) async fn approver(conn: &mut PgConnection, id: &Id) -> Result<Option<(Id, i64)>, Error> {
    // By its request, which also finds a decision that lost the operation.
    let found: Option<(String, i64, bool)> = sqlx::query_as(
        "SELECT d.rule_id, d.revision, d.operation IS NOT DISTINCT FROM o.operation
         FROM proxy_operations o JOIN automatic_decisions d ON d.request_id = o.request_id
         JOIN requests r ON r.id = d.request_id
         WHERE o.operation = $1 AND r.approval_token_hash LIKE 'automatic:%'",
    )
    .bind(id.as_str())
    .fetch_optional(conn)
    .await?;
    found
        .map(|(rule, revision, whole)| {
            let rule = rule.parse().ok().filter(|_| whole);
            Ok((rule.ok_or(Error::Unavailable)?, revision))
        })
        .transpose()
}
