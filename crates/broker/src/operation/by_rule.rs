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
    let found: Option<(String, i64)> = sqlx::query_as(
        "SELECT d.rule_id, d.revision FROM automatic_decisions d
         JOIN requests r ON r.id = d.request_id
         WHERE d.operation = $1 AND r.approval_token_hash LIKE 'automatic:%'",
    )
    .bind(id.as_str())
    .fetch_optional(conn)
    .await?;
    found
        .map(|(rule, revision)| Ok((rule.parse().map_err(|_| Error::Unavailable)?, revision)))
        .transpose()
}
