//! Ending a rule in a transaction that the caller commits.

use sqlx::PgConnection;
use warden_broker_proto::Id;

use super::{NEEDS_REVIEW, Revoked, end_rule_grants};
use crate::audit::AuditEvent;
use crate::requests::RequestError;

/// Set the rule `id` to `state` and end what it gave, in `conn`, which holds the write lock.
/// With `generation`, only while the rule is enabled and of that generation. Gives the audit
/// entries of all that, and the grants that ended.
///
/// # Errors
/// [`RequestError::NotFound`] if no such rule can be ended, or a storage failure.
pub(in crate::requests) async fn end_rule(
    conn: &mut PgConnection,
    id: &Id,
    state: &'static str,
    generation: Option<i64>,
    now: i64,
) -> Result<(Vec<AuditEvent>, Vec<Revoked>), RequestError> {
    // A damaged revision must not keep the rule from ending: it is recorded as 0,
    // which no rule has.
    let revision = sqlx::query_scalar(
        "UPDATE automatic_rules SET state = $1, generation = generation + 1
                             WHERE id = $2 AND state != 'deleted'
                               AND ($3 IS NULL OR (generation = $3 AND state = 'enabled'))
                             RETURNING revision",
    )
    .bind(state)
    .bind(id.as_str())
    .bind(generation)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or(RequestError::NotFound)?;
    let mut events = vec![AuditEvent::AutomaticRuleStopped {
        rule_id: id.clone(),
        revision,
        deleted: state == "deleted",
        needs_review: state == NEEDS_REVIEW,
    }];
    let affected = end_rule_grants(conn, id, now, &mut events).await?;
    Ok((events, affected))
}
