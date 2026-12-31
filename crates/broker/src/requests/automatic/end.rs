//! Ending a rule in a transaction that the caller commits.

use sqlx::PgConnection;
use warden_broker_proto::Id;

use super::{NEEDS_REVIEW, Revoked, end_rule_grants};
use crate::audit::AuditEvent;
use crate::requests::{ActingApp, RequestError};

/// Set the rule `id` to `state` and end what it gave, in `conn`, which holds the write lock.
/// With `generation`, only while the rule is enabled and of that generation. With `app`, only a
/// rule of that app, and a pause only one that is enabled. Gives the audit entries of all that,
/// and the grants that ended: none of either if `app` asks for what its rule already is.
///
/// # Errors
/// [`RequestError::NotFound`] if no such rule can be ended, or a storage failure.
pub(in crate::requests) async fn end_rule(
    conn: &mut PgConnection,
    id: &Id,
    state: &'static str,
    generation: Option<i64>,
    app: Option<&ActingApp>,
    now: i64,
) -> Result<(Vec<AuditEvent>, Vec<Revoked>), RequestError> {
    let of = app.map(|app| app.id.as_str());
    // A damaged revision must not keep the rule from ending: it is recorded as 0,
    // which no rule has.
    let revision = sqlx::query_scalar(
        "UPDATE automatic_rules SET state = $1, generation = generation + 1
                             WHERE id = $2 AND state != 'deleted'
                               AND ($3 IS NULL OR (generation = $3 AND state = 'enabled'))
                               AND ($4 IS NULL OR (launcher_app = $4
                                                   AND ($1 = 'deleted' OR state = 'enabled')))
                             RETURNING revision",
    )
    .bind(state)
    .bind(id.as_str())
    .bind(generation)
    .bind(of)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(revision) = revision else {
        if let Some(of) = of
            && is_already(conn, id, of, state == "deleted").await?
        {
            return Ok((Vec::new(), Vec::new()));
        }
        return Err(RequestError::NotFound);
    };
    let mut events = vec![AuditEvent::AutomaticRuleStopped {
        rule_id: id.clone(),
        revision,
        deleted: state == "deleted",
        needs_review: state == NEEDS_REVIEW,
        app: app.map(|app| app.name.clone()),
    }];
    let affected = end_rule_grants(conn, id, now, &mut events).await?;
    Ok((events, affected))
}

/// Whether the rule `id` is one of the app `of` that already approves nothing: with `removed`,
/// because it is deleted, and otherwise while it is kept.
async fn is_already(
    conn: &mut PgConnection,
    id: &Id,
    of: &str,
    removed: bool,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM automatic_rules
                        WHERE id = $1 AND launcher_app = $2 AND state <> 'enabled'
                          AND (state = 'deleted') = $3)",
    )
    .bind(id.as_str())
    .bind(of)
    .bind(removed)
    .fetch_one(conn)
    .await
}
