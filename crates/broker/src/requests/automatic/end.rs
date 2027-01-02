//! Ending a rule in a transaction that the caller commits.

use sqlx::PgConnection;
use warden_broker_proto::Id;

use super::{ENABLED, NEEDS_REVIEW, Revoked, end_rule_grants};
use crate::audit::{AuditEvent, AutomaticRuleStopped};
use crate::requests::{ActingApp, RequestError};

/// Set the rule `id` to `state` and end what it gave, in `conn`, which holds the write lock.
/// With `generation`, only while the rule is enabled and of that generation, or paused if it is put
/// in review: a pause makes a new generation, so whoever has it saw the pause. With `app`, only an
/// enabled rule of that app: a removed one no longer keeps an approver device from saving a rule for
/// the same calls, so an app must not take a stopped one out of the owner's sight. Gives the audit
/// entries of all that, and the grants that ended: none of either if `app` asks for what its rule
/// already is.
///
/// # Errors
/// [`RequestError::NotFound`] if no such rule can be ended, [`RequestError::OwnerRemoves`] if `app`
/// would remove a stopped one, or a storage failure.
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
                               AND ($3 IS NULL OR (generation = $3 AND (state = 'enabled'
                                    OR (state = 'paused' AND $1 = 'needs_review'))))
                               AND ($4 IS NULL OR (launcher_app = $4 AND state = 'enabled'))
                             RETURNING revision",
    )
    .bind(state)
    .bind(id.as_str())
    .bind(generation)
    .bind(of)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(revision) = revision else {
        if let Some(of) = of {
            check_already(conn, id, of, state).await?;
            return Ok((Vec::new(), Vec::new()));
        }
        return Err(RequestError::NotFound);
    };
    let mut events = vec![AuditEvent::AutomaticRuleStopped(AutomaticRuleStopped {
        rule_id: id.clone(),
        revision,
        deleted: state == "deleted",
        needs_review: state == NEEDS_REVIEW,
        app_id: app.map(|app| app.id.clone()),
        app: app.map(|app| app.name.clone()),
    })];
    let affected = end_rule_grants(conn, id, now, &mut events).await?;
    Ok((events, affected))
}

/// Whether the rule `id`, which is not enabled, is already what its app `of` asks for with `wanted`: a
/// removed rule is for `deleted`, and one that is stopped in any way for a pause.
///
/// # Errors
/// [`RequestError::NotFound`] if the app has no such rule, or none left to pause,
/// [`RequestError::OwnerRemoves`] if it would remove a stopped one, or a storage failure.
async fn check_already(
    conn: &mut PgConnection,
    id: &Id,
    of: &str,
    wanted: &str,
) -> Result<(), RequestError> {
    let state: Option<String> =
        sqlx::query_scalar("SELECT state FROM automatic_rules WHERE id = $1 AND launcher_app = $2")
            .bind(id.as_str())
            .bind(of)
            .fetch_optional(conn)
            .await?;
    match state.as_deref() {
        Some(ENABLED) => Err(RequestError::Internal("an enabled rule was not stopped")),
        Some("deleted") if wanted == "deleted" => Ok(()),
        None | Some("deleted") => Err(RequestError::NotFound),
        Some(_) if wanted == "deleted" => Err(RequestError::OwnerRemoves),
        Some(_) => Ok(()),
    }
}
