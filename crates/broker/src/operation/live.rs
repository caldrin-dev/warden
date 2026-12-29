//! What still holds: the SQL that says whether a launch, the role of an app or an approval is over,
//! which the ledger, Access and History share.

use sqlx::PgConnection;
use warden_broker_proto::Id;

/// SQL for whether the lease of the launch `$generation` of `$principal` is over at `$now`.
/// Nothing of such a launch is sent, and it cannot be renewed. Agents and trusted apps have
/// launches, and no delegate has one.
macro_rules! lease_over {
    ($principal:literal, $generation:literal, $now:literal) => {
        concat!(
            "EXISTS (SELECT 1 FROM proxy_launches l WHERE l.principal = ",
            $principal,
            " AND l.generation = ",
            $generation,
            " AND l.confirmed_before <= ",
            $now,
            ")"
        )
    };
}
pub(crate) use lease_over;

/// SQL for whether the launch that the row `$row` names by `principal` and `generation` was ended
/// for good. Nothing of it is sent, whatever its lease says.
macro_rules! is_closed {
    ($row:literal) => {
        concat!(
            "EXISTS (SELECT 1 FROM proxy_closed c WHERE (c.principal, c.generation) = (",
            $row,
            ".principal, ",
            $row,
            ".generation))"
        )
    };
}
pub(crate) use is_closed;

/// SQL for whether the trusted app with the ID `$app` is a launcher at `$now`: it was not removed,
/// and it holds the role. Without that it has no live launch. As
/// [`is_held`](crate::identity::is_held) has it.
macro_rules! is_launcher {
    ($app:literal, $now:literal) => {
        concat!(
            "EXISTS (SELECT 1 FROM trusted_apps app JOIN trusted_app_roles held ON held.app_id = app.id
                     WHERE app.id = ",
            $app,
            " AND app.removed_at IS NULL AND held.role = 'launcher'
                       AND held.removed_at IS NULL AND held.ends_at > ",
            $now,
            ")"
        )
    };
}
pub(crate) use is_launcher;

/// SQL for whether the row `o` of `proxy_operations` is of a trusted app that is no launcher at
/// `$now`.
macro_rules! role_over {
    ($now:literal) => {
        concat!(
            "(starts_with(o.principal, 'launcher:') AND NOT ",
            $crate::operation::is_launcher!("substr(o.principal, 10)", $now),
            ")"
        )
    };
}
pub(crate) use role_over;

/// SQL for whether the row `o` of `proxy_operations` is of a trusted app, and the approver device or
/// the passkey that approved it was removed since. A removal takes the write lock, as the use of an
/// approval does, so the later of the two finds the other.
///
/// A removal also [ends](super::stop_without_approver) what was not sent, and the row then has that
/// as its cause. This stops a call that is being sent, and refuses an approval that the removal left
/// because its time was over by a clock that was set back since.
///
/// Neither approved the call of an app that a rule approves. What stops the rule ends that.
macro_rules! approver_over {
    () => {
        "(starts_with(o.principal, 'launcher:')
                  AND NOT EXISTS (SELECT 1 FROM approver_devices device
                                  WHERE device.id = o.approver_device_id AND device.removed_at IS NULL)
                  AND NOT EXISTS (SELECT 1 FROM passkeys passkey WHERE passkey.id = o.passkey_id)
                  AND NOT EXISTS (SELECT 1 FROM requests asked WHERE asked.id = o.request_id
                                      AND starts_with(asked.approval_token_hash, 'automatic:')))"
    };
}
pub(crate) use approver_over;

/// SQL for what ended at `$now` the approval in the row `o` of `proxy_operations`, which was not
/// sent, in the words of [`EndedBy`](super::EndedBy), if the row does not say so itself. The end of
/// its time is not in here.
///
/// The launch of an app that is no launcher any more counts as closed, unless its lease is over
/// too: that is also what the sweep makes of it.
macro_rules! ended_unsent {
    ($now:literal) => {
        concat!(
            "CASE WHEN ",
            $crate::operation::is_closed!("o"),
            " THEN 'launch closed'
              WHEN EXISTS (SELECT 1 FROM agents a
                           WHERE a.name = substr(o.principal, 7) AND a.revoked_at IS NOT NULL)
                  THEN 'agent revoked'
              WHEN ",
            $crate::operation::lease_over!("o.principal", "o.generation", $now),
            " THEN 'launch not renewed' WHEN ",
            $crate::operation::role_over!($now),
            " THEN 'launch closed' WHEN ",
            $crate::operation::approver_over!(),
            " THEN 'approver removed' END"
        )
    };
}
pub(crate) use ended_unsent;

/// SQL for whether the answered row `o` of `proxy_operations` is a deployment that can still
/// take steps. The provider accepted its plan, and its registration was neither refused nor
/// left unsent: no other step follows such a one, so that one is then the only step.
macro_rules! steps_left {
    () => {
        "(o.deployment AND o.http_status = 200 AND NOT
           (SELECT count(*) = 1 AND count(*) FILTER (
                WHERE c.http_status <> 200 OR c.ended_by = 'login refused') = 1
            FROM proxy_operations c WHERE c.parent = o.operation))"
    };
}
pub(crate) use steps_left;

/// SQL for whether nothing more can happen at `$now` by the approval in the row `o` of
/// `proxy_operations`: it was answered and has no steps left, it was ended, its time is over,
/// or its launch, its agent, the role of its app or the approver of its app's call is. The ledger,
/// Access and History all go by this. What is left of the name of a delegate or an app without six
/// characters is no agent's.
macro_rules! is_over {
    ($now:literal) => {
        concat!(
            "(o.stopped OR (o.phase = 'completed' AND NOT ",
            $crate::operation::steps_left!(),
            ") OR o.live_until <= ",
            $now,
            " OR ",
            $crate::operation::is_closed!("o"),
            " OR EXISTS (SELECT 1 FROM agents a
                         WHERE a.name = substr(o.principal, 7) AND a.revoked_at IS NOT NULL)
              OR ",
            $crate::operation::lease_over!("o.principal", "o.generation", $now),
            " OR ",
            $crate::operation::role_over!($now),
            " OR ",
            $crate::operation::approver_over!(),
            ")"
        )
    };
}
pub(crate) use is_over;

/// When the lease of the launch `generation` of the trusted app `app` ends, if the launch is live at
/// `now`: it is in the records, began, was not closed, its lease goes on, and the app is a
/// launcher. Whatever gives something by an app's launch asks this in its own write transaction, as
/// the end of the launch or of the role then waits for it. An unusable `now` gives `None`.
///
/// # Errors
/// Storage failures.
pub(crate) async fn live_app_lease(
    db: &mut PgConnection,
    app: &Id,
    generation: &Id,
    now: i64,
) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar(concat!(
        "SELECT l.confirmed_before FROM proxy_launches l
         WHERE l.principal = 'launcher:' || $1 AND l.generation = $2
             AND l.started <= $3 AND l.confirmed_before > $3 AND NOT ",
        is_closed!("l"),
        " AND ",
        is_launcher!("$1", "$3"),
    ))
    .bind(app.as_str())
    .bind(generation.as_str())
    .bind(now)
    .fetch_optional(db)
    .await
}
