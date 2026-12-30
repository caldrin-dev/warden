//! A call of a trusted app whose command stopped waiting for the owner. The request waits on, marked as
//! left. An approval of it for one time has no command to serve, so it becomes a pass: it covers the
//! next call that does the same, by the same session, once and for [`PASS_SECS`].
//!
//! A pass takes the place of the owner's answer and of nothing else. The call that uses it is checked as
//! one that the owner approves, and also held to what the answered call was bound to.

use serde_json::json;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row as _};
use warden_broker_proto::launch::call::{Call, CallAccess, Decided, Shown};
use warden_broker_proto::operation::{Digest, Operation, Principal};
use warden_broker_proto::{Access, CreateRequest, Id, fingerprint};

use super::call::Named;
use super::call_approval::{end_overtaken, standing};
use super::call_by_rule::ApprovedAtOnce;
use super::insert::created_event;

use super::transition::detached;
use super::{ActingApp, RequestError, Requests, WriteTx, begin_recorded, commit_recorded, over_by};
use crate::AppState;
use crate::api::launch::AppCall;
use crate::approver::proof::Approver;
use crate::audit::{AuditEvent, LaunchCallLeft, LaunchPass, PassOutcome};
use crate::launcher::words::{hides_body, summary};
use crate::operation::{
    EndedBy, Ledger, Origin, approved_event, live_app_lease, stop_later_call, stop_unsent_call,
};

/// How long a pass can be used, in seconds.
pub(crate) const PASS_SECS: i64 = 600;

/// SQL for whether what gave the pass `p` is still trusted.
macro_rules! approver_stands {
    () => {
        "(EXISTS (SELECT 1 FROM approver_devices device
                  WHERE device.id = p.approver_device_id AND device.removed_at IS NULL)
          OR EXISTS (SELECT 1 FROM passkeys passkey WHERE passkey.id = p.passkey_id))"
    };
}

/// SQL for the open passes `p` of the app `$1` and its session `$2` for the kind `$3` at `$4`, of
/// which none ends later than `$5` seconds after that, with the ledger's row `o` of the call that the
/// owner answered.
macro_rules! open_passes {
    () => {
        concat!(
            " FROM launch_passes p JOIN proxy_operations o ON o.request_id = p.request_id
             WHERE p.launcher_app = $1 AND p.session_id = $2 AND p.kind = $3
                 AND p.used_by IS NULL AND p.revoked_at IS NULL
                 AND p.ends_at > $4 AND p.ends_at <= $4 + $5 AND ",
            approver_stands!()
        )
    };
}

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

// After the SQL that it shares with this.
mod open;

pub use open::OpenPass;
pub(crate) use open::{Carried, PassUse};

fn id_of(stored: String) -> Result<Id, RequestError> {
    let id = Id::try_from(stored);
    id.map_err(|_| RequestError::Corrupt("the ID of an app or a request cannot be read".to_owned()))
}

/// What a call does, as a digest of all that the owner is shown of it and that decides that: two calls
/// have the same only if whoever answers one has answered the other. Of a push that is not the pack, and
/// of a fetch it is the repository alone. `None` for a call that the owner was not shown whole, which
/// no other call can be held to.
pub(crate) fn pass_kind(access: &CallAccess, call: &Call) -> Option<Digest> {
    if hides_body(call) {
        return None;
    }
    // The size too: a body that is said to be of none is not hidden, whatever its hash is.
    let part = |shown: &Shown| json!([shown.bytes, shown.sha256]);
    let does = match call {
        Call::Github {
            method,
            path,
            query,
            right,
            body,
        } => json!(["github", method, path, query, right, part(body)]),
        Call::Fetch {} => json!(["fetch"]),
        Call::PushRefs {} => json!(["push_refs"]),
        // The commits say what the pack has to hold, and git can pack the same ones in many ways.
        Call::Push {
            branch,
            old,
            new,
            pack: _,
        } => json!(["push", branch, old, new]),
        Call::Api {
            service,
            method,
            path,
            query,
            headers,
            body,
        } => json!(["api", service, method, path, query, headers, part(body)]),
        Call::Ssh {
            target,
            user,
            command,
            stdin,
        } => json!(["ssh", target, user, command, part(stdin)]),
        Call::Commit { object } => json!(["commit", part(object)]),
    };
    let all = json!([
        "warden-launch-pass-v1",
        access.app,
        access.project,
        access.repository,
        access.repository_id,
        does
    ]);
    Some(Digest::of(all.to_string().as_bytes()))
}

/// Keep with `request`, which the owner just approved for one time and saved no rule with, what the
/// approval becomes a pass for if its command leaves before it sends the call. Nothing is kept of a
/// call that the owner was not shown whole.
///
/// # Errors
/// Storage failures.
pub(super) async fn keep_pass_kind(
    conn: &mut PgConnection,
    request: &Id,
    (held, access): (&AppCall, &CallAccess),
) -> Result<(), RequestError> {
    let kind = pass_kind(access, held.call());
    sqlx::query("UPDATE requests SET pass_kind = $1 WHERE id = $2")
        .bind(kind.as_ref().map(Digest::as_str))
        .bind(request.as_str())
        .execute(conn)
        .await?;
    Ok(())
}

/// End in `tx`, at `now`, the approval of `request` if it was not sent: the command of the launch
/// `of`, which was to send it, left. If [a kind was kept](keep_pass_kind) of it, it becomes a pass
/// for that, which ends [`PASS_SECS`] after the owner answered. Returns the audit entries, none if
/// there was no approval to end.
///
/// # Errors
/// Storage failures. The caller must not commit `tx` then.
pub(super) async fn stop_left_approval(
    tx: &mut WriteTx,
    request: &Id,
    (app, generation): (&Id, &Id),
    now: i64,
) -> Result<Vec<AuditEvent>, RequestError> {
    let who = Principal::Launcher(app.clone());
    let by = EndedBy::CallerTimeout;
    let Some(stopped) = stop_unsent_call(tx, request, (&who, generation), by, now).await? else {
        return Ok(Vec::new());
    };
    let answered = sqlx::query(
        "SELECT r.pass_kind, r.decided_at, r.body, o.passkey_id, o.approver_device_id
         FROM requests r JOIN proxy_operations o ON o.request_id = r.id
         WHERE r.id = $1 AND r.pass_kind IS NOT NULL",
    )
    .bind(request.as_str())
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = answered else {
        return Ok(vec![stopped]);
    };
    // One whose record is damaged becomes none.
    let Ok(CreateRequest {
        access: Access::Call(access),
        ..
    }) = serde_json::from_str(row.try_get("body")?)
    else {
        return Ok(vec![stopped]);
    };
    let approver = Approver::stored(&row)?;
    let kind: String = row.try_get("pass_kind")?;
    let ends_at = row
        .try_get::<i64, _>("decided_at")?
        .saturating_add(PASS_SECS);
    sqlx::query(
        "INSERT INTO launch_passes (request_id, launcher_app, generation, session_id, kind, \
                                    passkey_id, approver_device_id, ends_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(request.as_str())
    .bind(access.app.as_str())
    .bind(access.generation.as_str())
    .bind(access.session.as_str())
    .bind(&kind)
    .bind(approver.passkey_id())
    .bind(approver.device_id().map(Id::as_str))
    .bind(ends_at)
    .execute(&mut **tx)
    .await?;
    let given = AuditEvent::LaunchPass(LaunchPass {
        app_id: access.app.clone(),
        request_id: request.clone(),
        outcome: PassOutcome::Given,
        ends_at,
        used_by: None,
        by: None,
    });
    Ok(vec![stopped, given])
}

/// As [`stop_left_approval`], for `request` whose caller has not been heard of for too long. Only an
/// approval that becomes a pass ends for that: any other is over soon by itself.
///
/// # Errors
/// Storage failures. The caller must not commit `tx` then.
pub(super) async fn stop_unheard_approval(
    tx: &mut WriteTx,
    request: &Id,
    now: i64,
) -> Result<Vec<AuditEvent>, RequestError> {
    let found: Option<(String, String)> = sqlx::query_as(
        "SELECT r.launcher_app, o.generation
         FROM requests r JOIN proxy_operations o ON o.request_id = r.id
         WHERE r.id = $1 AND r.pass_kind IS NOT NULL",
    )
    .bind(request.as_str())
    .fetch_optional(&mut **tx)
    .await?;
    let Some((app, generation)) = found else {
        return Ok(Vec::new());
    };
    stop_left_approval(tx, request, (&id_of(app)?, &id_of(generation)?), now).await
}

/// A call that a pass can cover, and that goes where the broker found that it goes now.
pub(super) struct Passing {
    pub(super) app: ActingApp,
    pub(super) named: Named,
    pub(super) access: CallAccess,
    pub(super) kind: Digest,
    pub(super) request: CreateRequest,
    pub(super) op: Operation,
}

/// The owner's earlier answer.
struct Pass {
    /// The request that was answered.
    request: Id,
    approver: Approver,
    ends_at: i64,
}

/// Whether `answered` and `op` rest on the same: what let the app ask, where the call goes and what
/// comes back.
fn rest_on_the_same(answered: &Operation, op: &Operation) -> bool {
    let (one, other) = (answered.scope(), op.scope());
    one.audience == other.audience
        && one.principal == other.principal
        && one.session == other.session
        && one.project == other.project
        && one.repository == other.repository
        && one.authority == other.authority
        && one.destination == other.destination
        && one.output == other.output
}

/// The pass that covers `call` at `now`, if there is one: its launch is live, and whoever gave it is
/// still trusted. The caller marks it as used in the same `tx`.
async fn take_pass(
    tx: &mut WriteTx,
    call: &Passing,
    now: i64,
) -> Result<Option<Pass>, RequestError> {
    let rows = sqlx::query(concat!(
        "SELECT p.request_id, p.generation, p.passkey_id, p.approver_device_id, p.ends_at, o.envelope",
        open_passes!(),
        " ORDER BY p.ends_at, p.request_id"
    ))
    .bind(call.access.app.as_str())
    .bind(call.access.session.as_str())
    .bind(call.kind.as_str())
    .bind(now)
    .bind(PASS_SECS)
    .fetch_all(&mut **tx)
    .await?;
    for row in rows {
        let generation = id_of(row.try_get("generation")?)?;
        // One whose record is damaged covers nothing.
        let Ok(answered) = Operation::decode(row.try_get("envelope")?) else {
            continue;
        };
        if rest_on_the_same(&answered, &call.op)
            && live_app_lease(tx, &call.access.app, &generation, now)
                .await?
                .is_some()
        {
            return Ok(Some(Pass {
                request: id_of(row.try_get("request_id")?)?,
                approver: Approver::stored(&row)?,
                ends_at: row.try_get("ends_at")?,
            }));
        }
    }
    Ok(None)
}

impl Requests {
    /// Whether a pass may cover a call of `kind` by the session `session` of `app` at `now`.
    /// [`Self::approve_passed`] looks again.
    pub(super) async fn has_pass(
        &self,
        (app, session): (&Id, &Id),
        kind: &Digest,
        now: i64,
    ) -> Result<bool, RequestError> {
        let found = sqlx::query_scalar(concat!("SELECT EXISTS (SELECT 1", open_passes!(), ")"))
            .bind(app.as_str())
            .bind(session.as_str())
            .bind(kind.as_str())
            .bind(now)
            .bind(PASS_SECS)
            .fetch_one(&self.pool)
            .await?;
        Ok(found)
    }

    /// Store the call and approve it by a pass, which is then used, in one commit with the entries for
    /// that. Nobody is asked or told. `None`, with nothing stored, if no pass covers it any more.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] if what let the app ask does not hold any more; storage failures.
    pub(super) async fn approve_passed(
        &self,
        state: &AppState,
        call: Passing,
    ) -> Result<Option<Decided>, RequestError> {
        let (this, state) = (self.clone(), state.clone());
        detached(&self.background, async move {
            this.approve_passed_now(&state, &call).await
        })
        .await
    }

    async fn approve_passed_now(
        &self,
        state: &AppState,
        call: &Passing,
    ) -> Result<Option<Decided>, RequestError> {
        let Passing {
            app,
            named,
            access,
            request,
            op,
            ..
        } = call;
        let id = Id::random();
        let (scope, signer) = (op.scope(), app.name.signer());
        let (fp, subject) = (fingerprint(&signer, request), summary(access));
        let created = created_event(&id, &signer, Some(app), &fp, &subject, request, false);
        let mut events = vec![created];
        let _change = self.recorded_change.lock().await;
        let mut tx = begin_recorded(&self.audit, &self.pool, &events).await?;
        let now = self.clock.now();
        let Some(pass) = take_pass(&mut tx, call, now).await? else {
            return Ok(None);
        };
        // The answered call went there too, and the owner was shown it.
        let revision = standing(&mut tx, (op, access), &scope.destination, now).await?;
        ApprovedAtOnce {
            id: &id,
            // No link has it as its token.
            hash: &format!("pass:{id}"),
            device: pass.approver.device_id(),
            app,
            named,
            request,
            op,
        }
        .insert(&mut tx, now)
        .await?;
        let origin = Origin::Call {
            request: &id,
            revision,
        };
        let use_before = Ledger::new(state)
            .approve_call_in(&mut tx, op, origin, &pass.approver)
            .await?;
        let used = sqlx::query(
            "UPDATE launch_passes SET used_by = $1
             WHERE request_id = $2 AND used_by IS NULL AND revoked_at IS NULL",
        )
        .bind(id.as_str())
        .bind(pass.request.as_str())
        .execute(&mut *tx)
        .await?;
        if used.rows_affected() != 1 {
            return Err(RequestError::Internal("a pass was used twice"));
        }
        events.push(approved_event(op, &id, &pass.approver));
        events.push(AuditEvent::LaunchPass(LaunchPass {
            app_id: access.app.clone(),
            request_id: pass.request.clone(),
            outcome: PassOutcome::Used,
            ends_at: pass.ends_at,
            used_by: Some(id.clone()),
            by: None,
        }));
        let overtaken = end_overtaken(&mut tx, &scope.nonce, now).await?;
        events.extend(overtaken.events);
        commit_recorded(&self.audit, tx, events).await?;
        for ended in &overtaken.requests {
            self.publish_ended(ended);
        }
        tracing::info!(request = %id, answered = %pass.request, "a call approved by an earlier answer");
        Ok(Some(Decided::Approved {
            operation: scope.operation.clone(),
            request: id,
            rule: None,
            use_before,
        }))
    }
}

/// What was left of the owner's answer to a request after its command, and is ended.
#[derive(Default)]
pub(super) struct TakenBack {
    /// The request of the call that had used the answer and was not over.
    pub(super) later: Option<Id>,
    /// The audit entries: none if nothing was left.
    pub(super) events: Vec<AuditEvent>,
}

/// End in `tx`, at `now`, for the owner, what the approval of `request` became: the open pass, or the
/// call that used it if that is not over. One that is being sent may still take effect.
///
/// # Errors
/// Storage failures.
pub(super) async fn take_back(
    tx: &mut WriteTx,
    request: &Id,
    now: i64,
) -> Result<TakenBack, RequestError> {
    if !has_passes(tx).await? {
        return Ok(TakenBack::default());
    }
    let events = end_passes(tx, Passes::Of(request), EndedBy::Owner, now).await?;
    if !events.is_empty() {
        return Ok(TakenBack {
            later: None,
            events,
        });
    }
    let stopped = stop_later_call(tx, request, now).await?;
    Ok(
        stopped.map_or_else(TakenBack::default, |(later, event)| TakenBack {
            later: Some(later),
            events: vec![event],
        }),
    )
}

/// Whether the database has passes. An app, a device or a passkey can be removed before migration 0025
/// is applied.
async fn has_passes(conn: &mut PgConnection) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT to_regclass(quote_ident(current_schema()) || '.launch_passes') IS NOT NULL",
    )
    .fetch_one(conn)
    .await
}

/// Which open passes end.
#[derive(Clone, Copy)]
pub(crate) enum Passes<'a> {
    /// All.
    All,
    /// That of the answered request.
    Of(&'a Id),
    /// Those of the app.
    OfApp(&'a Id),
    /// Those of the app that its launch asked for.
    OfLaunch(&'a Id, &'a Id),
    /// Those whose approver device or passkey was removed.
    WithoutApprover,
}

/// End in the transaction of `conn`, at `now`, the open passes of `which`, because of `by`. Returns the
/// audit entries. Also while the clock is unusable: nothing else would refuse them later.
///
/// # Errors
/// Storage failures.
pub(crate) async fn end_passes(
    conn: &mut PgConnection,
    which: Passes<'_>,
    by: EndedBy,
    now: i64,
) -> Result<Vec<AuditEvent>, sqlx::Error> {
    if !has_passes(conn).await? {
        return Ok(Vec::new());
    }
    let (request, app, generation) = match which {
        Passes::All | Passes::WithoutApprover => (None, None, None),
        Passes::Of(request) => (Some(request), None, None),
        Passes::OfApp(app) => (None, Some(app), None),
        Passes::OfLaunch(app, generation) => (None, Some(app), Some(generation)),
    };
    let ended = sqlx::query(concat!(
        "UPDATE launch_passes p SET revoked_at = $1
         WHERE p.used_by IS NULL AND p.revoked_at IS NULL AND p.ends_at > $2
             AND ($3::text IS NULL OR p.request_id = $3)
             AND ($4::text IS NULL OR p.launcher_app = $4)
             AND ($5::text IS NULL OR p.generation = $5)
             AND ($6 OR NOT ",
        approver_stands!(),
        ") RETURNING p.request_id, p.launcher_app, p.ends_at"
    ))
    .bind(now)
    .bind(over_by(now))
    .bind(request.map(Id::as_str))
    .bind(app.map(Id::as_str))
    .bind(generation.map(Id::as_str))
    .bind(!matches!(which, Passes::WithoutApprover))
    .fetch_all(conn)
    .await?;
    ended.iter().map(|row| ended_event(row, by)).collect()
}

fn ended_event(row: &PgRow, by: EndedBy) -> Result<AuditEvent, sqlx::Error> {
    let (request, app) = (
        id_of(row.try_get("request_id")?),
        id_of(row.try_get("launcher_app")?),
    );
    let (Ok(request_id), Ok(app_id)) = (request, app) else {
        return Ok(AuditEvent::Error {
            context: "pass".to_owned(),
            message: format!(
                "a pass was revoked by {}, but its record is damaged",
                by.as_str()
            ),
        });
    };
    Ok(AuditEvent::LaunchPass(LaunchPass {
        app_id,
        request_id,
        outcome: PassOutcome::Revoked,
        ends_at: row.try_get("ends_at")?,
        used_by: None,
        by: Some(by.as_str().to_owned()),
    }))
}

#[cfg(test)]
mod tests;
