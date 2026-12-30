//! A call of a trusted app whose command stopped waiting for the owner. The request waits on, marked as
//! left. An approval of it for one time has no command to serve, so it becomes a pass: it covers the
//! next call that does the same, by the same session, once and for [`PASS_SECS`].
//!
//! A pass takes the place of the owner's answer and of nothing else. The call that uses it is checked as
//! one that the owner approves, and also held to what the answered call was bound to.

use serde_json::json;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row as _};
use warden_broker_proto::launch::call::{Call, CallAccess, Decided};
use warden_broker_proto::operation::{Digest, Operation};
use warden_broker_proto::{CreateRequest, Id, fingerprint};

use super::call::Named;
use super::call_approval::{end_overtaken, standing};
use super::call_by_rule::ApprovedAtOnce;
use super::insert::created_event;
use super::revocation::commit_ending;
use super::transition::detached;
use super::{
    ActingApp, RequestError, Requests, WriteTx, begin, begin_recorded, commit_recorded, over_by,
};
use crate::AppState;
use crate::api::launch::AppCall;
use crate::approver::proof::Approver;
use crate::audit::{AuditEvent, LaunchCallLeft, LaunchPass, Log};
use crate::launcher::words::{hides_body, summary};
use crate::operation::{EndedBy, Ledger, Origin, approved_event, live_app_lease, stop_unsent_call};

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

fn id_of(stored: String) -> Result<Id, RequestError> {
    let id = Id::try_from(stored);
    id.map_err(|_| RequestError::Corrupt("the ID of an app or a request cannot be read".to_owned()))
}

/// What a call does, as a digest of all that the owner is shown of it and that decides that: two calls
/// have the same only if whoever answers one has answered the other. `None` for a call that the owner
/// was not shown whole, which no other call can be held to.
pub(crate) fn pass_kind(access: &CallAccess, call: &Call) -> Option<Digest> {
    if hides_body(call) {
        return None;
    }
    let does = match call {
        Call::Github {
            method,
            path,
            query,
            right,
            body,
        } => json!(["github", method, path, query, right, body.sha256]),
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
        } => json!(["api", service, method, path, query, headers, body.sha256]),
        Call::Ssh {
            target,
            user,
            command,
            stdin,
        } => json!(["ssh", target, user, command, stdin.sha256]),
        Call::Commit { object } => json!(["commit", object.sha256]),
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

/// End in `tx`, at `now`, the approval of the left call `held`, which `approver` just gave `request`: no
/// command waits for it. Unless it `saved_rule`, which covers the next call, or the owner was not shown
/// all of the call, it becomes a pass. Returns the audit entries.
///
/// # Errors
/// Storage failures. The caller must not commit `tx` then.
pub(super) async fn turn_into_pass(
    tx: &mut WriteTx,
    (held, access): (&AppCall, &CallAccess),
    (request, approver): (&Id, &Approver),
    saved_rule: bool,
    now: i64,
) -> Result<Vec<AuditEvent>, RequestError> {
    let scope = held.op.scope();
    let of = (&scope.principal, &scope.generation);
    let stopped = stop_unsent_call(tx, request, of, EndedBy::CallerTimeout, now).await?;
    let stopped = stopped.ok_or(RequestError::Internal(
        "the approval of a left call goes on",
    ))?;
    let kind = pass_kind(access, held.call()).filter(|_| !saved_rule);
    let Some(kind) = kind else {
        return Ok(vec![stopped]);
    };
    let ends_at = now.saturating_add(PASS_SECS);
    sqlx::query(
        "INSERT INTO launch_passes (request_id, launcher_app, generation, session_id, kind, \
                                    passkey_id, approver_device_id, ends_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(request.as_str())
    .bind(access.app.as_str())
    .bind(access.generation.as_str())
    .bind(access.session.as_str())
    .bind(kind.as_str())
    .bind(approver.passkey_id())
    .bind(approver.device_id().map(Id::as_str))
    .bind(ends_at)
    .execute(&mut **tx)
    .await?;
    let given = AuditEvent::LaunchPass(LaunchPass {
        app_id: access.app.clone(),
        request_id: request.clone(),
        outcome: "given".to_owned(),
        ends_at,
        used_by: None,
        by: None,
    });
    Ok(vec![stopped, given])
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
            outcome: "used".to_owned(),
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

    /// End the open pass that the approval of `request` gave, for the owner. Returns whether there was
    /// one.
    pub(super) async fn end_pass_once(&self, log: Log, request: &Id) -> Result<bool, RequestError> {
        let now = self.clock.now();
        let mut tx = begin(&self.pool).await?;
        let events = end_passes(&mut tx, Passes::Of(request), EndedBy::Owner, now).await?;
        if events.is_empty() {
            return Ok(false);
        }
        let entries = commit_ending(&log, tx, events, now).await?;
        self.settle_entries(&entries).await;
        Ok(true)
    }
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
    // An app, a device or a passkey can be removed before migration 0023 is applied.
    let has_passes: bool = sqlx::query_scalar(
        "SELECT to_regclass(quote_ident(current_schema()) || '.launch_passes') IS NOT NULL",
    )
    .fetch_one(&mut *conn)
    .await?;
    if !has_passes {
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
        outcome: "revoked".to_owned(),
        ends_at: row.try_get("ends_at")?,
        used_by: None,
        by: Some(by.as_str().to_owned()),
    }))
}
