//! The launches of trusted apps with the role `launcher`: an app registers one for an enrolled
//! project, and its credential renews the lease. Either closes it. A launch gives no access by
//! itself: it says which session and project a call comes from.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use secrecy::ExposeSecret as _;
use sqlx::Row as _;
use warden_broker_proto::launch::{Close, LaunchRegistered, RegisterLaunch, Renewed};
use warden_broker_proto::operation::Principal;
use warden_broker_proto::{AppName, AppRole, Id};

use super::auth::{
    AnyLaunch, AppLaunch, PREFIX, launch_over, not_enrolled, unavailable, usable_now,
};
use super::lease_end;
use crate::AppState;
use crate::agents::{key_hash, random_token};
use crate::api::coded::{CodedJson, Nothing, Refused, invalid};
use crate::audit::{self, AuditEvent};
use crate::identity::{AuthRejection, Launcher, TrustedApp, WithRole, is_held};
use crate::launcher::enrolment::is_enrolled;
use crate::operation::{is_app_launch_live, principal};
use crate::requests::launches::Ending;
use crate::requests::{RequestError, WriteTx, begin_recorded, commit_recorded};

/// How often a launcher renews a lease, in seconds.
const RENEW_AFTER: u32 = 300;

/// The most launches of one app whose lease goes on.
const LIVE_LAUNCHES: i64 = 256;

fn conflict(why: &str) -> Refused {
    Refused::Coded(StatusCode::CONFLICT, "conflict", why.to_owned())
}

fn used() -> Refused {
    conflict("this generation was registered before: use a new one")
}

/// The answer to a change that failed with `e`. If it may have been made all the same, `look` says
/// what to do.
fn failed(e: impl Into<RequestError>, look: &str) -> Refused {
    match e.into() {
        RequestError::Audit(cause) if cause.is_unconfirmed() => {
            let why = format!("{cause}. {look}");
            Refused::Coded(StatusCode::SERVICE_UNAVAILABLE, "unconfirmed", why)
        }
        e => unavailable(e),
    }
}

/// Refuse in `tx`, at `now`, what `app` may not register. In this transaction, so that the end of
/// the role and a change of the enrolment wait for it, and two registrations for each other.
async fn check(
    tx: &mut WriteTx,
    app: &TrustedApp,
    asked: &RegisterLaunch,
    now: i64,
) -> Result<(), Refused> {
    let role = is_held(&mut **tx, &app.id, AppRole::Launcher, now).await;
    if !role.map_err(unavailable)? {
        // As the extractor would have refused it.
        return Err(Refused::Plain(AuthRejection::Forbidden.into()));
    }
    let is_allowed = is_enrolled(tx, &app.id, &asked.project).await;
    if !is_allowed.map_err(unavailable)? {
        return Err(not_enrolled());
    }
    let row = sqlx::query(
        "SELECT EXISTS (SELECT 1 FROM proxy_launches WHERE principal = $1 AND generation = $2)
             OR EXISTS (SELECT 1 FROM proxy_closed WHERE principal = $1 AND generation = $2)
                 AS is_used,
             EXISTS (SELECT 1 FROM proxy_launches WHERE principal = $1 AND session_id = $3
                     AND (project, provider) IS DISTINCT FROM ($4, $5)) AS is_elsewhere,
             (SELECT count(*) FROM proxy_launches l
              WHERE principal = $1 AND confirmed_before > $6 AND started <= $6
                AND NOT EXISTS (SELECT 1 FROM proxy_closed c
                                WHERE (c.principal, c.generation) = (l.principal, l.generation)))
                 AS live",
    )
    .bind(principal(&Principal::Launcher(app.id.clone())))
    .bind(asked.generation.as_str())
    .bind(asked.session.as_str())
    .bind(asked.project.as_str())
    .bind(asked.provider.as_str())
    .bind(now)
    .fetch_one(&mut **tx)
    .await
    .map_err(unavailable)?;
    if row.try_get("is_used").map_err(unavailable)? {
        return Err(used());
    }
    if row.try_get("is_elsewhere").map_err(unavailable)? {
        let why = "this session has another project or provider: use a new session";
        return Err(conflict(why));
    }
    let live: i64 = row.try_get("live").map_err(unavailable)?;
    if live >= LIVE_LAUNCHES {
        let why = format!("the launcher has {LIVE_LAUNCHES} live launches: close one first");
        return Err(Refused::Coded(StatusCode::TOO_MANY_REQUESTS, "busy", why));
    }
    Ok(())
}

/// Store in `tx` the launch that `asked` describes, from `now` to `end_before`. Its credential has
/// the hash `hash`.
async fn store(
    tx: &mut WriteTx,
    app: &TrustedApp,
    asked: &RegisterLaunch,
    hash: &str,
    (now, end_before): (i64, i64),
) -> Result<(), Refused> {
    // A generation and a credential are each of one launch, for good.
    let inserted = sqlx::query(
        "INSERT INTO proxy_launches
             (launcher_app, generation, session_id, project, provider, project_label,
              session_label, credential_hash, started, end_before, confirmed_before, protocol)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10, $11)
         ON CONFLICT DO NOTHING",
    )
    .bind(app.id.as_str())
    .bind(asked.generation.as_str())
    .bind(asked.session.as_str())
    .bind(asked.project.as_str())
    .bind(asked.provider.as_str())
    .bind(asked.labels.project.as_str())
    .bind(asked.labels.session.as_str())
    .bind(hash)
    .bind(now)
    .bind(end_before)
    .bind(i64::from(asked.protocol))
    .execute(&mut **tx)
    .await
    .map_err(unavailable)?;
    if inserted.rows_affected() == 1 {
        Ok(())
    } else {
        Err(used())
    }
}

/// `POST /v1/launch/register`, signed by an app with the role. The answer is the only place where
/// the credential ever is. If it is lost, the lease runs out, and the app registers another
/// generation.
pub(super) async fn register(
    State(state): State<AppState>,
    WithRole { app, .. }: WithRole<Launcher>,
    CodedJson(asked): CodedJson<RegisterLaunch>,
) -> Result<Json<LaunchRegistered>, Refused> {
    asked.check_new().map_err(|e| invalid(e.to_string()))?;
    let credential = random_token(PREFIX).map_err(|e| {
        tracing::error!(error = %e, "no credential could be made for a launch");
        unavailable(RequestError::Internal("no randomness"))
    })?;
    let mut tx = begin_recorded(&state.audit, &state.pool, &[])
        .await
        .map_err(unavailable)?;
    // Only with the write lock held: the role may have ended while this waited for it.
    let now = usable_now(&state)?;
    check(&mut tx, &app, &asked, now).await?;
    let end_before = lease_end(now)
        .ok_or_else(|| unavailable(RequestError::Internal("a lease without an end")))?;
    let hash = key_hash(credential.expose_secret());
    store(&mut tx, &app, &asked, &hash, (now, end_before)).await?;
    let change = AuditEvent::LaunchRegistered(audit::LaunchRegistered {
        app_id: app.id,
        app: app.name.clone(),
        session: asked.session,
        generation: asked.generation.clone(),
        project: asked.project,
        provider: asked.provider,
        end_before,
    });
    commit_recorded(&state.audit, tx, vec![change])
        .await
        .map_err(|e| failed(e, "Register a new generation: this one cannot be used"))?;
    tracing::info!(app = %app.name, generation = %asked.generation, "launch registered");
    Ok(Json(LaunchRegistered {
        credential: credential.expose_secret().to_owned(),
        end_before,
        renew_after_secs: RENEW_AFTER,
    }))
}

/// `POST /v1/launch/renew`, by the credential: the lease goes on from now.
pub(in crate::api) async fn renew(
    State(state): State<AppState>,
    launch: AppLaunch,
    CodedJson(Nothing {}): CodedJson<Nothing>,
) -> Result<Json<Renewed>, Refused> {
    let launch = launch.into_launch();
    let mut tx = begin_recorded(&state.audit, &state.pool, &[])
        .await
        .map_err(unavailable)?;
    let now = usable_now(&state)?;
    let is_live = is_app_launch_live(&mut tx, &launch.app, &launch.generation, now).await;
    if !is_live.map_err(unavailable)? {
        // It ended while this waited for the write lock, which the next change needs.
        drop(tx);
        launch.lapse(&state).await?;
        return Err(launch_over());
    }
    let is_allowed = is_enrolled(&mut tx, &launch.app, &launch.project).await;
    if !is_allowed.map_err(unavailable)? {
        return Err(not_enrolled());
    }
    let end_before = lease_end(now)
        .ok_or_else(|| unavailable(RequestError::Internal("a lease without an end")))?;
    let who = launch.principal();
    sqlx::query(
        "UPDATE proxy_launches SET end_before = $3, confirmed_before = $3
         WHERE principal = $1 AND generation = $2",
    )
    .bind(principal(&who))
    .bind(launch.generation.as_str())
    .bind(end_before)
    .execute(&mut *tx)
    .await
    .map_err(unavailable)?;
    let change = AuditEvent::LaunchRenewed(audit::LaunchRenewed {
        principal: who,
        generation: launch.generation,
        end_before,
    });
    commit_recorded(&state.audit, tx, vec![change])
        .await
        .map_err(|e| failed(e, "Renew it again: that changes only the end of the lease"))?;
    Ok(Json(Renewed { end_before }))
}

/// Close the launch `generation` of `app`, whose ID is `id`. Does nothing to one that ended.
async fn end(
    state: &AppState,
    (id, app): (Id, &AppName),
    generation: &Id,
) -> Result<StatusCode, Refused> {
    state
        .requests
        .end_launch(&Principal::Launcher(id), generation, Ending::Closed)
        .await
        .map_err(|e| failed(e, "Close it again to see: a closed launch stays closed"))?;
    tracing::info!(%app, %generation, "launch closed");
    Ok(StatusCode::NO_CONTENT)
}

fn no_launch() -> Refused {
    let why = "no such launch".to_owned();
    Refused::Coded(StatusCode::NOT_FOUND, "not_found", why)
}

/// `POST /v1/launch/close`, signed by an app with the role: any launch of its own, also of a
/// project that is not enrolled any more.
pub(super) async fn close(
    State(state): State<AppState>,
    WithRole { app, .. }: WithRole<Launcher>,
    CodedJson(Close { generation }): CodedJson<Close>,
) -> Result<StatusCode, Refused> {
    let is_known: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM proxy_launches WHERE principal = $1 AND generation = $2)",
    )
    .bind(principal(&Principal::Launcher(app.id.clone())))
    .bind(generation.as_str())
    .fetch_one(&state.pool)
    .await
    .map_err(unavailable)?;
    if !is_known {
        return Err(no_launch());
    }
    end(&state, (app.id, &app.name), &generation).await
}

/// `POST /v1/launch/close`, by the credential: that launch and no other.
pub(super) async fn close_own(
    State(state): State<AppState>,
    AnyLaunch(launch): AnyLaunch,
    CodedJson(Close { generation }): CodedJson<Close>,
) -> Result<StatusCode, Refused> {
    if generation != launch.generation {
        return Err(no_launch());
    }
    end(&state, (launch.app, &launch.name), &generation).await
}
