//! The launches of trusted apps with the role `launcher`: an app registers one for an enrolled
//! project, and its credential renews the lease. Either closes it. A launch gives no access by
//! itself: it says which session and project a call comes from.

use axum::extract::State;
use axum::http::StatusCode;
use axum::{Extension, Json};
use secrecy::ExposeSecret as _;
use sqlx::{PgConnection, Row as _};
use warden_broker_proto::launch::{Close, LaunchRegistered, RegisterLaunch, Renewed};
use warden_broker_proto::operation::Principal;
use warden_broker_proto::{AppName, AppRole, Id};

use super::auth::{
    AnyLaunch, AppLaunch, Confirmed, PREFIX, not_enrolled, not_now, unavailable, usable_now,
};
use super::{LEASE, lease_end};
use crate::AppState;
use crate::agents::{TokenError, key_hash, random_token};
use crate::api::coded::{CodedJson, Nothing, Refused, invalid};
use crate::audit::{self, AuditEvent};
use crate::identity::{AuthRejection, Launcher, TrustedApp, WithRole, is_held};
use crate::launcher::enrolment::{self, Enrolment};
use crate::launcher::lookups::{Lookups, look_up};
use crate::load::{AppLookups, LOOKUP_WINDOW, LOOKUPS_PER_APP, LookupsFull, RECENT_LOOKUPS};
use crate::operation::{is_closed, principal};
use crate::requests::launches::{Ending, taken};
use crate::requests::{RequestError, WriteTx, begin_recorded, commit_recorded};

/// How often a launcher renews a lease, in seconds.
const RENEW_AFTER: u32 = 300;

/// How far from a new lease the end of the present one is at most, in seconds, for a renewal to
/// leave it: whoever renews all the time writes one entry a minute.
const RENEWED_JUST_NOW: u64 = 60;

/// The most launches of one app whose lease goes on, begun or not.
const LIVE_LAUNCHES: i64 = 256;

/// The most launches of one app that were not ended. Those above [`LIVE_LAUNCHES`] are over and wait
/// for the sweep. The approval that gives the app its role again ends all of them at once.
const OPEN_LAUNCHES: i64 = 2 * LIVE_LAUNCHES;

/// The most launches that one app registers in the time of a lease, also if it closes them: each
/// leaves its rows and entries for good. An app with all of its live launches can start each of its
/// sessions again three times in that time.
const RECENT_LAUNCHES: i64 = 4 * LIVE_LAUNCHES;

// An app whose registrations work never meets the limit of its lookups before that of its launches.
const _: () =
    assert!(LOOKUP_WINDOW == LEASE && RECENT_LOOKUPS as u64 == RECENT_LAUNCHES.unsigned_abs());

fn busy(why: String) -> Refused {
    Refused::Coded(StatusCode::TOO_MANY_REQUESTS, "busy", why)
}

fn conflict(why: &str) -> Refused {
    Refused::Coded(StatusCode::CONFLICT, "conflict", why.to_owned())
}

fn used() -> Refused {
    conflict("this generation was registered before: use a new one")
}

/// The answer to a change that failed with `e`. If it may have been made all the same, `look` says
/// what to do.
pub(super) fn failed(e: impl Into<RequestError>, look: &str) -> Refused {
    match e.into() {
        RequestError::Audit(cause) if cause.is_unconfirmed() => {
            let why = format!("{cause}. {look}");
            Refused::Coded(StatusCode::SERVICE_UNAVAILABLE, "unconfirmed", why)
        }
        e => unavailable(e),
    }
}

/// When a lease that starts at `now` ends.
fn lease_from(now: i64) -> Result<i64, Refused> {
    lease_end(now).ok_or_else(|| unavailable(RequestError::Internal("a lease without an end")))
}

/// Refuse what `app` may not register at `now`. Returns what the project is enrolled for. That it
/// may register it holds only in the transaction that stores the launch: there the end of the role
/// and a change of the enrolment wait for it, and two registrations for each other.
async fn check(
    conn: &mut PgConnection,
    app: &TrustedApp,
    asked: &RegisterLaunch,
    now: i64,
) -> Result<Enrolment, Refused> {
    let role = is_held(&mut *conn, &app.id, AppRole::Launcher, now).await;
    if !role.map_err(unavailable)? {
        // As the extractor would have refused it.
        return Err(Refused::Plain(AuthRejection::Forbidden.into()));
    }
    let enrolled = enrolment::read(conn, &app.id, &asked.project).await;
    let enrolled = enrolled.map_err(unavailable)?.ok_or_else(not_enrolled)?;
    let who = Principal::Launcher(app.id.clone());
    // One launch of a session says what all of them are of, as this lets no other in.
    let row = sqlx::query(
        "SELECT EXISTS (SELECT 1 FROM proxy_launches WHERE principal = $1 AND generation = $2)
             OR EXISTS (SELECT 1 FROM proxy_closed WHERE principal = $1 AND generation = $2)
                 AS is_used,
             coalesce((SELECT (project, provider) IS DISTINCT FROM ($4, $5) FROM proxy_launches
                       WHERE principal = $1 AND session_id = $3 LIMIT 1), false) AS is_elsewhere",
    )
    .bind(principal(&who))
    .bind(asked.generation.as_str())
    .bind(asked.session.as_str())
    .bind(asked.project.as_str())
    .bind(asked.provider.as_str())
    .fetch_one(&mut *conn)
    .await
    .map_err(unavailable)?;
    if row.try_get("is_used").map_err(unavailable)? {
        return Err(used());
    }
    if row.try_get("is_elsewhere").map_err(unavailable)? {
        let why = "this session has another project or provider: use a new session";
        return Err(conflict(why));
    }
    let has = taken(conn, &who, now, now.saturating_sub(LEASE)).await;
    let has = has.map_err(unavailable)?;
    if has.live >= LIVE_LAUNCHES {
        let why = format!("the launcher has {LIVE_LAUNCHES} live launches: close one first");
        return Err(busy(why));
    }
    if has.open >= OPEN_LAUNCHES {
        let why = "too many launches that are over are not cleared yet: try again in a minute";
        return Err(busy(why.to_owned()));
    }
    if has.recent >= RECENT_LAUNCHES {
        let why = format!(
            "the launcher registered {RECENT_LAUNCHES} launches in the last {LEASE} seconds: try \
             again later"
        );
        return Err(busy(why));
    }
    Ok(enrolled)
}

/// What `app` may reach by the launch that `asked` describes, and the enrolment that says so.
/// Before the transaction that stores the launch, as others would wait for the backend with it.
/// First [`check`], so that what it refuses has the backend read nothing. The limits there count
/// only launches that were stored, so `lookups` counts what is read for those that never are.
async fn reachable(
    state: &AppState,
    lookups: &AppLookups,
    app: &TrustedApp,
    asked: &RegisterLaunch,
) -> Result<(Enrolment, Lookups), Refused> {
    let mut conn = state.pool.acquire().await.map_err(unavailable)?;
    let now = usable_now(state)?;
    let enrolled = check(&mut conn, app, asked, now).await?;
    drop(conn);
    let place = lookups.begin(&app.id, now);
    let place = place.map_err(|full| busy(too_many(full)))?;
    let found = look_up(&*state.backend, &enrolled).await;
    drop(place);
    Ok((enrolled, found.map_err(unavailable)?))
}

/// What the launcher is told of a limit of [`AppLookups`].
fn too_many(full: LookupsFull) -> String {
    match full {
        LookupsFull::App => format!(
            "the launcher has {LOOKUPS_PER_APP} registrations under way: try again once one is \
             answered"
        ),
        LookupsFull::Broker => {
            "too many registrations of all launchers are under way: try again in a moment"
                .to_owned()
        }
        LookupsFull::Window => format!(
            "the launcher tried to register {RECENT_LOOKUPS} launches in the last {LOOKUP_WINDOW} \
             seconds: try again later"
        ),
    }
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
              session_label, credential_hash, started, end_before, confirmed_before, protocol,
              is_open)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10, $11, true)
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
    Extension(lookups): Extension<AppLookups>,
    WithRole { app, .. }: WithRole<Launcher>,
    CodedJson(asked): CodedJson<RegisterLaunch>,
) -> Result<Json<LaunchRegistered>, Refused> {
    asked.check_new().map_err(|e| invalid(e.to_string()))?;
    let (enrolled, found) = reachable(&state, &lookups, &app, &asked).await?;
    let credential = random_token(PREFIX).map_err(|e| {
        unavailable(RequestError::Internal(match e {
            TokenError::Random(_) => "the system gave no randomness for a launch",
            TokenError::Encoding(_) => "the credential of a launch could not be encoded",
        }))
    })?;
    let mut tx = begin_recorded(&state.audit, &state.pool, &[])
        .await
        .map_err(unavailable)?;
    // Only with the write lock held: the role may have ended while this waited for it.
    let now = usable_now(&state)?;
    // Not told what is of a permission that was withdrawn since, nor without what is new.
    if check(&mut tx, &app, &asked, now).await? != enrolled {
        return Err(not_now());
    }
    let end_before = lease_from(now)?;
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
        services: found.services,
        ssh: found.ssh,
        commit: found.commit,
    }))
}

/// The answer to a renewal at `now` of a lease that ends at `end_before`, if that was renewed or
/// registered just now. A lease that ends later than a new one would is of a clock that ran ahead.
fn as_it_is(end_before: i64, now: i64) -> Option<Json<Renewed>> {
    lease_end(now)
        .is_some_and(|new| new.abs_diff(end_before) < RENEWED_JUST_NOW)
        .then_some(Json(Renewed { end_before }))
}

/// `POST /v1/launch/renew`, by the credential: the lease goes on from now. Within
/// [`RENEWED_JUST_NOW`] of the last time it stays as it is, without the write lock or an entry.
pub(in crate::api) async fn renew(
    State(state): State<AppState>,
    launch: AppLaunch,
    CodedJson(Nothing {}): CodedJson<Nothing>,
) -> Result<Json<Renewed>, Refused> {
    if let Some(answer) = as_it_is(launch.end_before(), usable_now(&state)?) {
        return Ok(answer);
    }
    let mut confirmed = launch.confirm(&state).await?;
    // Another call may have renewed it while this waited for the write lock.
    if let Some(answer) = as_it_is(confirmed.end_before(), confirmed.now()) {
        return Ok(answer);
    }
    let end_before = lease_from(confirmed.now())?;
    let change = extend(&mut confirmed, end_before).await?;
    confirmed
        .commit(&state, vec![change])
        .await
        .map_err(|e| failed(e, "Renew it again: that changes only the end of the lease"))?;
    Ok(Json(Renewed { end_before }))
}

/// Have the lease of the launch end at `end_before`. Returns the entry to commit with it.
async fn extend(confirmed: &mut Confirmed, end_before: i64) -> Result<AuditEvent, Refused> {
    let who = confirmed.launch().principal();
    let generation = confirmed.launch().generation().clone();
    sqlx::query(
        "UPDATE proxy_launches SET end_before = $3, confirmed_before = $3
         WHERE principal = $1 AND generation = $2",
    )
    .bind(principal(&who))
    .bind(generation.as_str())
    .bind(end_before)
    .execute(&mut **confirmed.tx())
    .await
    .map_err(unavailable)?;
    Ok(AuditEvent::LaunchRenewed(audit::LaunchRenewed {
        principal: who,
        generation,
        end_before,
    }))
}

/// Close the launch `generation` of `who`, the app named `app`. Does nothing to one that ended.
async fn end(
    state: &AppState,
    (who, app): (&Principal, &AppName),
    generation: &Id,
) -> Result<StatusCode, Refused> {
    state
        .requests
        .end_launch(who, generation, Ending::Closed)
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
/// project that is not enrolled any more. One that was closed is answered at once.
pub(super) async fn close(
    State(state): State<AppState>,
    WithRole { app, .. }: WithRole<Launcher>,
    CodedJson(Close { generation }): CodedJson<Close>,
) -> Result<StatusCode, Refused> {
    let who = Principal::Launcher(app.id);
    let was_closed: Option<bool> = sqlx::query_scalar(concat!(
        "SELECT ",
        is_closed!("l"),
        " FROM proxy_launches l WHERE l.principal = $1 AND l.generation = $2"
    ))
    .bind(principal(&who))
    .bind(generation.as_str())
    .fetch_optional(&state.pool)
    .await
    .map_err(unavailable)?;
    match was_closed {
        None => Err(no_launch()),
        // For good, so there is nothing to write.
        Some(true) => Ok(StatusCode::NO_CONTENT),
        Some(false) => end(&state, (&who, &app.name), &generation).await,
    }
}

/// `POST /v1/launch/close`, by the credential: that launch and no other.
pub(super) async fn close_own(
    State(state): State<AppState>,
    launch: AnyLaunch,
    CodedJson(Close { generation }): CodedJson<Close>,
) -> Result<StatusCode, Refused> {
    if generation != *launch.generation() {
        return Err(no_launch());
    }
    // Whoever holds the credential cannot make others wait for the write lock again and again.
    if launch.was_closed() {
        return Ok(StatusCode::NO_CONTENT);
    }
    let who = launch.principal();
    end(&state, (&who, launch.name()), &generation).await
}
