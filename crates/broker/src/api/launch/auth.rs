//! Who calls by the launch of a trusted app: whoever shows its credential, `wdl_` and 32 random
//! bytes in base64url. Warden gave it to the app once and keeps only its SHA-256.

use axum::extract::FromRequestParts;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode, Uri};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use secrecy::SecretString;
use sqlx::Row as _;
use warden_broker_proto::operation::Principal;
use warden_broker_proto::{AppName, Id, SessionLabel};

use crate::AppState;
use crate::agents::{TokenError, key_hash, random_token};
use crate::api::coded::Refused;
use crate::audit::{AuditError, AuditEvent};
use crate::launcher::enrolment;
use crate::operation::{is_closed, is_launcher, live_app_lease};
use crate::requests::launches::Ending;
use crate::requests::{
    ActingApp, NamedCall, RequestError, WriteTx, begin_recorded, commit_recorded, parse,
};
use crate::signed::has_signing_headers;

/// The scheme of `Authorization` for a credential of a launch.
pub(super) const SCHEME: &str = "WardenLaunch";

/// What every credential of a launch starts with.
const PREFIX: &str = "wdl_";

/// The credential of a new launch, of an app or an agent.
pub(super) fn new_credential() -> Result<SecretString, RequestError> {
    random_token(PREFIX).map_err(|e| {
        RequestError::Internal(match e {
            TokenError::Random(_) => "the system gave no randomness for a launch",
            TokenError::Encoding(_) => "the credential of a launch could not be encoded",
        })
    })
}

/// Extractor: the launch whose credential came as `Authorization: WardenLaunch wdl_…`. Its lease
/// goes on, it was not closed, its app holds the role `launcher`, and its project is enrolled. All
/// of that is read for each request, before its body, and only here is one made.
///
/// It can have ended since. What gives something by a launch does so with a [`Confirmed`], which
/// only [`AppLaunch::confirm`] makes.
///
/// Whoever shows no credential of a launch gets 401, without being told what was wrong with it.
pub(crate) struct AppLaunch {
    launch: AnyLaunch,
    project: Id,
    labels: Labels,
    end_before: i64,
}

/// What its app said of a launch when it registered it, which it cannot change since.
struct Labels {
    session: Id,
    /// The name of the project, for the owner.
    of_project: SessionLabel,
    /// The name of the session, for the owner.
    of_session: SessionLabel,
}

/// Extractor: as [`AnyLaunch`], but its app must still be a launcher. Only for what it learns of the
/// calls that the launch asked for: what became of them stays true once the launch is over.
pub(super) struct KnownLaunch(pub(super) AnyLaunch);

/// Extractor: which launch the credential is of, also if that is over or not enrolled any more.
/// Only for what ends the launch or a call of it.
pub(super) struct AnyLaunch {
    app: Id,
    name: AppName,
    generation: Id,
    was_closed: bool,
}

impl AnyLaunch {
    /// Whether it was ended for good when it was read. That stays so, so whoever only wants it
    /// ended has nothing to write, and need not wait for the write lock.
    pub(super) const fn was_closed(&self) -> bool {
        self.was_closed
    }

    /// How the ledger names its app.
    pub(super) fn principal(&self) -> Principal {
        Principal::Launcher(self.app.clone())
    }

    /// Its app, as whoever makes or withdraws a request.
    pub(super) fn app(&self) -> ActingApp {
        ActingApp {
            id: self.app.clone(),
            name: self.name.clone(),
        }
    }

    /// The call that `operation` is, if this launch asked for it.
    pub(super) fn call(&self, operation: Id) -> NamedCall {
        NamedCall {
            app: self.app.clone(),
            generation: self.generation.clone(),
            operation,
        }
    }

    /// The name of its app.
    pub(super) const fn name(&self) -> &AppName {
        &self.name
    }

    /// Which launch of the app it is.
    pub(super) const fn generation(&self) -> &Id {
        &self.generation
    }

    /// End it for good if its lease is over, so that no clock that is set back makes it live again
    /// for whoever is told that it is over. Returns whether it is.
    async fn lapse(&self, state: &AppState) -> Result<bool, Refused> {
        let who = self.principal();
        let ended = state
            .requests
            .end_launch(&who, &self.generation, Ending::Lapsed);
        ended.await.map_err(unavailable)
    }
}

/// A launch that is live and whose project is enrolled, in the write transaction that this holds:
/// the end of the launch, of the role and of the enrolment all wait for it. Whatever changes
/// something for a launch takes this, and it is made by [`AppLaunch::confirm`] alone, so no route
/// can leave the check out or make its change in another transaction.
pub(super) struct Confirmed {
    launch: AnyLaunch,
    end_before: i64,
    tx: WriteTx,
    now: i64,
}

impl AppLaunch {
    /// When its lease ended as it was read. It can have been renewed or ended since.
    pub(crate) const fn end_before(&self) -> i64 {
        self.end_before
    }

    /// Its app, as whoever makes a request.
    pub(crate) fn app(&self) -> ActingApp {
        self.launch.app()
    }

    /// Which launch of the app it is.
    pub(crate) const fn generation(&self) -> &Id {
        &self.launch.generation
    }

    /// As [`AnyLaunch::call`].
    pub(super) fn call(&self, operation: Id) -> NamedCall {
        self.launch.call(operation)
    }

    /// The session that it is of.
    pub(crate) const fn session(&self) -> &Id {
        &self.labels.session
    }

    pub(crate) const fn project(&self) -> &Id {
        &self.project
    }

    pub(crate) const fn project_label(&self) -> &SessionLabel {
        &self.labels.of_project
    }

    pub(crate) const fn session_label(&self) -> &SessionLabel {
        &self.labels.of_session
    }

    /// Check the launch again in a write transaction of its own, by the time after the wait for
    /// the lock. Refused with 410 if it is over, 403 if its project is not enrolled any more, and
    /// 503 if that cannot be told or the audit log cannot be written.
    pub(super) async fn confirm(self, state: &AppState) -> Result<Confirmed, Refused> {
        let Self {
            launch, project, ..
        } = self;
        let mut tx = begin_recorded(&state.audit, &state.pool, &[])
            .await
            .map_err(unavailable)?;
        let now = usable_now(state)?;
        let lease = live_app_lease(&mut tx, &launch.app, &launch.generation, now).await;
        let Some(end_before) = lease.map_err(unavailable)? else {
            // It is not live any more after the wait for the write lock. As for the extractor,
            // it is over if it was ended or its lease is: a clock set back says neither.
            let is_ended = is_ended(&mut tx, &launch, now).await?;
            // The lapse needs the lock.
            drop(tx);
            let has_lapsed = launch.lapse(state).await?;
            return Err(if is_ended || has_lapsed {
                launch_over()
            } else {
                not_now()
            });
        };
        let enrolled = enrolment::read(&mut tx, &launch.app, &project).await;
        if enrolled.map_err(unavailable)?.is_none() {
            return Err(not_enrolled());
        }
        Ok(Confirmed {
            launch,
            end_before,
            tx,
            now,
        })
    }
}

impl Confirmed {
    /// When its lease ends.
    pub(super) const fn end_before(&self) -> i64 {
        self.end_before
    }

    /// Which launch it is.
    pub(super) const fn launch(&self) -> &AnyLaunch {
        &self.launch
    }

    /// The time at which it was live, for all that the transaction stores.
    pub(super) const fn now(&self) -> i64 {
        self.now
    }

    /// The transaction in which it is live.
    pub(super) const fn tx(&mut self) -> &mut WriteTx {
        &mut self.tx
    }

    /// Commit what was stored by it together with the entries `changes`, or none of it.
    pub(super) async fn commit(
        self,
        state: &AppState,
        changes: Vec<AuditEvent>,
    ) -> Result<(), AuditError> {
        commit_recorded(&state.audit, self.tx, changes).await
    }
}

/// Whether `launch` was closed, or its app is no launcher at `now`.
async fn is_ended(tx: &mut WriteTx, launch: &AnyLaunch, now: i64) -> Result<bool, Refused> {
    sqlx::query_scalar(concat!(
        "SELECT ",
        is_closed!("l"),
        " OR NOT ",
        is_launcher!("l.launcher_app", "$3"),
        " FROM proxy_launches l
         WHERE l.principal = 'launcher:' || $1 AND l.generation = $2"
    ))
    .bind(launch.app.as_str())
    .bind(launch.generation.as_str())
    .bind(now)
    .fetch_one(&mut **tx)
    .await
    .map_err(unavailable)
}

pub(super) fn unauthorized() -> Refused {
    let why = "unauthorized".to_owned();
    Refused::Coded(StatusCode::UNAUTHORIZED, "unauthorized", why)
}

/// The refusal of a call by a launch that ended.
pub(super) fn launch_over() -> Refused {
    let why = "the launch is over: register a new one".to_owned();
    Refused::Coded(StatusCode::GONE, "launch_over", why)
}

/// The refusal of a project that the launcher may ask nothing for.
pub(super) fn not_enrolled() -> Refused {
    let why = "the launcher is not enrolled for this project".to_owned();
    Refused::Coded(StatusCode::FORBIDDEN, "not_enrolled", why)
}

/// The answer to a call that failed here with `e`, which only the server's log has.
pub(super) fn unavailable(e: impl Into<RequestError>) -> Refused {
    tracing::error!(error = %e.into(), "the call of a launcher failed");
    not_now()
}

/// The answer to a call that can be made again as it is: nothing was changed.
pub(super) fn not_now() -> Refused {
    let why = "launch state unavailable: try again".to_owned();
    Refused::Coded(StatusCode::SERVICE_UNAVAILABLE, "unavailable", why)
}

/// Now, by a clock that can judge a lease.
pub(super) fn usable_now(state: &AppState) -> Result<i64, Refused> {
    state.clock.usable_now().ok_or_else(not_now)
}

/// As [`credential_hash`].
fn shown(parts: &Parts) -> Option<String> {
    credential_hash(&parts.uri, &parts.headers)
}

/// The hash of the one credential that a request to `uri` with `headers` has, if it has nothing
/// else that says who calls, and no query.
pub(super) fn credential_hash(uri: &Uri, headers: &HeaderMap) -> Option<String> {
    if uri.query().is_some() || has_signing_headers(headers) {
        return None;
    }
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let value = values.next().filter(|_| values.next().is_none())?;
    let value = value.to_str().ok()?;
    let credential = value.strip_prefix(SCHEME)?.strip_prefix(' ')?;
    let random = URL_SAFE_NO_PAD.decode(credential.strip_prefix(PREFIX)?);
    random
        .is_ok_and(|bytes| bytes.len() == 32)
        .then(|| key_hash(credential))
}

/// What a launch is at some time.
struct Found {
    launch: AnyLaunch,
    project: Id,
    labels: Labels,
    end_before: i64,
    /// Its app is no launcher.
    has_no_role: bool,
    is_lapsed: bool,
    has_begun: bool,
}

/// The launch whose credential `parts` show, at `now`. The lookup is by the hash of what is
/// random, so how long it takes says nothing of a credential that is stored.
async fn find(parts: &Parts, state: &AppState, now: i64) -> Result<Found, Refused> {
    let hash = shown(parts).ok_or_else(unauthorized)?;
    let row = sqlx::query(concat!(
        "SELECT t.id, t.name, l.generation, l.project, l.confirmed_before,
             l.session_id, l.project_label, l.session_label,
             l.confirmed_before <= $2 AS is_lapsed, l.started <= $2 AS has_begun, ",
        is_closed!("l"),
        " AS was_closed, NOT ",
        is_launcher!("l.launcher_app", "$2"),
        " AS has_no_role
         FROM proxy_launches l JOIN trusted_apps t ON t.id = l.launcher_app
         WHERE l.credential_hash = $1"
    ))
    .bind(hash)
    .bind(now)
    .fetch_optional(&state.pool)
    .await
    .map_err(unavailable)?
    .ok_or_else(|| {
        tracing::warn!("a call was refused: it shows no credential of a launch");
        unauthorized()
    })?;
    let found = || -> Result<Found, RequestError> {
        Ok(Found {
            launch: AnyLaunch {
                app: parse(&row, "id")?,
                name: parse(&row, "name")?,
                generation: parse(&row, "generation")?,
                was_closed: row.try_get("was_closed")?,
            },
            project: parse(&row, "project")?,
            labels: Labels {
                session: parse(&row, "session_id")?,
                of_project: parse(&row, "project_label")?,
                of_session: parse(&row, "session_label")?,
            },
            end_before: row.try_get("confirmed_before")?,
            has_no_role: row.try_get("has_no_role")?,
            is_lapsed: row.try_get("is_lapsed")?,
            has_begun: row.try_get("has_begun")?,
        })
    };
    found().map_err(unavailable)
}

impl FromRequestParts<AppState> for AnyLaunch {
    type Rejection = Refused;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Refused> {
        // Which launch it is does not depend on the time.
        let found = find(parts, state, state.clock.now()).await?;
        Ok(found.launch)
    }
}

impl FromRequestParts<AppState> for KnownLaunch {
    type Rejection = Refused;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Refused> {
        let found = find(parts, state, usable_now(state)?).await?;
        if found.has_no_role {
            return Err(launch_over());
        }
        Ok(Self(found.launch))
    }
}

impl FromRequestParts<AppState> for AppLaunch {
    type Rejection = Refused;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Refused> {
        let now = usable_now(state)?;
        let found = find(parts, state, now).await?;
        let (launch, project) = (found.launch, found.project);
        if launch.was_closed || found.has_no_role {
            return Err(launch_over());
        }
        if found.is_lapsed {
            // Its launcher may have renewed it since it was read.
            return Err(if launch.lapse(state).await? {
                launch_over()
            } else {
                not_now()
            });
        }
        // The clock was set back since, so it does not say whether the lease goes on.
        if !found.has_begun {
            return Err(not_now());
        }
        let mut conn = state.pool.acquire().await.map_err(unavailable)?;
        let enrolled = enrolment::read(&mut conn, &launch.app, &project).await;
        if enrolled.map_err(unavailable)?.is_none() {
            return Err(not_enrolled());
        }
        Ok(Self {
            launch,
            project,
            labels: found.labels,
            end_before: found.end_before,
        })
    }
}

#[cfg(test)]
mod tests {
    use axum::http::Request;

    use super::*;

    /// The route refuses a signed request before it gets here, so only this tells that the
    /// credential itself is not taken beside a header of one.
    #[test]
    fn a_credential_beside_a_signing_header_is_not_shown() {
        let random = URL_SAFE_NO_PAD.encode([7_u8; 32]);
        let request =
            Request::builder().header(AUTHORIZATION, format!("{SCHEME} {PREFIX}{random}"));
        let (mut parts, ()) = request.body(()).unwrap().into_parts();
        assert!(shown(&parts).is_some());
        let agent = "desk-app".parse().unwrap();
        parts.headers.insert("warden-agent", agent);
        assert!(shown(&parts).is_none());
    }
}
