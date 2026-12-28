//! Trusted apps, authenticated by a signed request.

use std::marker::PhantomData;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use serde::de::IntoDeserializer as _;
use serde::de::value::{Error as ValueError, StringDeserializer};
use serde::{Deserialize as _, Serialize};
use sqlx::{PgExecutor, Row as _};
use warden_broker_proto::{AppName, AppRole, Id};

use super::{AuthRejection, clock_wrong};
use crate::AppState;
use crate::signed::{SignedAgent, SignedApp};

/// A role that an app holds now.
#[derive(Serialize)]
pub(crate) struct HeldRole {
    /// The role.
    pub(crate) role: AppRole,
    /// When it ends, in unix seconds.
    pub(crate) ends_at: i64,
}

/// Extractor: a trusted app that signed this request, with the roles it holds now. An app whose
/// every role ended still is one, with no roles, until it is removed: to have authenticated allows
/// nothing by itself. Anyone else gets 401: an agent, the owner, and a request that
/// [`crate::signed::verify`] did not check.
pub(crate) struct TrustedApp {
    /// The ID of the app.
    pub(crate) id: Id,
    /// Its name.
    pub(crate) name: AppName,
    /// The roles that did not end, by name; possibly none.
    pub(crate) roles: Vec<HeldRole>,
}

/// The roles that the app `id` holds at `now`, or `None` if it was removed.
async fn held_roles(
    db: impl PgExecutor<'_>,
    id: &Id,
    now: i64,
) -> Result<Option<Vec<HeldRole>>, sqlx::Error> {
    // An app without a role is one row without a role; a removed one is no row.
    let rows = sqlx::query(
        "SELECT r.role, r.ends_at FROM trusted_apps a
         LEFT JOIN trusted_app_roles r
             ON r.app_id = a.id AND r.removed_at IS NULL AND r.ends_at > $2
         WHERE a.id = $1 AND a.removed_at IS NULL
         ORDER BY r.role",
    )
    .bind(id.as_str())
    .bind(now)
    .fetch_all(db)
    .await?;
    if rows.is_empty() {
        return Ok(None);
    }
    let mut roles = Vec::new();
    for row in rows {
        let Some(role) = row.try_get::<Option<String>, _>("role")? else {
            continue;
        };
        let stored: StringDeserializer<ValueError> = role.into_deserializer();
        roles.push(HeldRole {
            role: AppRole::deserialize(stored).map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
            ends_at: row.try_get("ends_at")?,
        });
    }
    Ok(Some(roles))
}

/// Whether the app `id` holds `role` at `now`.
pub(crate) async fn is_held(
    db: impl PgExecutor<'_>,
    id: &Id,
    role: AppRole,
    now: i64,
) -> Result<bool, sqlx::Error> {
    let roles = held_roles(db, id, now).await?;
    Ok(roles.is_some_and(|roles| roles.iter().any(|held| held.role == role)))
}

impl FromRequestParts<AppState> for TrustedApp {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let signed = parts.extensions.get::<SignedApp>().ok_or_else(|| {
            if let Some(agent) = parts.extensions.get::<SignedAgent>() {
                tracing::warn!(
                    agent = %agent.agent(),
                    "signed request refused: an agent is not a trusted app"
                );
            }
            AuthRejection::Unauthorized.into_response()
        })?;
        let now = state.clock.usable_now().ok_or_else(clock_wrong)?;
        // Read again for each request, also whether the app was removed since its signature was
        // checked.
        match held_roles(&state.pool, signed.id(), now).await {
            Ok(Some(roles)) => Ok(Self {
                id: signed.id().clone(),
                name: signed.name().clone(),
                roles,
            }),
            Ok(None) => Err(AuthRejection::Unauthorized.into_response()),
            Err(e) => {
                tracing::error!(app = %signed.name(), error = %e, "reading an app's roles failed");
                Err(AuthRejection::Internal.into_response())
            }
        }
    }
}

/// A role that a route needs, as a type.
pub(crate) trait RequiredRole: Send + Sync + 'static {
    /// The role.
    const ROLE: AppRole;
}

/// [`AppRole::ApprovalScreen`].
pub(crate) enum ApprovalScreen {}

impl RequiredRole for ApprovalScreen {
    const ROLE: AppRole = AppRole::ApprovalScreen;
}

/// [`AppRole::Launcher`].
pub(crate) enum Launcher {}

impl RequiredRole for Launcher {
    const ROLE: AppRole = AppRole::Launcher;
}

/// Extractor: a [`TrustedApp`] that holds the role `R` now. Anyone else gets 401 as there, and an
/// app 403 if it never had the role, or the role ended or was removed.
pub(crate) struct WithRole<R: RequiredRole> {
    /// The app.
    pub(crate) app: TrustedApp,
    role: PhantomData<R>,
}

impl<R: RequiredRole> FromRequestParts<AppState> for WithRole<R> {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let app = TrustedApp::from_request_parts(parts, state).await?;
        if app.roles.iter().any(|held| held.role == R::ROLE) {
            Ok(Self {
                app,
                role: PhantomData,
            })
        } else {
            tracing::warn!(
                app = %app.name,
                role = R::ROLE.as_str(),
                "signed request refused: the app does not hold the role"
            );
            Err(AuthRejection::Forbidden.into_response())
        }
    }
}

#[cfg(test)]
mod tests;
