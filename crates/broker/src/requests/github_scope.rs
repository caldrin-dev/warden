//! GitHub token grants are scoped to repositories. Those stored before that named
//! none, so nothing can be minted under them: they end when the broker starts.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sqlx::{PgConnection, Row as _};
use warden_broker_proto::github_permissions::{Permission, PermissionSet};
use warden_broker_proto::github_token::{
    GithubTokenAccess, GrantRepository, GrantScope, OLD_CLIENT,
};
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{AgentName, Id};

use super::choice::{Asked, Choice, Kept, LeftOut, named_once};
use super::github_permissions::{
    InstallationCheck, StoredPermissions, left_out_of_default, refused_extras,
};
use super::revocation::{commit_ending, end_access};
use super::{RequestError, Requests, begin, begin_recorded, commit_recorded, over_by, parse};
use crate::audit::Log;
use crate::audit::{AuditEvent, GithubRepositoriesResolved, GithubUnscopedEnded};
use crate::github_app::{self, MintError, ResolvedRepository};

/// Why a request naming repositories of more than one account is refused: one
/// installation is one account.
const ONE_ACCOUNT: &str = "the repositories of one request must belong to one account";

/// Check a GitHub token request without asking GitHub or reading the App's key.
///
/// # Errors
/// [`RequestError::Rejected`] for a request naming no repository (a CLI from
/// before grants were scoped) or repositories of more than one owner.
pub(super) fn owner(repositories: &[RepoName]) -> Result<&str, RequestError> {
    let Some(first) = repositories.first() else {
        return Err(RequestError::Rejected(OLD_CLIENT.to_owned()));
    };
    if repositories
        .iter()
        .any(|r| !r.owner().eq_ignore_ascii_case(first.owner()))
    {
        return Err(RequestError::Rejected(ONE_ACCOUNT.to_owned()));
    }
    Ok(first.owner())
}

/// A repository of a request, as GitHub resolved it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedRepository {
    /// GitHub's id for it.
    pub id: u64,
    /// Its name in GitHub's case.
    pub name: RepoName,
    /// The name the grant being renewed had, when GitHub's differs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renamed_from: Option<RepoName>,
}

/// What a request's repository names resolved to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Resolution {
    /// The App reaches every repository named.
    Resolved(Vec<ScopedRepository>),
    /// GitHub says the App cannot reach one of them (not installed, or no such
    /// repository).
    NotAccessible,
}

impl Resolution {
    /// The scope an approval of this resolution grants; `None` when it is not
    /// resolved, names nothing, or repeats a repository.
    #[must_use]
    pub fn scope(&self) -> Option<GrantScope> {
        let Self::Resolved(list) = self else {
            return None;
        };
        GrantScope::repositories(
            list.iter()
                .map(|r| GrantRepository {
                    name: r.name.clone(),
                    id: r.id,
                })
                .collect(),
        )
    }
}

/// An active grant that approving the request would end, because it covers one of
/// the same repositories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplacedGrant {
    /// The grant.
    pub grant_id: Id,
    /// What it covers.
    pub scope: GrantScope,
    /// The permissions its tokens have.
    pub permissions: PermissionSet,
    /// The extras it was approved with, `metadata:read` aside, in name order: empty
    /// for none. The page marks them in its permission list.
    pub extras: Vec<Permission>,
    /// The repositories the owner left out of it, as its request named them.
    pub left_out_repositories: Vec<RepoName>,
    /// The permissions the owner left out of it or of a grant it renews, in name order.
    pub left_out: Vec<Permission>,
    /// When it ends, in Unix seconds.
    pub not_after: i64,
    /// Whether it is for scheduled reads, which no other request uses.
    pub scheduled: bool,
}

/// What the approval page of a GitHub token request shows and binds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubPending {
    /// The repositories as GitHub resolved them.
    pub resolution: Resolution,
    /// The agent's grants that approving would end.
    pub replaces: Vec<ReplacedGrant>,
    /// The agent's other active grants on the same repositories, approved with other
    /// extras, which approving leaves alone. Shown, never bound: the owner does not
    /// decide on them here.
    pub also_live: Vec<ReplacedGrant>,
    /// The permissions the grant will hold: those the request was created with, less
    /// what the owner left out. Its `left_out_before` is not as stored but as the owner's
    /// default holds it at this render: at its level, and without the names it does not
    /// hold. Shown, never bound.
    pub permissions: StoredPermissions,
    /// The extras the grant will hold; `None` for none.
    pub extras: Option<PermissionSet>,
    /// What was asked and the grant will not hold. The rest of this describes the
    /// access without it.
    pub left_out: LeftOut,
    /// The extras above that the owner's allowlist does not hold now, in name
    /// order, read at this render: approving is refused while there are any.
    pub not_allowed: Vec<Permission>,
    /// Whether the App's installation holds the permissions, read at this render.
    pub installation: InstallationCheck,
    /// Whether the client that asked can use a grant with fewer repositories.
    pub accepts_partial: bool,
}

/// `text` behind its length in bytes, so that no two lists of parts read the same.
fn part(text: &str) -> String {
    format!("{}:{text}", text.len())
}

/// Every one of `items` as a [`part`].
fn parts(items: impl Iterator<Item = String>) -> String {
    items.map(|item| part(&item)).collect()
}

impl GithubPending {
    /// What the approval binds, each part behind its length: the App's digest, the id and
    /// lowercased name of every repository granted, the full permission set, its extras or
    /// `none`, the ids of the repositories and the permissions left out, and the grants
    /// replaced. What the installation holds is not bound: it is checked at render, at
    /// approval and at each mint.
    #[must_use]
    pub fn digest_input(&self, app_digest: &str) -> String {
        let repositories = match &self.resolution {
            Resolution::Resolved(list) => parts(
                list.iter()
                    .flat_map(|r| [r.id.to_string(), r.name.as_str().to_ascii_lowercase()]),
            ),
            Resolution::NotAccessible => "not accessible".to_owned(),
        };
        let extras = self
            .extras
            .as_ref()
            .map_or_else(|| "none".to_owned(), ToString::to_string);
        let left_out = &self.left_out;
        let bound = [
            app_digest.to_owned(),
            repositories,
            self.permissions.full.to_string(),
            extras,
            parts(left_out.repositories.iter().map(|r| r.id.to_string())),
            parts(left_out.permissions.iter().map(ToString::to_string)),
            parts(self.replaces.iter().map(|r| r.grant_id.to_string())),
        ];
        format!("warden github-token scope v3\0{}", parts(bound.into_iter()))
    }

    /// Lowercase hex SHA-256 over what this binds, the App's digest among it.
    #[must_use]
    pub fn digest(&self, app_digest: &str) -> String {
        hex::encode(Sha256::digest(self.digest_input(app_digest).as_bytes()))
    }

    /// Whether there is anything to choose from: more than one repository, or more than
    /// one permission besides `metadata:read`, all of them known. While GitHub cannot say
    /// what the App holds, no choice could be approved.
    #[must_use]
    pub fn offers_choice(&self) -> bool {
        let Some(scope) = self.resolution.scope() else {
            return false;
        };
        let permissions = self.permissions.full.iter();
        self.installation != InstallationCheck::Unreadable
            && (scope.list().len() > 1
                || permissions.filter(|p| p.name() != "metadata").count() > 1)
    }

    /// Check that `choice`, to be shown as ticks, names nothing but what this holds. It
    /// may keep too little to be approved.
    ///
    /// # Errors
    /// [`RequestError::Rejected`], with a fixed text, when it does not.
    pub(crate) fn check_ticks(&self, choice: &Choice) -> Result<(), RequestError> {
        let repositories = match &self.resolution {
            Resolution::Resolved(list) => list.as_slice(),
            Resolution::NotAccessible => &[],
        };
        named_once(repositories, &self.permissions.full, choice).map(drop)
    }
}

/// What GitHub's `answer` means for a request. `renewing` is the scope of the grant
/// being renewed, if any: a repository it holds under another name carries that name
/// as `renamed_from`.
///
/// # Errors
/// [`RequestError::GithubUnavailable`] when the answer is anything but the
/// repositories or "not accessible": nothing GitHub said is in it.
pub(super) fn resolution_of(
    answer: Result<Vec<ResolvedRepository>, MintError>,
    renewing: Option<&GrantScope>,
) -> Result<Resolution, RequestError> {
    match answer {
        Ok(found) => Ok(Resolution::Resolved(
            found
                .into_iter()
                .map(|r| ScopedRepository {
                    renamed_from: renewing
                        .map_or(&[][..], GrantScope::list)
                        .iter()
                        .find(|held| held.id == r.id && !held.name.matches(&r.name))
                        .map(|held| held.name.clone()),
                    id: r.id,
                    name: r.name,
                })
                .collect(),
        )),
        Err(MintError::NotAccessible) => Ok(Resolution::NotAccessible),
        Err(e) => {
            // The text of a `MintError` is fixed: nothing GitHub said is in it.
            tracing::warn!(error = %e, "GitHub could not resolve the repositories of a request");
            Err(RequestError::GithubUnavailable)
        }
    }
}

/// The `github_repositories_resolved` entry for `resolution` of request `id`.
pub(super) fn resolution_event(id: &Id, resolution: &Resolution) -> AuditEvent {
    let (repository_ids, accessible) = match resolution {
        Resolution::Resolved(list) => (list.iter().map(|r| r.id).collect(), true),
        Resolution::NotAccessible => (Vec::new(), false),
    };
    AuditEvent::GithubRepositoriesResolved(GithubRepositoriesResolved {
        request_id: id.clone(),
        repository_ids,
        accessible,
    })
}

/// Refuse a database in which what an active grant or a pending request allows is not
/// JSON. Only the broker writes these, so the database was damaged or changed by something
/// else, and what else is wrong with it is unknown. Ending the grant and going on would
/// hide that, so the owner decides.
///
/// # Errors
/// [`RequestError::Corrupt`], which names the first one and what to do and quotes nothing
/// that is stored; storage failures.
async fn refuse_damaged(conn: &mut PgConnection, now: i64) -> Result<(), RequestError> {
    let damaged = sqlx::query(
        "SELECT 'grant' AS what, id, agent FROM grants \
                 WHERE revoked_at IS NULL AND not_after > $1 AND NOT json_valid(view) \
                 UNION ALL SELECT 'request', id, agent FROM requests \
                 WHERE status = 'pending' AND NOT json_valid(body) LIMIT 1",
    )
    .bind(over_by(now))
    .fetch_optional(conn)
    .await?;
    let Some(row) = damaged else {
        return Ok(());
    };
    let what: String = row.try_get("what")?;
    let id: Id = parse(&row, "id")?;
    // The name can be damaged too.
    let or_revoke = parse::<AgentName>(&row, "agent").map_or_else(
        |_| String::new(),
        |agent| {
            format!(
                ", or run `warden-server agent revoke {agent}`, which ends everything that \
                 agent holds"
            )
        },
    );
    Err(RequestError::Corrupt(format!(
        "what {what} {id} allows is not JSON, so the database was damaged or changed by \
         something other than warden; restore the database and the audit log from a \
         backup{or_revoke}"
    )))
}

impl Requests {
    /// What the repositories of a GitHub token request resolved to, resolving them
    /// on the first call: the broker asks GitHub, writes `github_repositories_resolved`
    /// and stores the answer, which later calls reuse. With the agent's grants that
    /// approving would end, the permissions the request was created with and, read
    /// from GitHub at each call, whether the App's installation holds them. With a
    /// `choice`, all of this is for what it keeps; `accepts_partial` says whether the
    /// client can use a grant with fewer repositories.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] for a `choice` that is not made of what was asked (see
    /// [`Asked::keep`]), [`RequestError::Corrupt`] when the stored permissions do not
    /// parse, [`RequestError::GithubUnavailable`] when GitHub cannot say, or
    /// [`RequestError::Unavailable`] when the App cannot be read (nothing
    /// is stored, so a later call asks again); the audit and storage failures.
    pub(super) async fn github_pending(
        &self,
        id: &Id,
        agent: &AgentName,
        access: &GithubTokenAccess,
        app: &crate::policy::GithubAppKey,
        choice: Option<&Choice>,
        accepts_partial: bool,
    ) -> Result<GithubPending, RequestError> {
        let permissions = self.stored_permissions(id).await?;
        let legacy = access.is_legacy();
        let resolution = if legacy {
            // Nothing to ask GitHub; approving it is refused, and so is any choice.
            Resolution::Resolved(Vec::new())
        } else if let Some(resolution) = self.stored_resolution(id).await? {
            resolution
        } else {
            self.resolve_and_store(id, access, app).await?
        };
        let asked = Asked {
            names: access.repositories.clone(),
            resolution,
            permissions,
            extras: access.extra_permissions.clone(),
            accepts_partial,
        };
        // Before anything is worked out from it, so that all of it is about what is kept.
        let Kept {
            resolution,
            mut permissions,
            extras,
            left_out,
        } = match choice {
            Some(choice) => asked.keep(choice)?,
            None => asked.whole(),
        };
        if legacy {
            return Ok(GithubPending {
                resolution,
                replaces: Vec::new(),
                also_live: Vec::new(),
                permissions,
                extras,
                left_out,
                not_allowed: Vec::new(),
                installation: InstallationCheck::Unreadable,
                accepts_partial,
            });
        }
        let replaces = self
            .replaced_grants(agent, &resolution, extras.as_ref())
            .await?;
        let also_live = self
            .also_live_grants(agent, &resolution, extras.as_ref())
            .await?;
        let allowlist = app.permissions();
        permissions.left_out_before =
            left_out_of_default(&allowlist.default, &permissions.left_out_before);
        let not_allowed = extras
            .as_ref()
            .map_or_else(Vec::new, |extras| refused_extras(extras, allowlist));
        let installation = self.installation_check(app, &permissions.full).await?;
        Ok(GithubPending {
            resolution,
            replaces,
            also_live,
            permissions,
            extras,
            left_out,
            not_allowed,
            installation,
            accepts_partial,
        })
    }

    /// The answer stored for request `id`, if any.
    pub(super) async fn stored_resolution(
        &self,
        id: &Id,
    ) -> Result<Option<Resolution>, RequestError> {
        let Some(row) =
            sqlx::query("SELECT resolution FROM github_repositories WHERE request_id = $1")
                .bind(id.as_str())
                .fetch_optional(&self.pool)
                .await?
        else {
            return Ok(None);
        };
        let text: String = row.try_get("resolution")?;
        Ok(Some(serde_json::from_str(&text)?))
    }

    /// Ask GitHub, record that it was asked, and keep the first answer stored.
    async fn resolve_and_store(
        &self,
        id: &Id,
        access: &GithubTokenAccess,
        app: &crate::policy::GithubAppKey,
    ) -> Result<Resolution, RequestError> {
        let answer =
            github_app::resolve(&self.github, app, &access.repositories, self.clock.now()).await;
        let resolution = resolution_of(answer, None)?;
        self.record_resolution(id, resolution).await
    }

    /// Audit `resolution` of request `id` as `github_repositories_resolved` and keep
    /// the first answer stored for it; returns what is stored.
    pub(super) async fn record_resolution(
        &self,
        id: &Id,
        resolution: Resolution,
    ) -> Result<Resolution, RequestError> {
        let events = vec![resolution_event(id, &resolution)];
        let mut tx = begin_recorded(&self.audit, &self.pool, &events).await?;
        // The first render's answer wins when two race, and only that one is recorded.
        let stored = sqlx::query(
            "INSERT INTO github_repositories (request_id, resolution) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(id.as_str())
        .bind(serde_json::to_string(&resolution)?)
        .execute(&mut *tx)
        .await?;
        if stored.rows_affected() == 1 {
            commit_recorded(&self.audit, tx, events).await?;
        } else {
            tx.rollback().await?;
        }
        self.stored_resolution(id).await?.ok_or_else(|| {
            RequestError::Corrupt("the stored repositories of a request vanished".to_owned())
        })
    }

    /// The agent's active GitHub token grants that cover one of the resolved
    /// repositories and were approved with `extras`; a legacy grant always qualifies.
    async fn replaced_grants(
        &self,
        agent: &AgentName,
        resolution: &Resolution,
        extras: Option<&PermissionSet>,
    ) -> Result<Vec<ReplacedGrant>, RequestError> {
        match resolution.scope() {
            Some(new) => self.overlapping_grants(agent, &new, extras).await,
            None => Ok(Vec::new()),
        }
    }

    /// The agent's active GitHub token grants that cover one of the resolved
    /// repositories and were approved with other extras, which approving leaves be.
    async fn also_live_grants(
        &self,
        agent: &AgentName,
        resolution: &Resolution,
        extras: Option<&PermissionSet>,
    ) -> Result<Vec<ReplacedGrant>, RequestError> {
        match resolution.scope() {
            Some(new) => self.other_live_grants(agent, &new, extras).await,
            None => Ok(Vec::new()),
        }
    }

    /// End every active GitHub token grant that names no repository (its request
    /// becomes `revoked`) and expire every pending GitHub token request that names
    /// none, writing one `github_unscoped_ended` entry for each. Returns how many. A
    /// request whose time is over is left to expire as unanswered. Run at startup,
    /// before the listeners; running it again ends nothing.
    ///
    /// # Errors
    /// Storage failures: the broker does not start, as it would otherwise serve
    /// grants that cannot be used. [`RequestError::Corrupt`], which names the grant or
    /// request and says what to do, if what an active grant or a pending request allows
    /// is not JSON. Nothing has changed then.
    pub async fn end_unscoped_github(&self) -> Result<usize, RequestError> {
        end_access(&self.audit, |log| self.end_unscoped_once(log)).await
    }

    async fn end_unscoped_once(&self, log: Log) -> Result<usize, RequestError> {
        let now = self.clock.now();
        let mut tx = begin(&self.pool).await?;
        refuse_damaged(&mut tx, now).await?;
        let grants = sqlx::query(
            "UPDATE grants SET revoked_at = $1 \
                             WHERE revoked_at IS NULL AND not_after > $2 \
                             AND json_extract(view, '$.access.kind') = 'github_token' \
                             AND COALESCE(json_array_length(view, '$.access.repositories'), 0) = 0 \
                             RETURNING id, request_id",
        )
        .bind(now)
        .bind(over_by(now))
        .fetch_all(&mut *tx)
        .await?
        .iter()
        .map(|row| Ok((parse::<Id>(row, "id")?, parse::<Id>(row, "request_id")?)))
        .collect::<Result<Vec<_>, RequestError>>()?;
        let mut events = Vec::new();
        let mut changed = Vec::new();
        for (grant_id, request_id) in grants {
            sqlx::query(
                "UPDATE requests SET status = 'revoked' WHERE id = $1 AND status = 'approved'",
            )
            .bind(request_id.as_str())
            .execute(&mut *tx)
            .await?;
            events.push(AuditEvent::GithubUnscopedEnded(GithubUnscopedEnded {
                request_id: request_id.clone(),
                grant_id: Some(grant_id),
            }));
            changed.push(request_id);
        }
        let pending = sqlx::query(
            "UPDATE requests SET status = 'expired', ended_by = 'no repositories named', \
                                 decided_at = $1 \
                             WHERE status = 'pending' AND expires_at > $2 \
                             AND json_extract(body, '$.access.kind') = 'github_token' \
                             AND COALESCE(json_array_length(body, '$.access.repositories'), 0) = 0 \
                             RETURNING id",
        )
        .bind(now)
        .bind(over_by(now))
        .fetch_all(&mut *tx)
        .await?;
        for row in &pending {
            let request_id: Id = parse(row, "id")?;
            events.push(AuditEvent::GithubUnscopedEnded(GithubUnscopedEnded {
                request_id: request_id.clone(),
                grant_id: None,
            }));
            changed.push(request_id);
        }
        let ended = events.len();
        if ended == 0 {
            // Dropping the transaction only queues rollback. Release the writer
            // lock before startup hands the database to the first request.
            tx.rollback().await?;
            return Ok(0);
        }
        let entries = commit_ending(&log, tx, events, now).await?;
        self.settle_entries(&entries).await;
        for id in &changed {
            self.bus.publish(id);
        }
        Ok(ended)
    }
}

#[cfg(test)]
mod tests;
