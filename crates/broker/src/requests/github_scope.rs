//! GitHub token grants are scoped to repositories. Those stored before that named
//! none, so nothing can be minted under them: they end when the broker starts.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sqlx::{Row as _, SqliteConnection};
use warden_broker_proto::github_permissions::{Permission, PermissionSet};
use warden_broker_proto::github_token::{
    GithubTokenAccess, GrantRepository, GrantScope, OLD_CLIENT,
};
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{AgentName, Id};

use super::github_permissions::{InstallationCheck, StoredPermissions, refused_extras};
use super::revocation::commit_with_entries;
use super::{RequestError, Requests, begin, over_by, parse};
use crate::audit::AuditEvent;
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
    /// When it ends, in Unix seconds.
    pub not_after: i64,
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
    /// The permissions the request was created with, which the grant will hold.
    pub permissions: StoredPermissions,
    /// The request's extras that the owner's allowlist does not hold now, in name
    /// order, read at this render: approving is refused while there are any.
    pub not_allowed: Vec<Permission>,
    /// Whether the App's installation holds them, read at this render.
    pub installation: InstallationCheck,
}

impl GithubPending {
    /// What the approval binds besides the App: every resolved id and lowercased
    /// name in order, then the full permission set in its written form, then the
    /// grants replaced, each followed by `\0`. What the installation holds is not
    /// bound: it is checked at render, at approval and at each mint.
    #[must_use]
    pub fn digest_input(&self) -> String {
        let mut input = String::from("warden github-token scope v2\0");
        match &self.resolution {
            Resolution::Resolved(list) => {
                for repository in list {
                    input.push_str(&repository.id.to_string());
                    input.push('\0');
                    input.push_str(&repository.name.as_str().to_ascii_lowercase());
                    input.push('\0');
                }
            }
            Resolution::NotAccessible => input.push_str("not accessible\0"),
        }
        input.push_str(&self.permissions.full.to_string());
        input.push('\0');
        for replaced in &self.replaces {
            input.push_str(replaced.grant_id.as_str());
            input.push('\0');
        }
        input
    }

    /// Lowercase hex SHA-256 over the App's digest and what this binds.
    #[must_use]
    pub fn digest(&self, policy_digest: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(policy_digest.as_bytes());
        hasher.update(b"\0");
        hasher.update(self.digest_input().as_bytes());
        hex::encode(hasher.finalize())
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
    AuditEvent::GithubRepositoriesResolved {
        request_id: id.clone(),
        repository_ids,
        accessible,
    }
}

/// Refuse a database in which what an active grant or a pending request allows is not
/// JSON. Only the broker writes these, so the database was damaged or changed by something
/// else, and what else is wrong with it is unknown. Ending the grant and going on would
/// hide that, so the owner decides.
///
/// # Errors
/// [`RequestError::Corrupt`], which names the first one and what to do and quotes nothing
/// that is stored; storage failures.
async fn refuse_damaged(conn: &mut SqliteConnection, now: i64) -> Result<(), RequestError> {
    let damaged = sqlx::query(
        "SELECT 'grant' AS what, id, agent FROM grants \
         WHERE revoked_at IS NULL AND not_after > ? AND NOT json_valid(view) \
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
    /// from GitHub at each call, whether the App's installation holds them.
    ///
    /// # Errors
    /// [`RequestError::Corrupt`] when the stored permissions do not parse,
    /// [`RequestError::GithubUnavailable`] when GitHub cannot say, or
    /// [`RequestError::Unavailable`] when the App cannot be read (nothing
    /// is stored, so a later call asks again); the audit and storage failures.
    pub(super) async fn github_pending(
        &self,
        id: &Id,
        agent: &AgentName,
        access: &GithubTokenAccess,
        app: &crate::policy::GithubAppKey,
    ) -> Result<GithubPending, RequestError> {
        let permissions = self.stored_permissions(id).await?;
        if access.is_legacy() {
            // Nothing to ask GitHub; approving it is refused.
            return Ok(GithubPending {
                resolution: Resolution::Resolved(Vec::new()),
                replaces: Vec::new(),
                also_live: Vec::new(),
                permissions,
                not_allowed: Vec::new(),
                installation: InstallationCheck::Unreadable,
            });
        }
        let resolution = match self.stored_resolution(id).await? {
            Some(resolution) => resolution,
            None => self.resolve_and_store(id, access, app).await?,
        };
        let replaces = self
            .replaced_grants(agent, &resolution, access.extra_permissions.as_ref())
            .await?;
        let also_live = self
            .also_live_grants(agent, &resolution, access.extra_permissions.as_ref())
            .await?;
        let allowlist = app.permissions();
        let not_allowed = access
            .extra_permissions
            .as_ref()
            .map_or_else(Vec::new, |extras| refused_extras(extras, allowlist));
        let installation = self.installation_check(app, &permissions.full).await?;
        Ok(GithubPending {
            resolution,
            replaces,
            also_live,
            permissions,
            not_allowed,
            installation,
        })
    }

    /// The answer stored for request `id`, if any.
    pub(super) async fn stored_resolution(
        &self,
        id: &Id,
    ) -> Result<Option<Resolution>, RequestError> {
        let Some(row) =
            sqlx::query("SELECT resolution FROM github_repositories WHERE request_id = ?")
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
        self.audit.append(resolution_event(id, &resolution)).await?;
        // The first render's answer wins when two race.
        sqlx::query(
            "INSERT OR IGNORE INTO github_repositories (request_id, resolution) VALUES (?, ?)",
        )
        .bind(id.as_str())
        .bind(serde_json::to_string(&resolution)?)
        .execute(&self.pool)
        .await?;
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
    /// none, writing one `github_unscoped_ended` entry for each. Returns how many.
    /// Run at startup, before the listeners; running it again ends nothing.
    ///
    /// # Errors
    /// Storage failures: the broker does not start, as it would otherwise serve
    /// grants that cannot be used. [`RequestError::Corrupt`], which names the grant or
    /// request and says what to do, if what an active grant or a pending request allows
    /// is not JSON. Nothing has changed then.
    pub async fn end_unscoped_github(&self) -> Result<usize, RequestError> {
        let now = self.clock.now();
        let mut tx = begin(&self.pool).await?;
        refuse_damaged(&mut tx, now).await?;
        let grants = sqlx::query(
            "UPDATE grants SET revoked_at = ?1 \
             WHERE revoked_at IS NULL AND not_after > ?2 \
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
                "UPDATE requests SET status = 'revoked' WHERE id = ? AND status = 'approved'",
            )
            .bind(request_id.as_str())
            .execute(&mut *tx)
            .await?;
            events.push(AuditEvent::GithubUnscopedEnded {
                request_id: request_id.clone(),
                grant_id: Some(grant_id),
            });
            changed.push(request_id);
        }
        let pending = sqlx::query(
            "UPDATE requests SET status = 'expired', decided_at = ?1 \
             WHERE status = 'pending' \
             AND json_extract(body, '$.access.kind') = 'github_token' \
             AND COALESCE(json_array_length(body, '$.access.repositories'), 0) = 0 \
             RETURNING id",
        )
        .bind(now)
        .fetch_all(&mut *tx)
        .await?;
        for row in &pending {
            let request_id: Id = parse(row, "id")?;
            events.push(AuditEvent::GithubUnscopedEnded {
                request_id: request_id.clone(),
                grant_id: None,
            });
            changed.push(request_id);
        }
        let ended = events.len();
        if ended == 0 {
            return Ok(0);
        }
        let entries = commit_with_entries(tx, events, now).await?;
        self.settle_entries(&entries).await;
        for id in &changed {
            self.bus.publish(id);
        }
        Ok(ended)
    }
}

#[cfg(test)]
mod tests;
