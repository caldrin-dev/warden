//! Only the local operator can replace a ceiling. A controller has no
//! implicit target, repository, right, or method, including on first boot.
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use std::collections::HashSet;
use warden_broker_proto::{
    DelegateName, SecretName, TargetName, UnixUser, github_permissions::PermissionSet,
    release::RepoName,
};

mod convert;
mod provider;
use super::Failure;
use super::intent::{self, Action, Intent};
use crate::AppState;
use crate::audit::Log;
use crate::audit::{AuditEvent, AuditLog};
use crate::launcher::enrolment;
use crate::policy::{GithubAppKey, GithubPermissionPolicy};
use crate::requests::{StoredEntries, begin, commit_recorded, revocation::commit_ending};
pub use convert::{LeftOut, from_delegate};
pub(super) use provider::preview;

#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Permission {
    Aws {
        target: TargetName,
        action: String,
        resource: String,
    },
    NomadAcl {
        target: TargetName,
        right: String,
    },
    Nomad {
        request: intent::NomadRequest,
    },
    GithubRest {
        right: String,
        method: String,
        path: String,
    },
    Github {
        right: String,
    },
    Fetch {},
    Push {
        prefix: String,
    },
    Api {
        secret: SecretName,
        method: String,
        prefix: String,
    },
    Ssh {
        target: TargetName,
        user: UnixUser,
    },
    Commit {},
}
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    project: String,
    repository: RepoName,
    #[serde(skip_serializing_if = "Option::is_none")]
    repository_id: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_id"
    )]
    session: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_id"
    )]
    generation: Option<String>,
    permission: Permission,
}

// An explicit null must never silently turn a narrow scope into a shared one.
fn present_id<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

impl Scope {
    fn valid(&self) -> bool {
        let needs_id = match self.permission {
            Permission::GithubRest { .. }
            | Permission::Github { .. }
            | Permission::Fetch {}
            | Permission::Push { .. } => true,
            Permission::Nomad { .. }
            | Permission::Aws { .. }
            | Permission::NomadAcl { .. }
            | Permission::Api { .. }
            | Permission::Ssh { .. }
            | Permission::Commit {} => false,
        };
        if self.repository_id.is_some() != needs_id || self.repository_id == Some(0) {
            return false;
        }
        intent::uuid(&self.project)
            && self
                .session
                .as_ref()
                .is_none_or(|s| intent::uuid(s) && s != &self.project)
            && self.generation.as_ref().is_none_or(|g| {
                intent::uuid(g)
                    && g != &self.project
                    && self.session.as_ref().is_some_and(|s| s != g)
            })
            && !self
                .repository
                .as_str()
                .bytes()
                .any(|b| b.is_ascii_uppercase())
            && match &self.permission {
                Permission::GithubRest {
                    method,
                    path,
                    right,
                } => {
                    self.generation.is_some()
                        && intent::github_route(&self.repository, method, path)
                        && enrolment::level(right).is_some()
                }
                Permission::Github { .. }
                | Permission::Aws { .. }
                | Permission::NomadAcl { .. } => self
                    .permission
                    .risk()
                    .is_some_and(|sensitive| !sensitive || self.generation.is_some()),
                Permission::Api { method, prefix, .. } => {
                    enrolment::method(method) && enrolment::path(prefix)
                }
                Permission::Ssh { user, .. } => user.as_str() != "root",
                Permission::Nomad { .. } | Permission::Commit {} | Permission::Fetch {} => true,
                Permission::Push { prefix } => enrolment::branch_prefix(prefix),
            }
    }

    fn applies(&self, request: &Intent) -> bool {
        self.matches(
            &request.project,
            &request.repository,
            &request.session,
            &request.generation,
        )
    }

    fn matches(
        &self,
        project: &str,
        repository: &RepoName,
        session: &str,
        generation: &str,
    ) -> bool {
        self.project == project
            && &self.repository == repository
            && self.session.as_deref().is_none_or(|s| s == session)
            && self.generation.as_deref().is_none_or(|g| g == generation)
    }
}

const MAX_POLICY: usize = 256 * 1024;
fn parse(input: &[u8]) -> Option<Vec<Scope>> {
    if input.len() > MAX_POLICY {
        return None;
    }
    let policy: Vec<Scope> = serde_json::from_slice(input).ok()?;
    let mut seen = HashSet::new();
    if policy.len() > 1024 || !policy.iter().all(|s| s.valid() && seen.insert(s)) {
        return None;
    }
    let mut ids = std::collections::HashMap::new();
    for s in &policy {
        if let Some(id) = s.repository_id
            && ids.insert(&s.repository, id).is_some_and(|n| n != id)
        {
            return None;
        }
    }
    Some(policy)
}

/// The catalog entries that the stored limits `raw` name, or `None` if they cannot be read.
pub(crate) fn names(raw: &str) -> Option<Vec<String>> {
    let named = |permission: Permission| match permission {
        Permission::Aws { target, .. }
        | Permission::NomadAcl { target, .. }
        | Permission::Ssh { target, .. } => Some(target.to_string()),
        Permission::Nomad { request } => Some(request.target.to_string()),
        Permission::Api { secret, .. } => Some(secret.to_string()),
        Permission::GithubRest { .. }
        | Permission::Github { .. }
        | Permission::Fetch {}
        | Permission::Push { .. }
        | Permission::Commit {} => None,
    };
    let scopes = parse(raw.as_bytes())?;
    Some(
        scopes
            .into_iter()
            .filter_map(|scope| named(scope.permission))
            .collect(),
    )
}

/// Replace the named controller's ceiling and invalidate all of its active
/// operations in a single transaction. Input is a JSON list. An empty list
/// disables the controller. This function has no HTTP route.
///
/// # Errors
/// An invalid policy, unknown or revoked principal, or audit or storage failure.
pub async fn configure(
    pool: &PgPool,
    audit: &AuditLog,
    name: &DelegateName,
    input: &[u8],
    now: i64,
) -> anyhow::Result<()> {
    let scopes = parse(input).ok_or_else(|| anyhow::anyhow!("invalid delegate policy"))?;
    replace(pool, Some(audit), name, &scopes, now).await?;
    Ok(())
}

pub(super) async fn configure_local(
    pool: &PgPool,
    name: &DelegateName,
    input: &[u8],
    now: i64,
) -> anyhow::Result<()> {
    let scopes = parse(input).ok_or_else(|| anyhow::anyhow!("invalid delegate policy"))?;
    if scopes.is_empty() {
        let entries = replace(pool, None, name, &scopes, now).await?;
        crate::server_cli::record_revocation(
            pool,
            &entries,
            &format!("access for delegate {name}"),
        )
        .await;
    } else {
        let audit = crate::server_cli::open_audit(pool).await?;
        replace(pool, Some(&audit), name, &scopes, now).await?;
    }
    Ok(())
}

/// Returns the entries left waiting in the database, which only an empty list has.
async fn replace(
    pool: &PgPool,
    audit: Option<&AuditLog>,
    name: &DelegateName,
    scopes: &[Scope],
    now: i64,
) -> anyhow::Result<StoredEntries> {
    let policy = serde_json::to_string(&scopes)?;
    anyhow::ensure!(policy.len() <= MAX_POLICY, "oversized delegate policy");
    let event = AuditEvent::DelegatePolicy {
        delegate: name.clone(),
        digest: hex::encode(Sha256::digest(policy.as_bytes())),
        scopes: scopes.len(),
    };
    // Clearing policy must work even when the audit log takes no entry.
    let giving = if scopes.is_empty() {
        None
    } else {
        Some(audit.ok_or_else(|| anyhow::anyhow!("audit is unavailable"))?)
    };
    let mut tx = begin(pool).await?;
    let result = sqlx::query(
        "INSERT INTO delegate_limits(delegate,policy,revision)
                SELECT name,$1,1 FROM delegates WHERE name=$2 AND revoked IS NULL
                ON CONFLICT(delegate) DO UPDATE SET policy=excluded.policy,revision=delegate_limits.revision+1",
    )
    .bind(&policy)
    .bind(name.as_str())
    .execute(&mut *tx)
    .await?;
    anyhow::ensure!(result.rows_affected() == 1, "unknown or revoked delegate");
    sqlx::query("UPDATE native_requests SET state='revoked',changed=$1 WHERE delegate=$2 AND state IN ('pending','approved','consumed')")
        .bind(now).bind(name.as_str()).execute(&mut *tx).await?;
    if let Some(audit) = giving {
        commit_recorded(audit, tx, vec![event]).await?;
        Ok(StoredEntries::default())
    } else {
        Ok(commit_ending(&Log::Waiting, tx, vec![event], now).await?)
    }
}

pub(super) async fn check(
    state: &AppState,
    name: &DelegateName,
    request: &Intent,
) -> Result<i64, Failure> {
    Ok(authorized(state, name, request).await?.0)
}

async fn current(state: &AppState, name: &DelegateName) -> Result<(i64, Vec<Scope>), Failure> {
    let (revision,raw):(i64,String)=sqlx::query_as("SELECT revision,policy FROM delegate_limits l JOIN delegates d ON d.name=l.delegate WHERE l.delegate=$1 AND d.revoked IS NULL")
        .bind(name.as_str()).fetch_optional(&state.pool).await?.ok_or(Failure::Denied)?;
    Ok((revision, parse(raw.as_bytes()).ok_or(Failure::Unavailable)?))
}

pub(super) fn valid_nomad(target: &TargetName, rights: &[String]) -> bool {
    provider::nomad_rights(target, rights).is_ok_and(|set| set.iter().all(|p| p.risk().is_some()))
}

pub(super) fn valid_aws(r: &intent::AwsRequest) -> bool {
    provider::aws_rights(r).is_ok_and(|rights| rights.iter().all(|right| right.risk().is_some()))
        && crate::upstream::aws::policy(r).is_ok()
}

pub(super) async fn authorized(
    state: &AppState,
    name: &DelegateName,
    request: &Intent,
) -> Result<(i64, Option<u64>), Failure> {
    let (revision, scopes) = current(state, name).await?;
    // parse ensures all scopes for a repository agree on its immutable ID.
    let matching = scopes.iter().filter(|s| s.applies(request));
    let require = |covers: &dyn Fn(&Permission) -> bool| {
        matching
            .clone()
            .find(|s| covers(&s.permission))
            .map(|s| s.repository_id)
            .ok_or(Failure::Denied)
    };
    let id = match &request.action {
        Action::Aws { request: r } => {
            for right in provider::aws_rights(r)? {
                // No preset limits an STS target. Bind each right to this launch.
                if !matching
                    .clone()
                    .any(|s| s.generation.is_some() && s.permission == right)
                {
                    return Err(Failure::Denied);
                }
            }
            None
        }
        Action::Nomad { request, rights } => {
            for right in provider::nomad_rights(&request.target, rights)? {
                require(&|p| *p == right)?;
            }
            require(&|p| matches!(p, Permission::Nomad { request: allowed } if allowed == request))?
        }
        Action::NomadApi { target, rights, .. } => {
            for right in provider::nomad_rights(target, rights)? {
                require(&|p| *p == right)?;
            }
            None
        }
        Action::Github { right, .. } => {
            let mut id = None;
            for required in right.split(',') {
                id = require(&|p| matches!(p, Permission::Github { right } if right == required))?;
            }
            id
        }
        Action::GithubRest {
            method,
            path,
            right,
        } => {
            let mut id = None;
            for selected in right.split(',') {
                let permission = Permission::GithubRest {
                    method: method.clone(),
                    path: path.clone(),
                    right: selected.to_owned(),
                };
                id = require(&|p| *p == permission)?;
            }
            id
        }
        Action::Fetch {} => require(&|p| matches!(p, Permission::Fetch {}))?,
        Action::Push {} => require(&|p| matches!(p, Permission::Push { .. }))?,
        Action::Commit {} => require(&|p| matches!(p, Permission::Commit {}))?,
        Action::Api {
            secret,
            method,
            path,
        } => require(&|p| {
            matches!(p,
            Permission::Api { secret: s, method: m, prefix }
            if secret == s && method == m && enrolment::under(path, prefix))
        })?,
        Action::Ssh { target, user } => require(&|p| {
            matches!(p,
            Permission::Ssh { target: t, user: u } if target == t && user == u)
        })?,
    };
    Ok((revision, id))
}

#[derive(PartialEq, Eq)]
pub(super) struct GithubScope {
    pub revision: i64,
    pub id: u64,
    pub rights: std::collections::BTreeSet<String>,
}

pub(super) async fn github_scope(
    state: &AppState,
    name: &DelegateName,
    project: &str,
    repo: &RepoName,
) -> Result<GithubScope, Failure> {
    let (revision, raw):(i64,String) = sqlx::query_as(
        "SELECT revision,policy FROM delegate_limits l JOIN delegates d ON d.name=l.delegate WHERE l.delegate=$1 AND d.revoked IS NULL")
        .bind(name.as_str()).fetch_optional(&state.pool).await?.ok_or(Failure::Denied)?;
    let mut rights = std::collections::BTreeSet::new();
    let mut id = None;
    for entry in parse(raw.as_bytes()).ok_or(Failure::Unavailable)? {
        if entry.session.is_none()
            && entry.project == project
            && entry.repository == *repo
            && entry.repository_id.is_some()
        {
            id = entry.repository_id;
            if let Permission::Github { right } = entry.permission {
                rights.insert(right);
            }
        }
    }
    Ok(GithubScope {
        revision,
        id: id.ok_or(Failure::Denied)?,
        rights,
    })
}

pub(super) fn github_right(action: &Action) -> Option<&str> {
    match action {
        Action::GithubRest { right, .. } | Action::Github { right, .. } => Some(right),
        Action::Fetch {} => Some("contents:read"),
        Action::Push {} => Some("contents:write"),
        Action::Aws { .. }
        | Action::Nomad { .. }
        | Action::NomadApi { .. }
        | Action::Api { .. }
        | Action::Ssh { .. }
        | Action::Commit {} => None,
    }
}

pub(super) async fn writable(
    state: &AppState,
    delegate: &DelegateName,
    i: &Intent,
    revision: i64,
    branch: &str,
) -> Result<(), Failure> {
    let raw: String =
        sqlx::query_scalar("SELECT policy FROM delegate_limits WHERE delegate=$1 AND revision=$2")
            .bind(delegate.as_str())
            .bind(revision)
            .fetch_optional(&state.pool)
            .await?
            .ok_or(Failure::Denied)?;
    let policy = parse(raw.as_bytes()).ok_or(Failure::Unavailable)?;
    if !policy.iter().any(|s| {
        s.applies(i)
            && matches!(i.action, Action::Push {})
            && matches!(&s.permission,Permission::Push{prefix} if branch.starts_with(prefix))
    }) {
        return Err(Failure::Denied);
    }
    Ok(())
}

/// The backend can only narrow what the operator explicitly allowed. Pin
/// the actual origin, host identity, key or installation across the wait.
pub(super) async fn destination(state: &AppState, intent: &Intent) -> Result<String, Failure> {
    let backend = state.backend.as_ref();
    match &intent.action {
        Action::Aws { request } => {
            let target = backend.aws_target(&request.target).await?;
            if target.name != request.target
                || !target.custom
                || target.policy.is_some()
                || target.service.is_none()
            {
                return Err(Failure::Denied);
            }
            let source = backend.aws_key().await?.ok_or(Failure::Denied)?;
            Ok(source.destination(&target))
        }
        Action::NomadApi { target, .. } => {
            let item = backend.nomad_target(target).await?;
            if item.job.is_some() {
                return Err(Failure::Denied);
            }
            Ok(item.destination)
        }
        Action::Nomad { request, .. } => {
            let target = backend.nomad_target(&request.target).await?;
            if !target
                .job
                .as_ref()
                .is_some_and(|(ns, job)| ns == &request.namespace && job == &request.job)
            {
                return Err(Failure::Denied);
            }
            Ok(target.destination)
        }
        Action::Api {
            secret,
            method,
            path,
        } => {
            let policy = backend.api_secret(secret).await?;
            if &policy.name != secret || policy.is_provider() {
                return Err(Failure::Denied);
            }
            policy
                .scope(Some(std::slice::from_ref(method)), Some(path))
                .map_err(|_| Failure::Denied)?;
            Ok(policy.destination_digest())
        }
        Action::Ssh { target, user } => {
            let policy = backend.ssh_target(target).await?;
            if &policy.name != target || !policy.users.contains(user) || policy.host_keys.is_empty()
            {
                return Err(Failure::Denied);
            }
            Ok(policy.destination_digest())
        }
        Action::Commit {} => {
            let key = backend.commit_signing_key_of_its_own().await?;
            Ok(key.policy()?.destination_digest())
        }
        Action::GithubRest { .. } | Action::Github { .. } | Action::Fetch {} | Action::Push {} => {
            let (app, _) = app_for(state, intent).await?;
            Ok(app.policy().destination_digest())
        }
    }
}

/// The App of the intent's repository, whose item permits the rights the action needs,
/// and those rights, none of them sensitive. Whether the installation holds them is for
/// GitHub to say when the token is minted.
pub(super) async fn app_for(
    state: &AppState,
    intent: &Intent,
) -> Result<(GithubAppKey, PermissionSet), Failure> {
    let right = github_right(&intent.action).ok_or(Failure::Denied)?;
    let wanted = PermissionSet::parse(right).map_err(|_| Failure::Denied)?;
    let allowed = |limits: &GithubPermissionPolicy| {
        limits.permits_all(&wanted) && wanted.sensitive().next().is_none()
    };
    let app = state
        .backend
        .github_app_if(intent.repository.owner(), &allowed)
        .await?
        .ok_or(Failure::Denied)?;
    Ok((app, wanted))
}
