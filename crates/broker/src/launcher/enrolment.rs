//! What a launcher may ask for: a list of projects and the permissions of each. A launch can be
//! registered only for a project that is in it, and a call outside the list is refused without
//! asking the owner. An entry is a permission of the
//! project, never of one session. Only the operator of the host replaces it. No route does.

use std::collections::{BTreeSet, HashMap, HashSet};

use anyhow::{Context as _, Result, anyhow, ensure};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest as _, Sha256};
use sqlx::{PgConnection, PgPool};
use warden_broker_proto::github_permissions::{Level, Permission};
pub(crate) use warden_broker_proto::launch::call::is_method as method;
use warden_broker_proto::launch::call::{CallAction, is_path, is_pushed_branch};
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{AppName, AppRole, Id, SecretName, TargetName, UnixUser};

use crate::audit::{AuditEvent, AuditLog, LauncherEnrolment, Log};
use crate::identity::is_held;
use crate::policy::check_path_prefix;
use crate::requests::revocation::{commit_ending, end_access};
use crate::requests::{Clock, RequestError, StoredEntries, begin, begin_recorded, commit_recorded};
use crate::upstream::git::is_reserved;

#[cfg(test)]
mod tests;

/// The most bytes of an enrolment.
pub(super) const MAX_INPUT: usize = 256 * 1024;
const MAX_ENTRIES: usize = 1024;

/// One permission that a launcher may ask for.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum MayAsk {
    /// The GitHub calls that Warden classifies as needing this one right, such as `issues:write`:
    /// what a delegate's `github` right means, and not every call that GitHub would take with it.
    Github { right: String },
    /// Fetching from the repository.
    Fetch {},
    /// Pushing to the branches that start with `prefix`.
    Push { prefix: String },
    /// Calls of an API secret with one method, at `prefix` and below.
    Api {
        service: SecretName,
        method: String,
        prefix: String,
    },
    /// Commands on an SSH target as one user.
    Ssh { target: TargetName, user: UnixUser },
    /// Signing commits.
    Commit {},
}

impl MayAsk {
    /// Whether it is of a repository on GitHub, which is then pinned by its ID.
    const fn is_of_github(&self) -> bool {
        match self {
            Self::Github { .. } | Self::Fetch {} | Self::Push { .. } => true,
            Self::Api { .. } | Self::Ssh { .. } | Self::Commit {} => false,
        }
    }

    /// The catalog entry that it names, if it names one.
    pub(crate) fn named(&self) -> Option<&str> {
        match self {
            Self::Api { service, .. } => Some(service.as_str()),
            Self::Ssh { target, .. } => Some(target.as_str()),
            Self::Github { .. } | Self::Fetch {} | Self::Push { .. } | Self::Commit {} => None,
        }
    }

    fn check(&self) -> Result<(), &'static str> {
        let (holds, why) = match self {
            Self::Github { right } => (
                level(right).is_some(),
                "right must be one GitHub permission that is not sensitive, such as issues:write",
            ),
            Self::Push { prefix } => (
                branch_prefix(prefix),
                "prefix must be the start of a branch name that ends in / and does not start with \
                 it, such as topic/: at most 119 bytes, with only ASCII letters, digits, - and _ \
                 in each segment",
            ),
            Self::Api {
                method: verb,
                prefix,
                ..
            } => (
                method(verb) && path(prefix),
                "method must be GET, HEAD, POST, PUT, PATCH or DELETE, and prefix a path that \
                 starts with / and has no % escapes",
            ),
            Self::Ssh { user, .. } => (user.as_str() != "root", "user must not be root"),
            Self::Fetch {} | Self::Commit {} => return Ok(()),
        };
        if holds { Ok(()) } else { Err(why) }
    }
}

/// One permission in one project and repository.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub(crate) project: Id,
    pub(crate) repository: RepoName,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub(crate) repository_id: Option<i64>,
    pub(crate) permission: MayAsk,
}

/// An ID that is given is a number: null is not the same as none.
fn present<'de, D: Deserializer<'de>>(input: D) -> Result<Option<i64>, D::Error> {
    i64::deserialize(input).map(Some)
}

impl Entry {
    /// Whether it can be enrolled, beside the others of its list, or why not.
    pub(crate) fn check(&self) -> Result<(), &'static str> {
        // GitHub takes a name in any case, so two spellings would be one repository.
        if self
            .repository
            .as_str()
            .bytes()
            .any(|b| b.is_ascii_uppercase())
        {
            return Err("repository must be in lower case");
        }
        match (self.permission.is_of_github(), self.repository_id) {
            (true, Some(1..)) | (false, None) => {}
            (true, _) => return Err("this kind needs a repository_id above 0"),
            (false, Some(_)) => return Err("this kind takes no repository_id"),
        }
        self.permission.check()
    }
}

/// Refuse the prefix of a push that no branch has which a launcher can push to. [`Entry::check`]
/// takes one, as it also reads what is stored: such a row lets nobody push, and refusing it there
/// would end all that its project may ask for.
pub(crate) fn check_given(permission: &MayAsk) -> Result<(), &'static str> {
    let MayAsk::Push { prefix } = permission else {
        return Ok(());
    };
    // The prefix ends in `/`, so if any branch has it, this one does.
    let shortest = format!("{prefix}a");
    if is_pushed_branch(&shortest) && !is_reserved(&shortest) {
        Ok(())
    } else {
        Err(
            "a launcher can push to no branch with this prefix: it must be at most 119 bytes, not \
             start with -, and not be main/, master/, trunk/, production/, release/, releases/ or \
             stable/, or below one of these",
        )
    }
}

/// The entries of `input`, all of them valid and none of them twice.
fn parse(input: &[u8]) -> Result<Vec<Entry>> {
    ensure!(
        input.len() <= MAX_INPUT,
        "the enrolment is larger than 256 KiB"
    );
    // Without the text of the error, which can quote the input.
    let entries: Vec<Entry> = serde_json::from_slice(input).map_err(|e| {
        anyhow!(
            "the enrolment is not a list of valid entries: see line {}, column {}",
            e.line(),
            e.column()
        )
    })?;
    check(&entries)?;
    for (number, entry) in (1..).zip(&entries) {
        check_given(&entry.permission).map_err(|why| anyhow!("entry {number}: {why}"))?;
    }
    Ok(entries)
}

/// Whether `entries` can be enrolled together.
fn check(entries: &[Entry]) -> Result<()> {
    ensure!(
        entries.len() <= MAX_ENTRIES,
        "the enrolment has more than {MAX_ENTRIES} entries"
    );
    let mut seen = HashSet::new();
    let mut ids = HashMap::new();
    let mut names = HashMap::new();
    for (i, entry) in entries.iter().enumerate() {
        let number = i.saturating_add(1);
        entry
            .check()
            .map_err(|why| anyhow!("entry {number}: {why}"))?;
        ensure!(seen.insert(entry), "entry {number} is there twice");
        if let Some(id) = entry.repository_id {
            let first = ids.insert(&entry.repository, id);
            ensure!(
                first.is_none_or(|first| first == id),
                "entry {number}: an earlier entry gives this repository another repository_id"
            );
            let first = names.insert(id, &entry.repository);
            ensure!(
                first.is_none_or(|first| *first == entry.repository),
                "entry {number}: an earlier entry gives this repository_id to another repository"
            );
        }
    }
    Ok(())
}

/// Each of `entries` in compact JSON, in the order of these texts.
fn lines(entries: &[Entry]) -> serde_json::Result<Vec<String>> {
    let mut lines = entries
        .iter()
        .map(serde_json::to_string)
        .collect::<Result<Vec<_>, _>>()?;
    lines.sort_unstable();
    Ok(lines)
}

/// The digest of `entries` as a list in compact JSON, in the order of the text of each: the order
/// in which they were given does not change it.
fn digest(entries: &[Entry]) -> serde_json::Result<String> {
    let list = format!("[{}]", lines(entries)?.join(","));
    Ok(hex::encode(Sha256::digest(list)))
}

/// `entries` as the list that [`configure`] reads, one on each line. Without its line feeds it is
/// the text that [`digest`] takes. The line feeds are left out if with them the list would be
/// larger than an enrolment can be.
pub(super) fn listing(entries: &[Entry]) -> serde_json::Result<String> {
    if entries.is_empty() {
        return Ok("[]\n".to_owned());
    }
    let lines = lines(entries)?;
    let list = format!("[\n{}\n]\n", lines.join(",\n"));
    if list.len() <= MAX_INPUT {
        return Ok(list);
    }
    Ok(format!("[{}]", lines.join(",")))
}

/// All that the launcher `app` may ask for, in the form that [`configure`] reads. Like an empty
/// list there, it needs no live role: what a role that ended left is stored all the same.
///
/// # Errors
/// No trusted app has the name, a row cannot be read, the rows are not valid together, or the
/// database failed. A `push` prefix that [`configure`] would now refuse is no error.
pub async fn show(pool: &PgPool, app: &AppName) -> Result<Vec<Entry>> {
    let mut conn = pool.acquire().await?;
    let id = trusted(&mut conn, app).await?;
    let rows = sqlx::query_as(
        "SELECT project, repository, repository_id, permission
         FROM proxy_launcher_policy WHERE launcher_app = $1 ORDER BY revision",
    )
    .bind(id.as_str())
    .fetch_all(&mut *conn)
    .await?;
    entries(rows).with_context(|| format!("the stored enrolment of {app}"))
}

/// A row of an app: the project, the repository, its ID and the permission.
type Row = (String, String, Option<i64>, String);

/// The entries that `rows` hold, valid together. [`check_given`] is not asked of them: a stored
/// `push` prefix that it refuses is kept.
fn entries(rows: Vec<Row>) -> Result<Vec<Entry>> {
    let entries = rows
        .into_iter()
        .map(|(project, repository, repository_id, permission)| {
            Ok(Entry {
                project: project.try_into()?,
                repository: repository.try_into()?,
                repository_id,
                permission: serde_json::from_str(&permission)?,
            })
        })
        .collect::<Result<Vec<_>>>()
        .context("it cannot be read")?;
    check(&entries).context("it is not valid")?;
    Ok(entries)
}

/// One permission of a project, as it is stored.
#[derive(PartialEq, Eq)]
pub(crate) struct Enrolled {
    /// Another one is another permission, also if it says the same.
    pub(crate) revision: i64,
    pub(crate) repository: RepoName,
    pub(crate) repository_id: Option<u64>,
    pub(crate) may_ask: MayAsk,
}

/// What a launcher may ask for in one project: at least one permission. Two are equal if nothing of
/// it was changed, or withdrawn and given again, in between.
#[derive(PartialEq, Eq)]
pub(crate) struct Enrolment {
    pub(crate) project: Id,
    entries: Vec<Enrolled>,
}

impl Enrolment {
    /// The prefixes of the branches that the project can push to in `repository`, each once and in
    /// order.
    pub(crate) fn push_prefixes(&self, repository: &RepoName) -> Vec<String> {
        let of_it = self.entries.iter().filter(|e| e.repository == *repository);
        let prefixes: BTreeSet<String> = of_it
            .filter_map(|entry| match &entry.may_ask {
                MayAsk::Push { prefix } => Some(prefix.as_str().to_owned()),
                MayAsk::Github { .. }
                | MayAsk::Fetch {}
                | MayAsk::Api { .. }
                | MayAsk::Ssh { .. }
                | MayAsk::Commit {} => None,
            })
            .collect();
        prefixes.into_iter().collect()
    }

    /// Each permission, in the order in which they were stored.
    pub(crate) fn may_ask(&self) -> impl Iterator<Item = &MayAsk> {
        self.entries.iter().map(|entry| &entry.may_ask)
    }

    /// The row that lets the project ask for `action`, whose revision the ledger keeps.
    ///
    /// As for a delegate, each permission that the action needs has to be enrolled by itself, at
    /// its very level. If there are several, this is the newest of their rows: when any of them
    /// was withdrawn and given again, it is another one.
    pub(crate) fn covers(
        &self,
        repository: &RepoName,
        action: &CallAction,
    ) -> Result<&Enrolled, NotEnrolled> {
        let of_it = self.entries.iter().filter(|e| e.repository == *repository);
        if of_it.clone().next().is_none() {
            return Err(NotEnrolled::Repository);
        }
        let first = |lets: &dyn Fn(&MayAsk) -> bool| of_it.clone().find(|e| lets(&e.may_ask));
        let row = match action {
            CallAction::Github { right, .. } => {
                let row_of = |needed: &str| {
                    first(&|may| matches!(may, MayAsk::Github { right } if right == needed))
                };
                let rows: Option<Vec<_>> = right.split(',').map(row_of).collect();
                rows.and_then(|rows| rows.into_iter().max_by_key(|row| row.revision))
            }
            // These are not by a permission on the contents, which is for calls of the API.
            CallAction::Fetch {} => first(&|may| matches!(may, MayAsk::Fetch {})),
            CallAction::PushRefs {} => first(&|may| matches!(may, MayAsk::Push { .. })),
            // A prefix ends in `/`, so it is of whole segments.
            CallAction::Push { branch } => first(
                &|may| matches!(may, MayAsk::Push { prefix } if branch.starts_with(prefix.as_str())),
            ),
            CallAction::Api {
                service: called,
                method: by,
                path: at,
            } => first(&|may| match may {
                MayAsk::Api {
                    service,
                    method,
                    prefix,
                } => service == called && method == by && path(at) && under(at, prefix),
                MayAsk::Github { .. }
                | MayAsk::Fetch {}
                | MayAsk::Push { .. }
                | MayAsk::Ssh { .. }
                | MayAsk::Commit {} => false,
            }),
            CallAction::Ssh {
                target: on,
                user: login,
            } => first(&|may| match may {
                MayAsk::Ssh { target, user } => target == on && user == login,
                MayAsk::Github { .. }
                | MayAsk::Fetch {}
                | MayAsk::Push { .. }
                | MayAsk::Api { .. }
                | MayAsk::Commit {} => false,
            }),
            CallAction::Commit {} => first(&|may| matches!(may, MayAsk::Commit {})),
        };
        row.ok_or(NotEnrolled::Permission)
    }
}

/// Why a project may not ask for a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotEnrolled {
    /// Nothing is enrolled for the repository.
    Repository,
    /// Something is, but not every permission that the call needs.
    Permission,
}

/// The enrolment of the launcher `app` for `project`, read now. `None` when it has no row: a call
/// is refused then with nobody asked.
///
/// # Errors
/// The database failed, or what is stored for the project could not be enrolled now: whoever
/// asks must refuse then.
pub(crate) async fn read(
    conn: &mut PgConnection,
    app: &Id,
    project: &Id,
) -> Result<Option<Enrolment>, RequestError> {
    let rows: Vec<(i64, String, String, Option<i64>, String)> = sqlx::query_as(
        "SELECT revision, project, repository, repository_id, permission
         FROM proxy_launcher_policy WHERE launcher_app = $1 AND project = $2 ORDER BY revision",
    )
    .bind(app.as_str())
    .bind(project.as_str())
    .fetch_all(conn)
    .await?;
    let (revisions, rows): (Vec<i64>, Vec<Row>) = rows
        .into_iter()
        .map(|(revision, project, repository, id, permission)| {
            (revision, (project, repository, id, permission))
        })
        .unzip();
    let entries = entries(rows)
        .map_err(|e| RequestError::Corrupt(format!("the enrolment of the app {app}: {e:#}")))?;
    let entries: Vec<_> = revisions
        .into_iter()
        .zip(entries)
        .map(|(revision, entry)| Enrolled {
            revision,
            repository: entry.repository,
            // `entries` refuses one that is not above 0.
            repository_id: entry.repository_id.map(i64::unsigned_abs),
            may_ask: entry.permission,
        })
        .collect();
    Ok((!entries.is_empty()).then(|| Enrolment {
        project: project.clone(),
        entries,
    }))
}

/// The newest revision of all that the launcher `app` may ask for now, in any project. What is
/// enrolled later gets a higher one. `None` when it may ask for nothing.
///
/// # Errors
/// The database failed.
pub(crate) async fn newest(conn: &mut PgConnection, app: &Id) -> Result<Option<i64>, RequestError> {
    let newest = "SELECT max(revision) FROM proxy_launcher_policy WHERE launcher_app = $1";
    let newest = sqlx::query_scalar(newest).bind(app.as_str());
    Ok(newest.fetch_one(conn).await?)
}

/// Replace all that the launcher `app` may ask for with `input`, a JSON list, in one transaction
/// with its audit entry. An entry that was there already keeps its row and its revision. Returns
/// the audit entries that wait in the database, which only an empty list can leave there.
///
/// # Errors
/// Nothing changed: `input` is not a valid enrolment, no trusted app has the name, it does not
/// hold the role `launcher` by `clock` and `input` is not empty, or the audit log or the database
/// failed. Only after [`AuditError::CommitUnknown`](crate::audit::AuditError::CommitUnknown) can
/// the change and its entry both have been made.
pub async fn configure(
    pool: &PgPool,
    audit: &AuditLog,
    app: &AppName,
    input: &[u8],
    clock: &dyn Clock,
) -> Result<StoredEntries> {
    let entries = parse(input)?;
    let waiting = if entries.is_empty() {
        end_access(audit, |log| {
            replace(pool, To::Ending(log), app, &entries, clock)
        })
        .await?
    } else {
        replace(pool, To::Giving(audit), app, &entries, clock).await?
    };
    Ok(waiting)
}

/// [`configure`] for the operator's command, which returns how many entries there are now. An
/// empty list ends access, so it needs no audit log: if its entry cannot be written, the command
/// says so and exits.
///
/// # Errors
/// Those of [`configure`].
pub(super) async fn configure_local(
    pool: &PgPool,
    app: &AppName,
    input: &[u8],
    clock: &dyn Clock,
) -> Result<usize> {
    let entries = parse(input)?;
    if entries.is_empty() {
        let waiting = replace(pool, To::Ending(Log::Waiting), app, &entries, clock).await?;
        let subject = format!("all that the launcher {app} may ask for");
        crate::server_cli::record_revocation(pool, &waiting, &subject).await;
    } else {
        let audit = crate::server_cli::open_audit(pool).await?;
        replace(pool, To::Giving(&audit), app, &entries, clock).await?;
    }
    Ok(entries.len())
}

/// Where the audit entry of a new enrolment goes.
enum To<'a> {
    /// To this log or nowhere, and then nothing changes: it may give access.
    Giving(&'a AuditLog),
    /// To this one, or to wait in the database: the list is empty, so it ends access.
    Ending(Log),
}

/// The ID of the app that is trusted as `app`.
async fn trusted(conn: &mut PgConnection, app: &AppName) -> Result<Id, RequestError> {
    let id: Option<String> =
        sqlx::query_scalar("SELECT id FROM trusted_apps WHERE name = $1 AND removed_at IS NULL")
            .bind(app.as_str())
            .fetch_optional(&mut *conn)
            .await?;
    let id = id.ok_or_else(|| RequestError::Rejected(format!("no trusted app is named {app}")))?;
    Id::try_from(id).map_err(|e| RequestError::Corrupt(format!("the ID of the app {app}: {e}")))
}

/// Returns the audit entries left waiting in the database.
async fn replace(
    pool: &PgPool,
    to: To<'_>,
    app: &AppName,
    entries: &[Entry],
    clock: &dyn Clock,
) -> Result<StoredEntries, RequestError> {
    let digest = digest(entries)?;
    let mut tx = match &to {
        // The audit entry names the ID of the app, which is read in the transaction.
        To::Giving(audit) => begin_recorded(audit, pool, &[]).await?,
        To::Ending(_) => begin(pool).await?,
    };
    // Only with the write lock held: the role may have ended while this waited for it.
    let now = clock.now();
    let id = trusted(&mut tx, app).await?;
    // An empty list only takes away. Without it, what a role that ended left here would count
    // again as soon as the role is given again.
    if !entries.is_empty() && !is_held(&mut *tx, &id, AppRole::Launcher, now).await? {
        let why = format!("{app} does not have the role launcher now, so only [] is accepted");
        return Err(RequestError::Rejected(why));
    }

    let mut projects = Vec::with_capacity(entries.len());
    let mut repositories = Vec::with_capacity(entries.len());
    let mut repository_ids = Vec::with_capacity(entries.len());
    let mut permissions = Vec::with_capacity(entries.len());
    for entry in entries {
        projects.push(entry.project.as_str());
        repositories.push(entry.repository.as_str());
        repository_ids.push(entry.repository_id);
        permissions.push(serde_json::to_string(&entry.permission)?);
    }
    // Another ID is another repository, so its row goes and a new one comes.
    sqlx::query(
        "DELETE FROM proxy_launcher_policy p WHERE launcher_app = $1 AND NOT EXISTS (
             SELECT 1 FROM unnest($2::text[], $3::text[], $4::bigint[], $5::text[])
                 AS n(project, repository, repository_id, permission)
             WHERE (n.project, n.repository, n.permission)
                     = (p.project, p.repository, p.permission)
                 AND n.repository_id IS NOT DISTINCT FROM p.repository_id)",
    )
    .bind(id.as_str())
    .bind(&projects)
    .bind(&repositories)
    .bind(&repository_ids)
    .bind(&permissions)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO proxy_launcher_policy
             (launcher_app, project, repository, repository_id, permission)
         SELECT $1, n.* FROM unnest($2::text[], $3::text[], $4::bigint[], $5::text[]) AS n
         ON CONFLICT (launcher_app, project, repository, permission)
             WHERE launcher_app IS NOT NULL DO NOTHING",
    )
    .bind(id.as_str())
    .bind(&projects)
    .bind(&repositories)
    .bind(&repository_ids)
    .bind(&permissions)
    .execute(&mut *tx)
    .await?;

    let event = AuditEvent::LauncherEnrolment(LauncherEnrolment {
        app_id: id,
        app: app.clone(),
        digest,
        entries: entries.len(),
    });
    match to {
        To::Giving(audit) => {
            commit_recorded(audit, tx, vec![event]).await?;
            Ok(StoredEntries::default())
        }
        To::Ending(log) => commit_ending(&log, tx, vec![event], now).await,
    }
}

/// Whether `p` is a path of an API that has one spelling: one that a trusted app can write in a
/// call, without an empty or a dot segment.
pub(crate) fn path(p: &str) -> bool {
    is_path(p) && check_path_prefix(p).is_ok()
}

/// Parse rights independently of the operation classifier. Only the operator can offer a right.
/// Sensitive ones still require a passkey.
pub(crate) fn level(right: &str) -> Option<Level> {
    let permission = right.parse::<Permission>().ok()?;
    (!permission.is_sensitive()).then_some(permission.level())
}

/// Whether the path `p` is `prefix` or below it.
pub(crate) fn under(p: &str, prefix: &str) -> bool {
    p == prefix
        || p.strip_prefix(prefix)
            .is_some_and(|suffix| prefix.ends_with('/') || suffix.starts_with('/'))
}

/// Whether `prefix` is the start of branch names, whole segments of them.
pub(crate) fn branch_prefix(prefix: &str) -> bool {
    prefix.ends_with('/')
        && !prefix.starts_with('/')
        && prefix.len() <= 160
        && prefix.split_terminator('/').all(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        })
}
