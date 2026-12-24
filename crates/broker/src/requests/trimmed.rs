//! The record of an approval that gave less than was asked: checked against the request
//! before it is written, stored with the grant, compared with the grant at each use, and
//! read back to tell the agent what it did not get.

use sqlx::sqlite::SqliteRow;
use sqlx::{Row as _, SqliteConnection};
use warden_broker_proto::github_permissions::{Permission, PermissionSet};
use warden_broker_proto::github_token::GrantScope;
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{
    Access, CreateRequest, GithubTokenGrant, GrantAccess, GrantView, Id, Withheld,
};

use super::automatic::RulePlan;
use super::choice::{ALL_REPOSITORIES, Asked, Choice, LeftOut, NOT_IN_PART, differs};
use super::github_permissions::{parse_left_out, parse_list};
use super::methods::{self, ApiPart, CheckedMethods};
use super::{Destination, PendingView, RequestError, Requests, Resolution, StoredPermissions};

/// How much of its request an approval gives, and what it sets up besides.
pub(crate) enum Extent {
    /// All of it.
    Whole,
    /// All of it, with automatic approval rules. A rule matches a whole request, so none
    /// comes with a part of one.
    WholeWithRules(Box<RulePlan>),
    /// What the owner chose to keep of a GitHub token request.
    Part(Choice),
    /// An API request without some of its methods.
    Methods(ApiPart),
}

impl Extent {
    /// The extent of approving `view`, which was made with `choice`.
    pub(crate) fn of(view: &PendingView, choice: Option<Choice>) -> Self {
        match (&view.destination, &view.api) {
            (Destination::Api(_), None) => Self::Whole,
            (_, Some(part)) => Self::Methods(part.clone()),
            (_, None) => choice.map_or(Self::Whole, Self::Part),
        }
    }

    /// The rules approved along with the request.
    pub(super) fn rules(&self) -> Option<&RulePlan> {
        match self {
            Self::WholeWithRules(plan) => Some(plan),
            Self::Whole | Self::Part(_) | Self::Methods(_) => None,
        }
    }
}

/// A grant about to be stored, found to be what was asked and chosen, of a kind that can
/// be approved in part.
pub(super) enum Checked {
    Github(CheckedGithub),
    Api(CheckedMethods),
}

impl Checked {
    /// The record of what was left out; `None` when that is nothing.
    fn row(&self) -> Option<Row> {
        match self {
            Self::Github(github) => github.trimmed.clone(),
            Self::Api(api) => (!api.left_out.is_empty()).then(|| Row {
                permissions: None,
                extras: None,
                repository_ids: None,
                withheld: Withheld {
                    methods: api.left_out.clone(),
                    ..Withheld::default()
                },
            }),
        }
    }
}

/// A GitHub token grant about to be stored, found to be what was asked and chosen.
pub(super) struct CheckedGithub {
    /// The ids of the repositories it holds.
    pub granted_ids: Vec<u64>,
    /// The full permission set the request asked for.
    pub asked_permissions: String,
    /// The ids of the repositories the request asked for.
    pub asked_ids: Vec<u64>,
    /// Set when something was left out.
    trimmed: Option<Row>,
}

/// A row of `trimmed_approvals`. For an API request, only `withheld` is set: the grant
/// and that together are what was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Row {
    permissions: Option<String>,
    extras: Option<String>,
    repository_ids: Option<Vec<u64>>,
    withheld: Withheld,
}

impl Row {
    /// The row for `grant`, which leaves `left_out` out; `None` when that is nothing.
    fn of(grant: &GithubTokenGrant, left_out: &LeftOut) -> Option<Self> {
        left_out.told().map(|withheld| Self {
            permissions: Some(grant.permissions.to_string()),
            extras: grant.extra_permissions.as_ref().map(ToString::to_string),
            repository_ids: Some(grant.repositories.list().iter().map(|r| r.id).collect()),
            withheld,
        })
    }
}

fn ids(resolution: &Resolution) -> Vec<u64> {
    match resolution {
        Resolution::Resolved(list) => list.iter().map(|r| r.id).collect(),
        Resolution::NotAccessible => Vec::new(),
    }
}

impl Requests {
    /// What GitHub token request `id` asked for, read again from what is stored.
    async fn asked(&self, id: &Id) -> Result<Asked, RequestError> {
        let row =
            sqlx::query("SELECT body, accepts_partial = 1 AS partial FROM requests WHERE id = ?")
                .bind(id.as_str())
                .fetch_one(&self.pool)
                .await?;
        let request: CreateRequest = serde_json::from_str(row.try_get("body")?)?;
        let Access::GithubToken(access) = request.access else {
            return Err(differs());
        };
        Ok(Asked {
            names: access.repositories,
            resolution: self.stored_resolution(id).await?.ok_or_else(differs)?,
            permissions: self.stored_permissions(id).await?,
            extras: access.extra_permissions,
            accepts_partial: row.try_get("partial")?,
        })
    }

    /// What request `id` asked for, as stored.
    async fn access_of(&self, id: &Id) -> Result<Access, RequestError> {
        let body: String = sqlx::query_scalar("SELECT body FROM requests WHERE id = ?")
            .bind(id.as_str())
            .fetch_one(&self.pool)
            .await?;
        Ok(serde_json::from_str::<CreateRequest>(&body)?.access)
    }

    /// Check `grant`, about to be stored for request `id`, against what the request asked
    /// for and the owner chose, whatever built it: a mistake on the way from the page to
    /// here cannot give more than was approved. `None` for a grant of a kind that is
    /// approved whole or not at all.
    ///
    /// # Errors
    /// [`RequestError::Corrupt`] when the grant is not exactly that;
    /// [`RequestError::Rejected`] for a part of a request that cannot be approved in part;
    /// storage failures.
    pub(super) async fn check_extent(
        &self,
        id: &Id,
        grant: &GrantView,
        extent: &Extent,
    ) -> Result<Option<Checked>, RequestError> {
        if grant.withheld.is_some() {
            return Err(RequestError::Internal(
                "a grant is stored without what was left out",
            ));
        }
        let token = match &grant.access {
            GrantAccess::GithubToken(token) => token,
            GrantAccess::Api(api) => {
                let checked = methods::check(&self.access_of(id).await?, api, extent)?;
                return Ok(Some(Checked::Api(checked)));
            }
            GrantAccess::Ssh(_)
            | GrantAccess::Relay(_)
            | GrantAccess::CommitSigning(_)
            | GrantAccess::Release(_) => {
                return match extent {
                    Extent::Part(_) | Extent::Methods(_) => {
                        Err(RequestError::Rejected(NOT_IN_PART.to_owned()))
                    }
                    Extent::Whole | Extent::WholeWithRules(_) => Ok(None),
                };
            }
        };
        let asked = self.asked(id).await?;
        let left_out = asked.left_out_of(token)?;
        let as_approved = match extent {
            Extent::Part(choice) => choice.is_what(token)?,
            Extent::Whole | Extent::WholeWithRules(_) => left_out.is_empty(),
            Extent::Methods(_) => false,
        };
        if !as_approved {
            return Err(differs());
        }
        if !left_out.repositories.is_empty() && !asked.accepts_partial {
            return Err(RequestError::Rejected(ALL_REPOSITORIES.to_owned()));
        }
        Ok(Some(Checked::Github(CheckedGithub {
            granted_ids: token.repositories.list().iter().map(|r| r.id).collect(),
            asked_permissions: asked.permissions.full.to_string(),
            asked_ids: ids(&asked.resolution),
            trimmed: Row::of(token, &left_out),
        })))
    }
}

/// Store what was left out of request `id`, if anything was, in the transaction that
/// stores its grant.
pub(super) async fn store(
    conn: &mut SqliteConnection,
    id: &Id,
    checked: Option<&Checked>,
) -> Result<(), RequestError> {
    let Some(row) = checked.and_then(Checked::row) else {
        return Ok(());
    };
    let repository_ids = row.repository_ids.as_ref();
    sqlx::query(
        "INSERT INTO trimmed_approvals \
         (request_id, permissions, extras, repository_ids, withheld) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(id.as_str())
    .bind(&row.permissions)
    .bind(&row.extras)
    .bind(repository_ids.map(serde_json::to_string).transpose()?)
    .bind(serde_json::to_string(&row.withheld)?)
    .execute(conn)
    .await?;
    Ok(())
}

/// The columns of a grant's row that hold its repositories as approved, for
/// [`validate`]: what the request asked for, and what the owner kept of it. With them,
/// for [`never_granted`], what the request did not ask for again.
macro_rules! approved_part {
    () => {
        "(SELECT left_out FROM github_permissions WHERE request_id = grants.request_id) AS approved_left_out, \
         (SELECT resolution FROM github_repositories WHERE request_id = grants.request_id) AS approved_resolution, \
         (SELECT json_extract(body, '$.access.repositories') FROM requests WHERE id = grants.request_id) AS approved_names, \
         (SELECT permissions FROM trimmed_approvals WHERE request_id = grants.request_id) AS trimmed_permissions, \
         (SELECT extras FROM trimmed_approvals WHERE request_id = grants.request_id) AS trimmed_extras, \
         (SELECT repository_ids FROM trimmed_approvals WHERE request_id = grants.request_id) AS trimmed_ids, \
         (SELECT withheld FROM trimmed_approvals WHERE request_id = grants.request_id) AS trimmed_withheld, "
    };
}
pub(super) use approved_part;

/// Whether `grant` in `row`, whose request asked for `permissions` and `extras`, was
/// approved in part. If it was, it is checked here, against the record of that and the
/// request; if not, only its repositories are, and the caller compares the rest.
///
/// # Errors
/// [`RequestError::Corrupt`] for a grant that is not what was approved, or a record that
/// is not what this module writes for that grant.
pub(super) fn validate(
    row: &SqliteRow,
    grant: &GithubTokenGrant,
    permissions: Option<&str>,
    extras: Option<&str>,
) -> Result<bool, RequestError> {
    let resolution: Option<Resolution> = row
        .try_get::<Option<String>, _>("approved_resolution")?
        .map(|text| serde_json::from_str(&text))
        .transpose()?;
    let Some(withheld) = row.try_get::<Option<String>, _>("trimmed_withheld")? else {
        // Without this, a grant whose record is lost would pass when only repositories
        // were left out. Only a grant from before requests named repositories, which
        // allows nothing, was stored without them.
        let approved = resolution.map_or(Some(GrantScope::Legacy), |asked| asked.scope());
        return if approved.as_ref() == Some(&grant.repositories) {
            Ok(false)
        } else {
            Err(differs())
        };
    };
    let set = |text: &str| PermissionSet::parse(text).map_err(|_| differs());
    let names: Vec<RepoName> = serde_json::from_str(
        &row.try_get::<Option<String>, _>("approved_names")?
            .ok_or_else(differs)?,
    )?;
    let asked = Asked {
        names,
        resolution: resolution.ok_or_else(differs)?,
        permissions: StoredPermissions {
            full: permissions.map_or_else(|| Ok(PermissionSet::legacy()), set)?,
            beyond_default: Vec::new(),
            left_out_before: Vec::new(),
        },
        extras: extras.map(set).transpose()?,
        // Decided when it was approved.
        accepts_partial: true,
    };
    // A null column is not what is written for a GitHub token grant, so it differs.
    let stored = Row {
        permissions: row.try_get("trimmed_permissions")?,
        extras: row.try_get("trimmed_extras")?,
        repository_ids: row
            .try_get::<Option<String>, _>("trimmed_ids")?
            .map(|text| serde_json::from_str(&text))
            .transpose()?,
        withheld: serde_json::from_str(&withheld)?,
    };
    if Row::of(grant, &asked.left_out_of(grant)?) == Some(stored) {
        Ok(true)
    } else {
        Err(differs())
    }
}

/// The permissions the owner left out on the way to the grant in `row`, which passed
/// [`validate`]: when approving its request, and when approving the grants it renews. In
/// name order, each at the level asked then, extras and permissions of the default alike.
/// The grant holds none of these names.
///
/// # Errors
/// [`RequestError::Corrupt`] when any of it is not what this version writes.
pub(super) fn never_granted(row: &SqliteRow) -> Result<Vec<Permission>, RequestError> {
    let text = |column: &str| row.try_get::<Option<String>, _>(column);
    let mut never = Vec::new();
    if let Some(left_out) = text("approved_left_out")? {
        let asked = text("approved_github")?.ok_or_else(differs)?;
        let asked = PermissionSet::parse(&asked).map_err(|_| differs())?;
        never = parse_left_out(&left_out, &asked).ok_or_else(differs)?;
    }
    let Some(withheld) = text("trimmed_withheld")? else {
        return Ok(never);
    };
    let withheld: Withheld = serde_json::from_str(&withheld)?;
    let withheld = parse_list(withheld.permissions.as_deref().unwrap_or_default());
    // The request asked for these, so none has the name of one left out before it.
    never.extend(withheld.ok_or_else(differs)?);
    never.sort_by(|a, b| a.name().cmp(b.name()));
    Ok(never)
}

/// The repositories the owner left out when approving the request of the grant in `row`,
/// which passed [`validate`], as that request named them. A renewal asks for those of the
/// grant only, so what was left out before is not known here.
///
/// # Errors
/// [`RequestError::Encoding`] when the record does not parse.
pub(super) fn repositories_left_out(row: &SqliteRow) -> Result<Vec<RepoName>, RequestError> {
    let Some(withheld) = row.try_get::<Option<String>, _>("trimmed_withheld")? else {
        return Ok(Vec::new());
    };
    Ok(serde_json::from_str::<Withheld>(&withheld)?.repositories)
}

/// The grant stored as `view`, with what the owner left out of its request, which `row`
/// holds in its `withheld` column. It is never part of the stored grant: a rule can give
/// the same grant to a later request, which lost nothing. An API grant is compared with
/// that and with the request in the `body` column, if that can be read.
pub(super) fn grant_told(row: &SqliteRow, view: &str) -> Result<GrantView, RequestError> {
    let grant = GrantView {
        withheld: withheld(row)?.map(Box::new),
        ..serde_json::from_str(view)?
    };
    if let GrantAccess::Api(api) = &grant.access {
        let body: Option<String> = row.try_get("body")?;
        let request = body.and_then(|body| serde_json::from_str::<CreateRequest>(&body).ok());
        let access = request.as_ref().map(|request| &request.access);
        methods::check_told(access, api, grant.withheld.as_deref())?;
    }
    Ok(grant)
}

/// What the owner left out of a request, from the `withheld` column of `row`; `None` when
/// nothing was.
pub(super) fn withheld(row: &SqliteRow) -> Result<Option<Withheld>, RequestError> {
    let stored: Option<String> = row.try_get("withheld")?;
    Ok(stored.map(|text| serde_json::from_str(&text)).transpose()?)
}

#[cfg(test)]
mod tests;
