//! A delegate's ceiling as the enrolment of a launcher. What a launcher's list cannot say exactly
//! is left out, so that it never allows more than the ceiling did.

use std::collections::{HashMap, HashSet};

use anyhow::{Context as _, Result};
use sqlx::PgPool;
use warden_broker_proto::{DelegateName, Id};

use super::{Permission, Scope, parse};
use crate::launcher::enrolment::{Entry, MayAsk};

/// An entry of a ceiling that a launcher's list does not take over.
#[derive(Debug)]
pub struct LeftOut {
    /// The entry, in JSON as the ceiling has it.
    pub entry: String,
    /// Why it is left out.
    pub why: &'static str,
}

/// The entries of the ceiling of `delegate` as a launcher's enrolment, and those that it leaves
/// out: whatever is for one session or launch, and all that a launcher cannot be enrolled for.
/// [`configure`](crate::launcher::configure) takes the first as they are.
///
/// # Errors
/// No delegate that is not revoked has the name, its ceiling cannot be read, or the database
/// failed.
pub async fn from_delegate(
    pool: &PgPool,
    delegate: &DelegateName,
) -> Result<(Vec<Entry>, Vec<LeftOut>)> {
    let policy: Option<String> = sqlx::query_scalar(
        "SELECT COALESCE(l.policy, '[]') FROM delegates d
         LEFT JOIN delegate_limits l ON l.delegate = d.name
         WHERE d.name = $1 AND d.revoked IS NULL",
    )
    .bind(delegate.as_str())
    .fetch_optional(pool)
    .await?;
    let policy = policy.context("unknown or revoked delegate")?;
    let scopes = parse(policy.as_bytes())
        .with_context(|| format!("the stored ceiling of {delegate} cannot be read"))?;

    let converted: Vec<_> = scopes.iter().map(|scope| (scope, entry(scope))).collect();
    // A ceiling may give two repositories one ID, and an enrolment may not: only one of the names
    // can be right, and the ceiling does not say which.
    let mut names = HashMap::new();
    let mut ambiguous = HashSet::new();
    for entry in converted
        .iter()
        .filter_map(|(_, entry)| entry.as_ref().ok())
    {
        if let Some(id) = entry.repository_id {
            let first = names.entry(id).or_insert(&entry.repository);
            if *first != &entry.repository {
                ambiguous.insert(id);
            }
        }
    }

    let mut entries = Vec::new();
    let mut left_out = Vec::new();
    for (scope, entry) in converted {
        let entry = entry.and_then(|entry| match entry.repository_id {
            Some(id) if ambiguous.contains(&id) => {
                Err("the ceiling gives its repository_id to another repository too")
            }
            _ => Ok(entry),
        });
        match entry {
            Ok(entry) => entries.push(entry),
            Err(why) => left_out.push(LeftOut {
                entry: serde_json::to_string(scope)?,
                why,
            }),
        }
    }
    Ok((entries, left_out))
}

/// `scope` as an entry that says the same, or why there is none.
fn entry(scope: &Scope) -> Result<Entry, &'static str> {
    let permission = match &scope.permission {
        Permission::Aws { .. } => return Err("a launcher cannot be enrolled for calls to AWS"),
        Permission::Nomad { .. } | Permission::NomadAcl { .. } => {
            return Err("a launcher cannot be enrolled for calls to Nomad");
        }
        Permission::GithubRest { .. } => {
            return Err(
                "it is for one path of GitHub's API, and a launcher is enrolled for a right on all",
            );
        }
        Permission::Github { right } => MayAsk::Github {
            right: right.clone(),
        },
        Permission::Fetch {} => MayAsk::Fetch {},
        Permission::Push { prefix } => MayAsk::Push {
            prefix: prefix.clone(),
        },
        Permission::Api {
            secret,
            method,
            prefix,
        } => MayAsk::Api {
            service: secret.clone(),
            method: method.clone(),
            prefix: prefix.clone(),
        },
        Permission::Ssh { target, user } => MayAsk::Ssh {
            target: target.clone(),
            user: user.clone(),
        },
        Permission::Commit {} => MayAsk::Commit {},
    };
    let entry = Entry {
        project: Id::try_from(scope.project.replace('-', ""))
            .map_err(|_| "its project is not a UUID")?,
        repository: scope.repository.clone(),
        repository_id: scope
            .repository_id
            .map(i64::try_from)
            .transpose()
            .map_err(|_| "its repository_id is too large")?,
        permission,
    };
    entry.check()?;
    // Last: a sensitive permission is always for one launch, and could not be enrolled without it.
    if scope.session.is_some() || scope.generation.is_some() {
        return Err("it is for one session, and a launcher is enrolled for the whole project");
    }
    Ok(entry)
}
