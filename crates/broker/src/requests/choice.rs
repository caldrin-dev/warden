//! Approving a request in part. The owner names what to keep, never what to remove, so
//! that an item missing from the choice is not granted. A choice only holds what the
//! request asked for, exactly: anything else refuses all of it. This applies one to a
//! GitHub token request; [`super::methods`] does it for an API request.

use std::collections::BTreeSet;

use serde::Deserialize;
use warden_broker_proto::github_permissions::{Permission, PermissionSet};
use warden_broker_proto::github_token::GrantRepository;
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{GithubTokenGrant, Withheld};

use super::{RequestError, Resolution, StoredPermissions, github_extras_of, github_permissions_of};

/// Why a choice that keeps no repository, or no permission besides `metadata:read`, is
/// refused.
pub const LEAVE_ONE: &str = "leave at least one repository and one permission, or deny the request";

/// Why a choice is refused when it is not made of what the request asked for. It quotes
/// nothing of the choice.
pub const NOT_ASKED: &str = "the choice names something this request did not ask for, or names \
                             it twice; reload the page and choose again";

/// Why a repository cannot be left out for a client that did not say it accepts that: an
/// older one revokes a grant with fewer repositories than it asked for.
pub const ALL_REPOSITORIES: &str = "this agent's warden cannot use a grant with fewer repositories";

/// Why a choice is refused while the repositories are not all known.
pub(crate) const NOT_RESOLVED: &str = "nothing can be left out of this request: the App cannot \
                                       reach every repository it names";

/// Why a choice that keeps no method of an API request is refused.
pub(crate) const LEAVE_A_METHOD: &str = "leave at least one method, or deny the request";

/// Why a request of another kind is not approved in part.
pub(crate) const NOT_IN_PART: &str =
    "only a GitHub token request or an API request can be approved in part";

/// What the owner keeps of a request: repositories and permissions of a GitHub token
/// request, or methods of an API request. Read as sent, and checked against the request
/// each time it is applied; items of the other kind refuse it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Choice {
    /// The HTTP methods to keep, uppercase.
    #[serde(default)]
    pub methods: Vec<String>,
    /// GitHub's ids of the repositories to keep.
    pub repositories: Vec<u64>,
    /// The permissions to keep, each as `name:level`, at exactly the level asked.
    /// `metadata:read` is kept whether it is named or not.
    pub permissions: Vec<String>,
}

/// What was asked and is not granted: empty when a request is approved whole.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeftOut {
    /// The repositories, each under the name the request gave it.
    pub repositories: Vec<GrantRepository>,
    /// The permissions, at the level asked, in name order.
    pub permissions: Vec<Permission>,
}

impl LeftOut {
    /// Whether nothing was left out.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.repositories.is_empty() && self.permissions.is_empty()
    }

    /// What the agent is told it did not get; `None` when it got everything.
    #[must_use]
    pub fn told(&self) -> Option<Withheld> {
        let permissions: Vec<String> = self.permissions.iter().map(ToString::to_string).collect();
        (!self.is_empty()).then(|| Withheld {
            repositories: self.repositories.iter().map(|r| r.name.clone()).collect(),
            permissions: (!permissions.is_empty()).then(|| permissions.join(",")),
            methods: Vec::new(),
        })
    }
}

/// What a GitHub token request asked for, as stored with it.
#[derive(Debug, Clone)]
pub(super) struct Asked {
    /// The repositories as the agent named them.
    pub names: Vec<RepoName>,
    /// What they resolved to.
    pub resolution: Resolution,
    /// The full set, extras included.
    pub permissions: StoredPermissions,
    /// The extras the agent named.
    pub extras: Option<PermissionSet>,
    /// Whether the client can use a grant with fewer repositories.
    pub accepts_partial: bool,
}

/// The access an approval gives: all that was asked, or what the owner kept of it.
#[derive(Debug, Clone)]
pub(super) struct Kept {
    pub resolution: Resolution,
    pub permissions: StoredPermissions,
    pub extras: Option<PermissionSet>,
    pub left_out: LeftOut,
}

fn refused(why: &str) -> RequestError {
    RequestError::Rejected(why.to_owned())
}

/// The error for a grant that is not what its request asked for, whole or in part.
pub(super) fn differs() -> RequestError {
    RequestError::Corrupt("GitHub grant differs from its approval".to_owned())
}

/// The permissions of `set` whose name is in `names`, at their level, and
/// `metadata:read`.
pub(super) fn only(
    set: &PermissionSet,
    names: &BTreeSet<&str>,
) -> Result<PermissionSet, RequestError> {
    let kept: Vec<String> = set
        .iter()
        .filter(|p| p.name() == "metadata" || names.contains(p.name()))
        .map(|p| p.to_string())
        .collect();
    PermissionSet::parse(&kept.join(","))
        .map_err(|_| RequestError::Internal("a part of a permission set is not a set"))
}

/// The extras of `asked` whose name is in `names`; `None` when none is left.
fn extras_kept(
    asked: Option<&PermissionSet>,
    names: &BTreeSet<&str>,
) -> Result<Option<PermissionSet>, RequestError> {
    let kept = asked.map(|extras| only(extras, names)).transpose()?;
    Ok(kept.filter(|extras| !extras.is_only_metadata()))
}

/// What `choice` names of the `repositories` and `permissions` asked for, whether or not
/// that is enough to approve.
///
/// # Errors
/// [`RequestError::Rejected`] with [`NOT_ASKED`] unless each item was asked for, exactly
/// so, and is named once.
pub(super) fn named_once(
    repositories: &[super::ScopedRepository],
    permissions: &PermissionSet,
    choice: &Choice,
) -> Result<(BTreeSet<u64>, Vec<Permission>), RequestError> {
    if !choice.methods.is_empty() {
        return Err(refused(NOT_ASKED));
    }
    let mut ids = BTreeSet::new();
    for id in &choice.repositories {
        if !repositories.iter().any(|r| r.id == *id) || !ids.insert(*id) {
            return Err(refused(NOT_ASKED));
        }
    }
    let mut named: Vec<Permission> = Vec::new();
    for item in &choice.permissions {
        // The item asked for that is written exactly so.
        let asked = item
            .parse::<Permission>()
            .ok()
            .and_then(|item| permissions.iter().find(|asked| *asked == item))
            .ok_or_else(|| refused(NOT_ASKED))?;
        if named.contains(&asked) {
            return Err(refused(NOT_ASKED));
        }
        named.push(asked);
    }
    Ok((ids, named))
}

impl Asked {
    /// Everything that was asked.
    pub(super) fn whole(self) -> Kept {
        Kept {
            resolution: self.resolution,
            permissions: self.permissions,
            extras: self.extras,
            left_out: LeftOut::default(),
        }
    }

    /// What `choice` keeps of this.
    ///
    /// # Errors
    /// [`RequestError::Rejected`], with a fixed text, for a choice that names anything
    /// but items asked for, each once, that keeps too little, or that leaves out a
    /// repository the client cannot do without.
    pub(super) fn keep(&self, choice: &Choice) -> Result<Kept, RequestError> {
        let Resolution::Resolved(asked) = &self.resolution else {
            return Err(refused(NOT_RESOLVED));
        };
        if self.resolution.scope().is_none() {
            return Err(refused(NOT_RESOLVED));
        }
        let (ids, chosen) = named_once(asked, &self.permissions.full, choice)?;
        let full: Vec<Permission> = self.permissions.full.iter().collect();
        let mut names: BTreeSet<&str> = chosen.iter().map(Permission::name).collect();
        names.remove("metadata");
        if ids.is_empty() || names.is_empty() {
            return Err(refused(LEAVE_ONE));
        }
        let (kept, left): (Vec<_>, Vec<_>) =
            asked.iter().cloned().partition(|r| ids.contains(&r.id));
        if !left.is_empty() && !self.accepts_partial {
            return Err(refused(ALL_REPOSITORIES));
        }
        let extras = extras_kept(self.extras.as_ref(), &names)?;
        let permissions = StoredPermissions {
            full: only(&self.permissions.full, &names)?,
            beyond_default: self
                .permissions
                .beyond_default
                .iter()
                .filter(|p| names.contains(p.name()))
                .cloned()
                .collect(),
            left_out_before: self.permissions.left_out_before.clone(),
        };
        let left_out = LeftOut {
            repositories: left
                .iter()
                .map(|r| self.as_named(r))
                .collect::<Result<_, _>>()?,
            permissions: full
                .iter()
                .filter(|p| p.name() != "metadata" && !names.contains(p.name()))
                .cloned()
                .collect(),
        };
        Ok(Kept {
            resolution: Resolution::Resolved(kept),
            permissions,
            extras,
            left_out,
        })
    }

    /// `repository` under the name the request gave it. A renamed one is found by its old
    /// name only: another repository of the request may have had its new name.
    fn as_named(
        &self,
        repository: &super::ScopedRepository,
    ) -> Result<GrantRepository, RequestError> {
        let named = repository.renamed_from.as_ref();
        let named = named.unwrap_or(&repository.name);
        self.names
            .iter()
            .find(|name| name.matches(named))
            .map(|name| GrantRepository {
                name: name.clone(),
                id: repository.id,
            })
            .ok_or_else(|| {
                RequestError::Corrupt("a request's repositories are not those resolved".to_owned())
            })
    }

    /// What `grant` leaves out of this, worked out from the grant alone and not from the
    /// choice it was made with, so that it checks what [`Self::keep`] and everything
    /// after it did.
    ///
    /// # Errors
    /// [`RequestError::Corrupt`] when the grant holds a repository or a permission that
    /// was not asked for, one at another level, or other extras than those asked among
    /// the permissions it holds.
    pub(super) fn left_out_of(&self, grant: &GithubTokenGrant) -> Result<LeftOut, RequestError> {
        let Resolution::Resolved(asked) = &self.resolution else {
            return Err(differs());
        };
        let held = grant.repositories.list();
        if held.is_empty()
            || held
                .iter()
                .any(|h| !asked.iter().any(|a| a.id == h.id && a.name == h.name))
        {
            return Err(differs());
        }
        let set = github_permissions_of(grant)?;
        let full: Vec<Permission> = self.permissions.full.iter().collect();
        let permissions: Vec<Permission> = set.iter().collect();
        if permissions.iter().any(|p| !full.contains(p)) {
            return Err(differs());
        }
        let names: BTreeSet<&str> = permissions.iter().map(Permission::name).collect();
        if github_extras_of(grant)? != extras_kept(self.extras.as_ref(), &names)? {
            return Err(differs());
        }
        Ok(LeftOut {
            repositories: asked
                .iter()
                .filter(|a| !held.iter().any(|h| h.id == a.id))
                .map(|a| self.as_named(a))
                .collect::<Result<_, _>>()?,
            permissions: full
                .into_iter()
                .filter(|p| !permissions.contains(p))
                .collect(),
        })
    }
}

impl Choice {
    /// Whether `grant` holds exactly what this keeps, no more and no less.
    pub(super) fn is_what(&self, grant: &GithubTokenGrant) -> Result<bool, RequestError> {
        let ids: BTreeSet<u64> = self.repositories.iter().copied().collect();
        let held: BTreeSet<u64> = grant.repositories.list().iter().map(|r| r.id).collect();
        let metadata = "metadata:read".to_owned();
        let mut named: BTreeSet<String> = self.permissions.iter().cloned().collect();
        named.insert(metadata);
        let granted: BTreeSet<String> = github_permissions_of(grant)?
            .iter()
            .map(|p| p.to_string())
            .collect();
        Ok(ids == held && named == granted)
    }
}

#[cfg(test)]
mod tests;
