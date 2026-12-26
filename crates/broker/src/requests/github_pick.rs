//! Which of an agent's GitHub token grants covering a repository a token comes from.
//!
//! An agent can hold several grants on one repository, one per set of extras. A mint
//! that names permissions takes the least privileged grant holding them all: no
//! sensitive permission first, then the fewest permissions, then the one ending
//! soonest, then the smallest id. The token is then narrowed to what was named, so
//! the pick decides only which grant the audit log names and which revoke stops it.
//!
//! A mint that names nothing gets all that its grant holds, so here the pick decides what
//! the token can do. It passes over a grant whose permissions another one holds too. Of the
//! rest it takes one that can push before one that cannot, then one approved whole before
//! one from which the owner left something out, then the newest: a plain `git push` can push
//! when any live grant can, and has the extra of the newest such grant. An extra that only an
//! older one holds is not in the token: a push that changes a workflow then names
//! `workflows:write`, which finds that grant.

use std::cmp::Reverse;

use warden_broker_proto::Id;
use warden_broker_proto::github_permissions::{Level, PermissionSet};
use warden_broker_proto::github_token::{GithubTokenGrant, GrantRepository};

use super::{RequestError, github_extras_of, github_permissions_of};

/// An active grant covering the repository asked for, read strictly.
#[derive(Debug, Clone)]
pub(super) struct Candidate {
    pub(super) narrow: bool,
    /// Whether the owner left a permission out of this grant or of one it renews, be it of
    /// the default or an extra.
    pub(super) trimmed: bool,
    /// Whether its unused time is being counted.
    pub(super) is_counted_unused: bool,
    pub(super) grant_id: Id,
    pub(super) grant: GithubTokenGrant,
    /// The repository asked for, as the grant stores it.
    pub(super) repository: GrantRepository,
    /// How long the grant lasts, in seconds (see `ActiveGithubToken::window_secs`).
    pub(super) window_secs: u64,
    /// When it was approved, as its row says.
    pub(super) not_before: i64,
    /// When it ends, as its row says.
    pub(super) not_after: i64,
    /// What its tokens may have.
    pub(super) permissions: PermissionSet,
    /// The extras it was approved with, `metadata:read` alone for none.
    extras: PermissionSet,
}

impl Candidate {
    /// The candidate for `grant`, valid from the first to the second time of `validity`,
    /// its permissions and extras read strictly.
    ///
    /// # Errors
    /// [`RequestError::Corrupt`] when this version cannot act on either set: the
    /// lookup then refuses, rather than skip the grant and pick another, which
    /// would hide the corruption.
    pub(super) fn new(
        grant_id: Id,
        grant: GithubTokenGrant,
        repository: GrantRepository,
        window_secs: u64,
        (not_before, not_after): (i64, i64),
    ) -> Result<Self, RequestError> {
        let permissions = github_permissions_of(&grant)?;
        let extras = github_extras_of(&grant)?.unwrap_or_else(PermissionSet::metadata_only);
        Ok(Self {
            narrow: false,
            trimmed: false,
            is_counted_unused: false,
            grant_id,
            grant,
            repository,
            window_secs,
            not_before,
            not_after,
            permissions,
            extras,
        })
    }
}

/// What the pick found.
#[derive(Debug)]
pub(super) enum Pick<'a> {
    /// No grant covers the repository.
    None,
    /// The grant to mint with.
    One(&'a Candidate),
    /// Two grants with the same extras cover it, which approving never leaves, so
    /// none is chosen; holds the first one's id.
    Ambiguous(Id),
}

/// The grant among `candidates` to mint with for `wanted`, the permissions the request
/// names: the least privileged one holding them all. If none holds them all, the pick
/// is among every candidate, and the caller refuses naming what it lacks. When the request
/// names none, the first by [`plain_order`] of the grants whose permissions no other one
/// exceeds.
pub(super) fn pick<'a>(candidates: &'a [Candidate], wanted: Option<&PermissionSet>) -> Pick<'a> {
    for (at, candidate) in candidates.iter().enumerate() {
        if let Some(first) = candidates[..at].iter().find(|earlier| {
            earlier.narrow == candidate.narrow && earlier.extras == candidate.extras
        }) {
            return Pick::Ambiguous(first.grant_id.clone());
        }
    }
    let Some(wanted) = wanted else {
        return candidates
            .iter()
            .filter(|candidate| !candidates.iter().any(|other| exceeds(other, candidate)))
            .min_by_key(|candidate| plain_order(candidate))
            .map_or(Pick::None, Pick::One);
    };
    let holds = |candidate: &&Candidate| candidate.permissions.covers_all(wanted);
    let holders: Vec<&Candidate> = if candidates.iter().any(|c| holds(&c)) {
        candidates.iter().filter(holds).collect()
    } else {
        candidates.iter().collect()
    };
    holders
        .into_iter()
        .min_by_key(|candidate| privilege(candidate))
        .map_or(Pick::None, Pick::One)
}

/// Whether `other` holds all that `candidate` does, and more.
fn exceeds(other: &Candidate, candidate: &Candidate) -> bool {
    other.permissions != candidate.permissions
        && other.permissions.covers_all(&candidate.permissions)
}

/// The order of the pick for a request that names nothing: one that can push, one approved
/// whole, the newest, then the id, so that the order is total. A grant can lack
/// `contents:write` though it is whole: the owner's default had none when it was approved.
fn plain_order(candidate: &Candidate) -> (bool, bool, Reverse<i64>, &str) {
    let can_push = candidate
        .permissions
        .iter()
        .any(|p| p.name() == "contents" && p.level() >= Level::Write);
    (
        !can_push,
        candidate.trimmed,
        Reverse(candidate.not_before),
        candidate.grant_id.as_str(),
    )
}

/// The order of the pick for named permissions, least privileged first: no sensitive permission, the fewest
/// permissions, the soonest end, then the id, so that the order is total.
fn privilege(candidate: &Candidate) -> (bool, usize, i64, &str) {
    (
        candidate.permissions.sensitive().next().is_some(),
        candidate.permissions.iter().count(),
        candidate.not_after,
        candidate.grant_id.as_str(),
    )
}

#[cfg(test)]
mod tests;
