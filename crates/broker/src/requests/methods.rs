//! Approving an API request without some of its methods: what the owner keeps of it, and
//! the check of a grant against the request and the record of what was left out. The
//! address and the path are never changed, and each method is allowed on its own: `GET`
//! does not bring `HEAD`.

use std::collections::BTreeSet;

use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row as _};
use warden_broker_proto::{Access, ApiGrant, CreateRequest, Id, Withheld, is_read_only};

use super::choice::{Choice, LEAVE_A_METHOD, NOT_ASKED, NOT_IN_PART};
use super::trimmed::Extent;
use super::{Destination, PendingView, RequestError, Requests};
use crate::policy::{ApiScope, ApiSecretPolicy};

/// What the owner keeps of an API request, when that is not all of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiPart {
    /// What is granted: the scope asked for, with fewer methods.
    pub kept: ApiScope,
    /// The methods asked for and not granted, sorted; never empty.
    pub left_out: Vec<String>,
}

/// An API grant about to be stored, found to be what was asked and chosen.
pub(super) struct CheckedMethods {
    /// The methods it holds, sorted.
    pub granted: Vec<String>,
    /// The methods the request asked for, sorted.
    pub asked: Vec<String>,
    /// Those the owner left out, sorted.
    pub left_out: Vec<String>,
}

/// The error for a grant that does not hold the methods its approval gave.
fn differs() -> RequestError {
    RequestError::Corrupt("API grant differs from its approval".to_owned())
}

/// The scope that `access` asks for under `policy`.
fn asked_scope(access: &Access, policy: &ApiSecretPolicy) -> Result<ApiScope, String> {
    match access {
        Access::Api {
            secret,
            methods,
            path_prefix,
        } if *secret == policy.name => policy.scope(methods.as_deref(), path_prefix.as_deref()),
        _ => Err("the request does not match its API secret".to_owned()),
    }
}

/// The methods `choice` names of those `asked` for, whether or not there are any.
///
/// # Errors
/// [`RequestError::Rejected`] with [`NOT_ASKED`] unless each was asked for, is written
/// exactly so and is named once, and nothing of another kind is named.
fn named_once<'a>(asked: &ApiScope, choice: &'a Choice) -> Result<BTreeSet<&'a str>, RequestError> {
    let not_asked = || RequestError::Rejected(NOT_ASKED.to_owned());
    if !choice.repositories.is_empty() || !choice.permissions.is_empty() {
        return Err(not_asked());
    }
    let mut named = BTreeSet::new();
    for item in &choice.methods {
        if !asked.methods().iter().any(|m| m.as_str() == item) || !named.insert(item.as_str()) {
            return Err(not_asked());
        }
    }
    Ok(named)
}

/// What `choice` keeps of the request for `access` at `destination`; `None` when that is
/// all of it.
///
/// # Errors
/// [`RequestError::Rejected`], with a fixed text, for a request of another kind, and for a
/// choice that names anything but methods asked for, each once, or that keeps none. With
/// the policy's text when the request no longer fits it.
pub(super) fn keep(
    access: &Access,
    destination: &Destination,
    choice: &Choice,
) -> Result<Option<ApiPart>, RequestError> {
    let Destination::Api(policy) = destination else {
        return Err(RequestError::Rejected(NOT_IN_PART.to_owned()));
    };
    let asked = asked_scope(access, policy).map_err(RequestError::Rejected)?;
    let named = named_once(&asked, choice)?;
    let kept = asked
        .only(&named)
        .ok_or_else(|| RequestError::Rejected(LEAVE_A_METHOD.to_owned()))?;
    let left_out: Vec<String> = asked
        .method_names()
        .into_iter()
        .filter(|m| !named.contains(m.as_str()))
        .collect();
    Ok((!left_out.is_empty()).then_some(ApiPart { kept, left_out }))
}

impl PendingView {
    /// The scope an API request asks for, all of it, when it can be granted now. `None`
    /// for another kind, too.
    #[must_use]
    pub(crate) fn asked_scope(&self) -> Option<ApiScope> {
        match &self.destination {
            Destination::Api(policy) => asked_scope(&self.request.access, policy).ok(),
            _ => None,
        }
    }

    /// Whether the owner can leave something out of this request.
    #[must_use]
    pub(crate) fn offers_choice(&self) -> bool {
        self.github.as_ref().map_or_else(
            || {
                self.asked_scope()
                    .is_some_and(|scope| scope.methods().len() > 1)
            },
            super::GithubPending::offers_choice,
        )
    }

    /// Check that `choice`, to be shown as ticks, names nothing but what this request asks
    /// for. It may keep too little to be approved.
    ///
    /// # Errors
    /// [`RequestError::Rejected`], with a fixed text, when it does not.
    pub(crate) fn check_ticks(&self, choice: &Choice) -> Result<(), RequestError> {
        if let Some(github) = &self.github {
            return github.check_ticks(choice);
        }
        let asked = self
            .asked_scope()
            .ok_or_else(|| RequestError::Rejected(NOT_IN_PART.to_owned()))?;
        named_once(&asked, choice).map(drop)
    }
}

fn sorted(methods: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut methods: Vec<String> = methods.into_iter().collect();
    methods.sort_unstable();
    methods
}

/// What the methods `held` by a grant and those `left_out` of it make together, sorted. It
/// must be what was asked, so one that is in both, or twice in one, is there twice.
fn together(held: &[String], left_out: &[String]) -> Vec<String> {
    sorted(held.iter().chain(left_out).cloned())
}

/// Whether `methods`, sorted, under `prefix` can be all that `access` asked for. Without a
/// policy, a request that named no methods only says that they are reading ones, and one
/// that named no prefix says nothing of it.
fn can_be_asked(access: &Access, methods: &[String], prefix: &str) -> bool {
    let Access::Api {
        methods: asked,
        path_prefix,
        ..
    } = access
    else {
        return false;
    };
    let same_methods = match asked {
        Some(asked) => sorted(asked.iter().cloned()) == methods,
        None => is_read_only(methods) && methods.windows(2).all(|pair| pair[0] != pair[1]),
    };
    same_methods && path_prefix.as_deref().is_none_or(|asked| asked == prefix)
}

/// Check `grant`, about to be stored for the request for `access`, against that and the
/// `extent` the owner approved, whatever built it.
///
/// # Errors
/// [`RequestError::Corrupt`] when the grant is not exactly that.
pub(super) fn check(
    access: &Access,
    grant: &ApiGrant,
    extent: &Extent,
) -> Result<CheckedMethods, RequestError> {
    let left_out = match extent {
        Extent::Whole | Extent::WholeWithRules(_) => Vec::new(),
        Extent::Methods(part)
            if part.kept.method_names() == grant.methods
                && part.kept.path_prefix() == grant.path_prefix =>
        {
            part.left_out.clone()
        }
        Extent::Methods(_) | Extent::Part(_) => return Err(differs()),
    };
    let asked = together(&grant.methods, &left_out);
    if grant.methods.is_empty() || !can_be_asked(access, &asked, &grant.path_prefix) {
        return Err(differs());
    }
    Ok(CheckedMethods {
        granted: grant.methods.clone(),
        asked,
        left_out,
    })
}

/// The methods `withheld` says were left out of an API grant; none without a record.
///
/// # Errors
/// [`RequestError::Corrupt`] for a record that is not one of an API grant.
fn left_out(withheld: Option<&Withheld>) -> Result<&[String], RequestError> {
    match withheld {
        None => Ok(&[]),
        Some(Withheld {
            repositories,
            permissions: None,
            methods,
        }) if repositories.is_empty() && !methods.is_empty() => Ok(methods),
        Some(_) => Err(differs()),
    }
}

/// Check what is told of `grant` and of what was `withheld` from it, for the request for
/// `access` if that can be read. The policy is not known here, so [`Requests::check_methods`]
/// checks more before each use.
///
/// # Errors
/// [`RequestError::Corrupt`] when they do not fit together.
pub(super) fn check_told(
    access: Option<&Access>,
    grant: &ApiGrant,
    withheld: Option<&Withheld>,
) -> Result<(), RequestError> {
    let all = together(&grant.methods, left_out(withheld)?);
    let distinct = all.windows(2).all(|pair| pair[0] != pair[1]);
    if distinct && access.is_none_or(|access| can_be_asked(access, &all, &grant.path_prefix)) {
        Ok(())
    } else {
        Err(differs())
    }
}

/// The record in `row` of what was left out of an API grant, which has no more than that.
fn record(row: &PgRow) -> Result<Option<Withheld>, RequestError> {
    let withheld = super::trimmed::withheld(row)?;
    let more: bool = row.try_get("more")?;
    if more { Err(differs()) } else { Ok(withheld) }
}

impl Requests {
    /// Check that API grant `grant_id`, stored as `grant`, holds exactly what its request
    /// asked for under `policy`, the one it was approved for, less what the record says was
    /// left out. A grant without a record was approved whole.
    ///
    /// # Errors
    /// [`RequestError::Corrupt`] or [`RequestError::Encoding`] when it does not, or when
    /// the request or the record cannot be read; storage failures.
    pub(crate) async fn check_methods(
        &self,
        grant_id: &Id,
        grant: &ApiGrant,
        policy: &ApiSecretPolicy,
    ) -> Result<(), RequestError> {
        let mut conn = self.pool.acquire().await?;
        let (request, withheld) = approval_of(&mut conn, grant_id).await?;
        let asked = asked_scope(&request.access, policy).map_err(|_| differs())?;
        let all = together(&grant.methods, left_out(withheld.as_ref())?);
        if all == asked.method_names() && grant.path_prefix == asked.path_prefix() {
            Ok(())
        } else {
            Err(differs())
        }
    }
}

/// The request of grant `id`, and the record of what was left out of it.
async fn approval_of(
    conn: &mut PgConnection,
    id: &Id,
) -> Result<(CreateRequest, Option<Withheld>), RequestError> {
    let row = sqlx::query(
        "SELECT r.body, t.withheld, (t.permissions IS NOT NULL OR t.extras IS NOT NULL \
                                             OR t.repository_ids IS NOT NULL) AS more \
                 FROM grants g JOIN requests r ON r.id = g.request_id \
                 LEFT JOIN trimmed_approvals t ON t.request_id = g.request_id WHERE g.id = $1",
    )
    .bind(id.as_str())
    .fetch_one(conn)
    .await?;
    let request = serde_json::from_str(row.try_get("body")?)?;
    Ok((request, record(&row)?))
}

#[cfg(test)]
mod tests;
