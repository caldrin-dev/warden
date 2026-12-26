//! The permission set of a GitHub token request: fixed when the request is created,
//! stored with it, and checked against what the App's installation holds each time
//! the approval page is rendered or approved.

use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row as _};
use warden_broker_proto::github_permissions::{Permission, PermissionSet};
use warden_broker_proto::github_token::{
    EXTRA_NOT_ALLOWED, GithubTokenGrant, INSTALLATION_LACKS, INSTALLATION_UNREADABLE,
};
use warden_broker_proto::{Access, GrantAccess, Id};

use super::{RequestError, Requests};
use crate::policy::GithubPermissionPolicy;

/// Why a renewal is not made when it would ask for nothing.
const NOTHING_TO_RENEW: &str = "you left out of this grant all that the default permissions now \
                                hold, so there is nothing to renew; the agent can ask again";

/// The permissions a GitHub token request was created with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPermissions {
    /// What the grant will hold: the owner's default when the request was created,
    /// plus its extras.
    pub full: PermissionSet,
    /// The extras the default did not cover then, in name order, never
    /// `metadata:read`.
    pub beyond_default: Vec<Permission>,
    /// What a renewal does not ask for, in name order, because the owner left it out of
    /// the grant it renews or of one before that: at the level asked then, and whether the
    /// default has the name or not, as it may have it at a later renewal. None has the
    /// name of one in `full`.
    pub left_out_before: Vec<Permission>,
}

impl StoredPermissions {
    /// What a request stored before permission sets means: the legacy set, nothing
    /// beyond it.
    #[must_use]
    pub fn legacy() -> Self {
        Self {
            full: PermissionSet::legacy(),
            beyond_default: Vec::new(),
            left_out_before: Vec::new(),
        }
    }
}

/// The extras, in name order, that the owner's allowlist does not hold at the level
/// asked or higher; none without an allowlist. `metadata:read`, which every set has, is
/// never one.
pub(super) fn refused_extras(
    extras: &PermissionSet,
    policy: &GithubPermissionPolicy,
) -> Vec<Permission> {
    extras
        .iter()
        .filter(|p| p.name() != "metadata" && !policy.allows_extra(p))
        .collect()
}

/// The first of `extras`, in name order, that the owner's allowlist does not hold
/// at the level asked or higher (see [`refused_extras`]).
///
/// # Errors
/// The permission refused.
pub(super) fn check_extras(
    extras: &PermissionSet,
    policy: &GithubPermissionPolicy,
) -> Result<(), Permission> {
    match refused_extras(extras, policy).into_iter().next() {
        Some(refused) => Err(refused),
        None => Ok(()),
    }
}

/// The refusal of `refused`, a permission [`check_extras`] returned: a fixed text
/// and the known permission name, with the level the allowlist holds when it
/// holds the name at a lower one.
pub(super) fn not_allowed_text(refused: &Permission, policy: &GithubPermissionPolicy) -> String {
    let held = policy
        .allowed_extras
        .iter()
        .flat_map(PermissionSet::iter)
        .find(|p| p.name() == refused.name());
    match held {
        Some(held) => format!(
            "{EXTRA_NOT_ALLOWED}{refused} (only {} is allowed)",
            held.level()
        ),
        None => format!("{EXTRA_NOT_ALLOWED}{refused}"),
    }
}

/// Columns for binding a grant to the independent records of its approval.
macro_rules! snapshot {
    () => {
        concat!(
            "SELECT (SELECT permissions FROM github_permissions WHERE request_id = grants.request_id) AS approved_github, \
             (SELECT json_extract(body, '$.access.extra_permissions') FROM requests WHERE id = grants.request_id) AS approved_extras, ",
            $crate::requests::trimmed::approved_part!()
        )
    };
}
pub(super) use snapshot;

/// New syntax must never make a changed grant usable. A grant approved in part is
/// compared with the record of that, any other with what was asked. Only grants predating
/// configurable permissions have no snapshot, and those have no extras. What was left out
/// must be readable too: a renewal and the choice of a grant to mint with go by it.
pub(super) fn validate_snapshot(row: &PgRow) -> Result<(), RequestError> {
    let view: String = row.try_get("view")?;
    let GrantAccess::GithubToken(grant) = super::stored_view(&view)?.access else {
        return Err(RequestError::Corrupt(
            "GitHub token grant changed kind".into(),
        ));
    };
    let full = super::github_permissions_of(&grant)?;
    let extras = super::github_extras_of(&grant)?;
    let approved = row.try_get::<Option<String>, _>("approved_github")?;
    let requested = row.try_get::<Option<String>, _>("approved_extras")?;
    let in_part = super::trimmed::validate(row, &grant, approved.as_deref(), requested.as_deref())?;
    super::trimmed::never_granted(row)?;
    if in_part {
        return Ok(());
    }
    let matches = match approved {
        Some(text) => text == grant.permissions.as_str(),
        None => full == PermissionSet::legacy() && extras.is_none(),
    };
    if !matches || requested != extras.as_ref().map(ToString::to_string) {
        return Err(super::choice::differs());
    }
    Ok(())
}

/// Whether `grant`, which the owner's list shows, has the permissions that were approved:
/// `row` has them as `approved_permissions`. The list must not say that a changed grant
/// gives what no mint would. Unlike [`validate_snapshot`], it reads no JSON in the query, so
/// a damaged request does not hide the other grants.
///
/// # Errors
/// [`RequestError::Corrupt`] when they differ.
pub(super) fn check_listed(row: &PgRow, grant: &GithubTokenGrant) -> Result<(), RequestError> {
    let same = match row.try_get::<Option<String>, _>("approved_permissions")? {
        Some(approved) => approved == grant.permissions.as_str(),
        None => super::github_permissions_of(grant)? == PermissionSet::legacy(),
    };
    if same {
        Ok(())
    } else {
        Err(super::choice::differs())
    }
}

/// The original GitHub extras for renewal, read only after verifying the
/// full approved set and the independently stored request.
///
/// # Errors
/// [`RequestError::Corrupt`] for a view that does not parse, is not a GitHub token
/// grant, or holds extras that do not parse as a permission set.
pub(super) fn grant_extras(row: &PgRow) -> Result<Option<PermissionSet>, RequestError> {
    validate_snapshot(row)?;
    let view: String = row.try_get("view")?;
    let GrantAccess::GithubToken(grant) = super::stored_view(&view)?.access else {
        return Err(RequestError::Corrupt(
            "GitHub token grant changed kind".to_owned(),
        ));
    };
    super::github_extras_of(&grant)
}

/// The part of a pending request's dedupe key that tells its extra permissions: their
/// written form, or `none`. A request and a renewal build it the same way, so each
/// agent has one pending request per repositories and extras, whatever the default.
pub(super) fn extras_slot(extras: Option<&PermissionSet>) -> String {
    extras.map_or_else(|| "none".to_owned(), ToString::to_string)
}

/// What a grant holds when the agent asked for `extras` on top of `default`: both
/// together, with the extras the default did not cover noted as beyond it.
pub(super) fn full_set(
    default: &PermissionSet,
    extras: Option<&PermissionSet>,
) -> Result<StoredPermissions, RequestError> {
    let Some(extras) = extras else {
        return Ok(StoredPermissions {
            full: default.clone(),
            beyond_default: Vec::new(),
            left_out_before: Vec::new(),
        });
    };
    let full = default.union(extras);
    if full.iter().count() > warden_broker_proto::github_permissions::MAX_PERMISSIONS {
        return Err(RequestError::Rejected(
            "too many combined GitHub permissions".into(),
        ));
    }
    let beyond_default = full.extras_beyond(default).iter().collect();
    Ok(StoredPermissions {
        full,
        beyond_default,
        left_out_before: Vec::new(),
    })
}

/// The permissions of `default`, at its level, whose name is one in `left_out`: what a
/// renewal goes without, and what its page tells of the owner's earlier choices.
pub(super) fn left_out_of_default(
    default: &PermissionSet,
    left_out: &[Permission],
) -> Vec<Permission> {
    default
        .iter()
        .filter(|p| left_out.iter().any(|left| left.name() == p.name()))
        .collect()
}

/// What a renewal asks for: `default` and `extras`, those of the grant, without
/// `left_out`, what the owner left out on the way to that grant. It is left out by name:
/// neither a level the owner changed since nor an extra that has joined the default brings
/// it back. All of it is kept with the request, also what `default` does not hold now, for
/// the renewals after this one.
///
/// # Errors
/// [`RequestError::Rejected`] when that leaves nothing of the default and there are no
/// extras.
fn renewal_set(
    default: &PermissionSet,
    extras: Option<&PermissionSet>,
    left_out: &[Permission],
) -> Result<StoredPermissions, RequestError> {
    let without = left_out_of_default(default, left_out);
    let kept: Vec<Permission> = default.iter().filter(|p| !without.contains(p)).collect();
    let names = kept.iter().map(Permission::name).collect();
    let set = full_set(&super::choice::only(default, &names)?, extras)?;
    if set.full.is_only_metadata() && !default.is_only_metadata() {
        return Err(RequestError::Rejected(NOTHING_TO_RENEW.to_owned()));
    }
    Ok(StoredPermissions {
        left_out_before: left_out.to_vec(),
        ..set
    })
}

/// Whether the App's installation holds every permission of a request, read from
/// GitHub at each render: a precondition of approval, not part of what it binds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallationCheck {
    /// It holds all of them at the level asked or higher.
    Holds,
    /// It lacks these, in name order.
    Missing(Vec<Permission>),
    /// GitHub could not say.
    Unreadable,
}

impl InstallationCheck {
    /// Why a request is not approved under this check, if it is not: a fixed text,
    /// followed for [`Self::Missing`] by the missing permissions' written form.
    #[must_use]
    pub fn refusal(&self) -> Option<String> {
        match self {
            Self::Holds => None,
            Self::Missing(missing) => Some(format!("{INSTALLATION_LACKS}{}", written(missing))),
            Self::Unreadable => Some(INSTALLATION_UNREADABLE.to_owned()),
        }
    }
}

/// `list` as `name:level` joined with `,`: the empty string when it is empty.
fn written(list: &[Permission]) -> String {
    list.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// A stored row that is not what this module writes.
fn corrupt(id: &Id, what: &str) -> RequestError {
    RequestError::Corrupt(format!("the stored permissions of request {id}: {what}"))
}

/// Read a list as [`written`] writes it: in name order, each name once, and never
/// `metadata`. `None` for any other text.
pub(super) fn parse_list(text: &str) -> Option<Vec<Permission>> {
    if text.is_empty() {
        return Some(Vec::new());
    }
    let list = text
        .split(',')
        .map(|entry| entry.parse::<Permission>().ok())
        .collect::<Option<Vec<_>>>()?;
    let ordered = list.windows(2).all(|pair| pair[0].name() < pair[1].name());
    (ordered && written(&list) == text && list.iter().all(|p| p.name() != "metadata"))
        .then_some(list)
}

/// Read what is left out of a renewal that asks for `asked`, as [`store`] wrote it. `None`
/// for any other text, or when one has the name of one asked for.
pub(super) fn parse_left_out(text: &str, asked: &PermissionSet) -> Option<Vec<Permission>> {
    parse_list(text).filter(|list| {
        !asked
            .iter()
            .any(|p| list.iter().any(|left| left.name() == p.name()))
    })
}

/// Read `full`, `beyond_default` and `left_out` as [`store`] wrote them for request `id`.
/// Each must be in its written form, every extra must be in the full set, and nothing left
/// out may be.
fn parse_stored(
    id: &Id,
    full: &str,
    beyond: &str,
    left_out: &str,
) -> Result<StoredPermissions, RequestError> {
    let set = PermissionSet::parse(full).map_err(|e| corrupt(id, &e.to_string()))?;
    if set.to_string() != full {
        return Err(corrupt(id, "the set is not in its written form"));
    }
    let beyond_default = parse_list(beyond)
        .filter(|list| list.iter().all(|p| set.covers(p)))
        .ok_or_else(|| corrupt(id, "the extras are not in the set's written form"))?;
    let left_out_before = parse_left_out(left_out, &set)
        .ok_or_else(|| corrupt(id, "what is left out is not in its written form"))?;
    Ok(StoredPermissions {
        full: set,
        beyond_default,
        left_out_before,
    })
}

/// Store `permissions` for request `id`, in the caller's transaction.
pub(super) async fn store(
    conn: &mut PgConnection,
    id: &Id,
    permissions: &StoredPermissions,
) -> Result<(), RequestError> {
    sqlx::query(
        "INSERT INTO github_permissions (request_id, permissions, beyond_default, left_out) \
                 VALUES ($1, $2, $3, $4)",
    )
    .bind(id.as_str())
    .bind(permissions.full.to_string())
    .bind(written(&permissions.beyond_default))
    .bind(written(&permissions.left_out_before))
    .execute(conn)
    .await?;
    Ok(())
}

impl Requests {
    /// The permissions request `id` was created with. A request with none stored
    /// was made before permission sets, and means the legacy set.
    ///
    /// # Errors
    /// [`RequestError::Corrupt`] for a stored row that does not parse; storage
    /// failures.
    pub async fn stored_permissions(&self, id: &Id) -> Result<StoredPermissions, RequestError> {
        let Some(row) = sqlx::query(
            "SELECT permissions, beyond_default, left_out FROM github_permissions \
                         WHERE request_id = $1",
        )
        .bind(id.as_str())
        .fetch_optional(&self.pool)
        .await?
        else {
            return Ok(StoredPermissions::legacy());
        };
        let full: String = row.try_get("permissions")?;
        let beyond: String = row.try_get("beyond_default")?;
        let left_out: String = row.try_get("left_out")?;
        parse_stored(id, &full, &beyond, &left_out)
    }

    /// The permissions a new GitHub token request gets: the owner's default, and the
    /// extras the agent named. Reads the App's private key and asks GitHub only for
    /// extras that no allowlist limits: what the installation lacks is then refused
    /// before the owner is asked.
    ///
    /// # Errors
    /// What the backend says, as [`RequestError`]: a request is refused when the
    /// App or its permission fields cannot be used. [`RequestError::Rejected`], with
    /// a fixed text and the permission's name, for an extra that the owner's allowlist
    /// or, without one, the installation does not hold: the owner is not asked.
    /// [`RequestError::GithubUnavailable`] when GitHub cannot say what it holds.
    pub(super) async fn new_github_permissions(
        &self,
        owner: &str,
        extras: Option<&PermissionSet>,
    ) -> Result<StoredPermissions, RequestError> {
        let policy = self.backend.github_permissions(Some(owner)).await?;
        if let Some(extras) = extras {
            check_extras(extras, &policy)
                .map_err(|refused| RequestError::Rejected(not_allowed_text(&refused, &policy)))?;
            if policy.allowed_extras.is_none() && !policy.default.covers_all(extras) {
                let app = self.backend.github_app(owner).await?;
                let check = self.installation_check(&app, extras).await?;
                if check == InstallationCheck::Unreadable {
                    return Err(RequestError::GithubUnavailable);
                }
                if let Some(refusal) = check.refusal() {
                    return Err(RequestError::Rejected(refusal));
                }
            }
        }
        full_set(&policy.default, extras)
    }

    /// The permissions a renewal of a grant to `access` gets: the owner's current
    /// default and the extras `access` names, so that renewals follow the default
    /// and a narrowed default never strands a grant stored before permission sets, but
    /// none that the owner left out before, which are in `left_out` in name order. The
    /// extras are not checked against the allowlist, so that the approval page can
    /// say which one is no longer allowed. `None` for access that holds no GitHub
    /// token permissions.
    ///
    /// # Errors
    /// What the backend says, as [`RequestError`]; [`RequestError::Rejected`] when there
    /// is nothing left to ask for.
    pub(super) async fn renewal_permissions(
        &self,
        access: &Access,
        left_out: &[Permission],
    ) -> Result<Option<StoredPermissions>, RequestError> {
        match access {
            Access::GithubToken(github) => {
                // The allowlist is not asked here: a renewal whose extras it no
                // longer holds is created, and its page says which one.
                let policy = self
                    .backend
                    .github_permissions(Some(super::github_scope::owner(&github.repositories)?))
                    .await?;
                Ok(Some(renewal_set(
                    &policy.default,
                    github.extra_permissions.as_ref(),
                    left_out,
                )?))
            }
            _ => Ok(None),
        }
    }

    /// Whether the App's installation holds every permission of `wanted`, asking
    /// GitHub now.
    ///
    /// # Errors
    /// The backend's, when the App cannot be read; GitHub's failures are
    /// [`InstallationCheck::Unreadable`].
    pub(super) async fn installation_check(
        &self,
        key: &crate::policy::GithubAppKey,
        wanted: &PermissionSet,
    ) -> Result<InstallationCheck, RequestError> {
        match self
            .github
            .live_permissions(key, key.owner.as_deref(), self.clock.now())
            .await
        {
            Ok(held) => {
                let Ok(missing) = held.missing(wanted) else {
                    return Ok(InstallationCheck::Unreadable);
                };
                Ok(if missing.is_empty() {
                    InstallationCheck::Holds
                } else {
                    InstallationCheck::Missing(missing)
                })
            }
            Err(e) => {
                // The text of a `MintError` is fixed: nothing GitHub said is in it.
                tracing::warn!(error = %e, "GitHub could not say what the App's installation holds");
                Ok(InstallationCheck::Unreadable)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id() -> Id {
        Id::random()
    }

    #[test]
    fn stored_form_reads_back() {
        let stored = parse_stored(
            &id(),
            "checks:read,contents:write,metadata:read",
            "checks:read",
            "actions:read,issues:write",
        )
        .unwrap();
        assert_eq!(
            stored.full.to_string(),
            "checks:read,contents:write,metadata:read"
        );
        assert_eq!(written(&stored.beyond_default), "checks:read");
        assert_eq!(
            written(&stored.left_out_before),
            "actions:read,issues:write"
        );
        let none = parse_stored(&id(), "contents:write,metadata:read", "", "").unwrap();
        assert_eq!(none.beyond_default, Vec::<Permission>::new());
        assert_eq!(none.left_out_before, Vec::<Permission>::new());
    }

    #[test]
    fn a_left_out_list_not_in_written_form_is_corrupt() {
        for left_out in [
            "issues",
            "issues:write,",
            " issues:write",
            "issues:write,checks:read",
            "issues:read,issues:write",
            "metadata:read",
            "contents:read",
            "contents:write",
        ] {
            let read = parse_stored(&id(), "contents:write,metadata:read", "", left_out);
            assert!(matches!(read, Err(RequestError::Corrupt(_))), "{left_out}");
        }
    }

    fn list(text: &str) -> Vec<Permission> {
        parse_list(text).unwrap()
    }

    #[test]
    fn a_renewal_asks_for_the_default_without_what_was_left_out() {
        let left_out = list("actions:write,checks:write,issues:write");
        for (default, asked, full, beyond, of_default) in [
            (
                "contents:write,issues:write",
                None,
                "contents:write,metadata:read",
                "",
                "issues:write",
            ),
            // By name, whatever the level is now.
            (
                "contents:write,issues:read",
                None,
                "contents:write,metadata:read",
                "",
                "issues:read",
            ),
            (
                "contents:write",
                Some("statuses:read"),
                "contents:write,metadata:read,statuses:read",
                "statuses:read",
                "",
            ),
            (
                "checks:read,contents:write",
                None,
                "contents:write,metadata:read",
                "",
                "checks:read",
            ),
            // Only the extras are left.
            (
                "issues:write",
                Some("statuses:read"),
                "metadata:read,statuses:read",
                "statuses:read",
                "issues:write",
            ),
        ] {
            let asked = asked.map(extras);
            let default = extras(default);
            let set = renewal_set(&default, asked.as_ref(), &left_out).unwrap();
            assert_eq!(set.full.to_string(), full, "{default}");
            assert_eq!(written(&set.beyond_default), beyond, "{default}");
            // Kept whole, whatever the default holds of it.
            assert_eq!(set.left_out_before, left_out, "{default}");
            let told = left_out_of_default(&default, &left_out);
            assert_eq!(written(&told), of_default, "{default}");
        }
        assert!(matches!(
            renewal_set(&extras("checks:read,issues:write"), None, &left_out),
            Err(RequestError::Rejected(why)) if why == NOTHING_TO_RENEW
        ));
    }

    #[test]
    fn rows_not_in_written_form_are_corrupt() {
        for (full, beyond) in [
            ("contents:admin", ""),
            ("", ""),
            ("contents:write", ""),
            ("metadata:read,contents:write", ""),
            ("contents:write,metadata:read", "checks:read"),
            (
                "checks:read,contents:write,metadata:read",
                "contents:write,checks:read",
            ),
            ("checks:read,contents:write,metadata:read", "metadata:read"),
            ("checks:read,contents:write,metadata:read", "checks:read,"),
            ("checks:read,metadata:read", "checks:write"),
        ] {
            assert!(
                matches!(
                    parse_stored(&id(), full, beyond, ""),
                    Err(RequestError::Corrupt(_))
                ),
                "{full:?} / {beyond:?}"
            );
        }
    }

    fn policy(default: &str, allowed: &str) -> GithubPermissionPolicy {
        GithubPermissionPolicy {
            default: PermissionSet::parse(default).unwrap(),
            allowed_extras: Some(PermissionSet::parse(allowed).unwrap()),
        }
    }

    fn extras(text: &str) -> PermissionSet {
        PermissionSet::parse(text).unwrap()
    }

    #[test]
    fn extras_must_be_listed_at_the_level_asked_or_higher() {
        let owner = policy("contents:write", "checks:read,actions:write");
        assert_eq!(check_extras(&extras("checks:read"), &owner), Ok(()));
        assert_eq!(check_extras(&extras("actions:read"), &owner), Ok(()));
        let refused =
            check_extras(&extras("actions:read,checks:write,issues:read"), &owner).unwrap_err();
        assert_eq!(refused.to_string(), "checks:write");
        let refused = check_extras(&extras("workflows:write"), &owner).unwrap_err();
        assert_eq!(refused.to_string(), "workflows:write");
    }

    #[test]
    fn refused_extras_lists_every_one_in_name_order() {
        let owner = policy("contents:write", "checks:read");
        let refused = refused_extras(&extras("checks:write,actions:read,issues:read"), &owner);
        let written: Vec<String> = refused.iter().map(ToString::to_string).collect();
        assert_eq!(written, ["actions:read", "checks:write", "issues:read"]);
        assert_eq!(
            refused_extras(&extras("checks:read"), &owner),
            Vec::<Permission>::new()
        );
    }

    #[test]
    fn refusal_names_the_permission_and_the_level_held() {
        let owner = policy("contents:write", "checks:read");
        assert_eq!(
            not_allowed_text(&"checks:write".parse().unwrap(), &owner),
            format!("{EXTRA_NOT_ALLOWED}checks:write (only read is allowed)")
        );
        assert_eq!(
            not_allowed_text(&"workflows:write".parse().unwrap(), &owner),
            format!("{EXTRA_NOT_ALLOWED}workflows:write")
        );
    }

    #[test]
    fn full_set_is_the_default_with_the_extras_it_lacks_marked() {
        let default = extras("contents:write,issues:read");
        let none = full_set(&default, None).unwrap();
        assert_eq!(none.full, default);
        assert_eq!(none.beyond_default, Vec::<Permission>::new());
        let stored = full_set(&default, Some(&extras("checks:read,issues:read"))).unwrap();
        assert_eq!(
            stored.full.to_string(),
            "checks:read,contents:write,issues:read,metadata:read"
        );
        assert_eq!(written(&stored.beyond_default), "checks:read");
        let raised = full_set(&default, Some(&extras("issues:write"))).unwrap();
        assert_eq!(written(&raised.beyond_default), "issues:write");
        assert_eq!(
            raised.full.to_string(),
            "contents:write,issues:write,metadata:read"
        );
    }

    #[test]
    fn refusals_are_fixed_texts() {
        let missing = InstallationCheck::Missing(vec!["checks:read".parse().unwrap()]);
        assert_eq!(
            missing.refusal().unwrap(),
            format!("{INSTALLATION_LACKS}checks:read")
        );
        assert_eq!(
            InstallationCheck::Unreadable.refusal().unwrap(),
            INSTALLATION_UNREADABLE
        );
        assert_eq!(InstallationCheck::Holds.refusal(), None);
    }
}
