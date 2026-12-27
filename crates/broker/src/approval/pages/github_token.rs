//! What the pages say about GitHub tokens. Its wording matters: the owner must see
//! which repositories a grant covers (for a grant from before grants were scoped,
//! every repository the App is installed on), which grants approving ends, and that
//! a minted token outlives the grant's revocation.

use maud::{Html, html};
use warden_broker_proto::github_permissions::{
    GrantedPermissions, Level, Permission, PermissionSet, sensitive_meaning,
};
use warden_broker_proto::github_token::{
    AutomaticCaller, EXTRA_NOT_ALLOWED, EXTRAS_NOT_ALLOWED, GithubTokenAccess, GrantScope,
};
use warden_broker_proto::{Access, AgentName};

use super::github_also_live::also_live;
use super::{icon, warning_icon};
use crate::notify::sensitive_heading;
use crate::policy::GithubTokenPolicy;
use crate::requests::{GithubPending, InstallationCheck, PendingView, ReplacedGrant, Resolution};

/// What the approval page says instead of offering Approve, when the request names
/// no repository (a CLI from before grants were scoped) or GitHub says the App cannot
/// reach one it names; `None` when it can be approved.
pub(super) fn not_approvable(view: &PendingView) -> Option<Html> {
    let (Access::GithubToken(access), Some(github)) = (&view.request.access, &view.github) else {
        return None;
    };
    if access.is_legacy() {
        return Some(html! {
            p.cannot #cannot-approve role="alert" {
                "This request cannot be approved: it names no repository. The agent's warden "
                "CLI predates repository-scoped GitHub grants; it needs an upgrade."
            }
        });
    }
    if github.resolution == Resolution::NotAccessible {
        return Some(html! {
            p.cannot #cannot-approve role="alert" {
                "This request cannot be approved: the App is not installed on "
                @for (i, repo) in access.repositories.iter().enumerate() {
                    @if i > 0 { ", " }
                    code { bdi { (repo.as_str()) } }
                }
                ", or one of them does not exist."
            }
        });
    }
    // Before the installation: an extra the owner no longer allows is the owner's
    // own configuration, and holds whatever the App has.
    if !github.not_allowed.is_empty() {
        return Some(html! {
            p.cannot #cannot-approve role="alert" {
                "This request cannot be approved: "
                (if github.not_allowed.len() == 1 { EXTRA_NOT_ALLOWED } else { EXTRAS_NOT_ALLOWED })
                @for (i, refused) in github.not_allowed.iter().enumerate() {
                    @if i > 0 { ", " }
                    code { (refused.to_string()) }
                }
                "."
            }
        });
    }
    // Only after the repositories: what the installation holds is moot for a
    // repository the App cannot reach.
    match &github.installation {
        InstallationCheck::Holds => None,
        InstallationCheck::Missing(missing) => Some(html! {
            p.cannot #cannot-approve role="alert" {
                "This request cannot be approved: the App does not hold "
                @for (i, permission) in missing.iter().enumerate() {
                    @if i > 0 { ", " }
                    code { (permission.to_string()) }
                }
                " on GitHub."
            }
        }),
        InstallationCheck::Unreadable => Some(html! {
            p.cannot #cannot-approve role="alert" {
                "This request cannot be approved: the broker could not read the App\u{2019}s \
                 permissions on GitHub."
            }
        }),
    }
}

/// A permission as the page writes it: `name: level`. One in `extras` is marked
/// as an extra, a write one more strongly than a read one; a sensitive one, extra or
/// not, is in the danger colour instead.
pub(super) fn permission(permission: &Permission, extras: &[Permission]) -> Html {
    let class = if permission.is_sensitive() {
        "perm sensitive"
    } else if !extras.contains(permission) {
        "perm"
    } else if permission.level() == Level::Write {
        "perm extra-write"
    } else {
        "perm extra-read"
    };
    html! { code class=(class) { (permission.name()) ": " (permission.level().as_str()) } }
}

/// The names of the sensitive permissions in `set`, in red, for directly under the heading
/// of a page that gives them. The agent chooses how many repositories, extras and grants
/// the page lists, so what follows can be longer than the screen.
pub(super) fn sensitive_line(set: &PermissionSet) -> Html {
    let sensitive = set.sensitive_strongest_first();
    html! {
        @if !sensitive.is_empty() {
            p.sensitive-line {
                (icon(14, "2.4", &warning_icon()))
                span { (sensitive_heading(sensitive.len())) ": " (listed(sensitive.into_iter(), &[])) }
            }
        }
    }
}

/// What each sensitive permission in `set` allows, one fixed line each, under
/// the list: the owner decides on these as much as on the repositories.
fn sensitive_note(set: &PermissionSet) -> Html {
    let sensitive: Vec<Permission> = set.sensitive().collect();
    html! {
        @if !sensitive.is_empty() {
            div.sensitive-note {
                strong {
                    (icon(14, "2.4", &warning_icon()))
                    span { "Sensitive permissions" }
                }
                ul {
                    @for item in &sensitive {
                        li { (permission(item, &[])) " " (allows(item)) }
                    }
                }
            }
        }
    }
}

/// What the sensitive `permission` allows, as the end of a sentence about it. GitHub can
/// offer one that this version does not know: the owner is told that, not a guess.
pub(super) fn allows(permission: &Permission) -> Html {
    html! {
        @if let Some(meaning) = sensitive_meaning(permission) {
            "can " (meaning) "."
        } @else {
            "is not known to this version of warden, which cannot say what it allows. Look it \
             up on GitHub."
        }
    }
}

/// The permissions a token has: the whole set with its extras marked, how many
/// there are beyond what `beyond` says (`what`), and what the sensitive ones allow.
pub(super) fn permissions(set: &PermissionSet, extras: &[Permission], beyond: &str) -> Html {
    permissions_for(set, extras, beyond, None)
}

/// As [`permissions`]. With the `agent` that asks, also whose tokens get the extras, above
/// what the sensitive ones allow: that list can be longer than the screen.
fn permissions_for(
    set: &PermissionSet,
    extras: &[Permission],
    beyond: &str,
    agent: Option<&AgentName>,
) -> Html {
    html! {
        span.detail {
            "Permissions: "
            (permission_list(set, extras))
        }
        @if !extras.is_empty() {
            span.detail { (extras.len()) " " (beyond) }
            @if let Some(agent) = agent { (reaches_every_session(agent)) }
        }
        (sensitive_note(set))
    }
}

/// Whose tokens get the extras: a grant is the agent's, not one session's.
fn reaches_every_session(agent: &AgentName) -> Html {
    html! {
        span.detail {
            "Every session of " bdi { (agent) } " gets what is beyond the default too, in each \
             token that does not ask for less, such as for a plain " code { "git push" } "."
        }
    }
}

/// How `set`, what approving grants, differs from the sets of the grants it ends:
/// one line "was ..." for each distinct set that is not `set`. A renewal that follows
/// a changed default shows what the grant held before.
fn was(set: &PermissionSet, replaces: &[ReplacedGrant]) -> Html {
    let mut earlier: Vec<&PermissionSet> = Vec::new();
    for grant in replaces {
        if grant.permissions != *set && !earlier.contains(&&grant.permissions) {
            earlier.push(&grant.permissions);
        }
    }
    html! {
        @for old in earlier {
            span.detail { "was " (permission_list(old, &[])) }
        }
    }
}

/// What a renewal does not ask for because the owner left it out of the grant it renews,
/// or of one before that.
fn left_out_before(permissions: &[Permission]) -> Html {
    html! {
        @if !permissions.is_empty() {
            span.detail {
                "Leaves out " (listed(permissions.iter().cloned(), &[])) ", as you chose before"
            }
        }
    }
}

/// The permissions of `set`, comma separated, the sensitive ones first.
pub(super) fn permission_list(set: &PermissionSet, extras: &[Permission]) -> Html {
    let ordinary = set.iter().filter(|p| !p.is_sensitive());
    listed(set.sensitive().chain(ordinary), extras)
}

/// `permissions`, comma separated, those in `extras` marked.
fn listed(permissions: impl Iterator<Item = Permission>, extras: &[Permission]) -> Html {
    html! {
        @for (i, item) in permissions.enumerate() {
            @if i > 0 { ", " }
            (permission(&item, extras))
        }
    }
}

/// What the end of a grant does and does not stop.
const REVOKING: &str = "Once the grant is revoked or expires, it issues no new token. A token \
                        already issued cannot be recalled: it works until it expires, at most 1 \
                        hour after it was issued.";

/// The App and installation, as the owner approves and later reads them.
pub(super) fn app(app_id: &str, installation_id: u64) -> Html {
    html! { "GitHub App " code { bdi { (app_id) } } ", installation " code { (installation_id) } }
}

/// A repository as the page names it.
struct Named {
    name: String,
    /// The name it was approved under, when GitHub's differs.
    renamed_from: Option<String>,
}

/// The repositories to show: GitHub's resolution when there is one, otherwise the
/// names the request asked for.
fn named(request: &GithubTokenAccess, pending: Option<&GithubPending>) -> Vec<Named> {
    if let Some(GithubPending {
        resolution: Resolution::Resolved(list),
        ..
    }) = pending
    {
        return list
            .iter()
            .map(|r| Named {
                name: r.name.as_str().to_owned(),
                renamed_from: r.renamed_from.as_ref().map(|n| n.as_str().to_owned()),
            })
            .collect();
    }
    request
        .repositories
        .iter()
        .map(|r| Named {
            name: r.as_str().to_owned(),
            renamed_from: None,
        })
        .collect()
}

/// A repository's name in the identifier type, with the name it was approved under
/// when GitHub's differs.
fn repository(repo: &Named) -> Html {
    html! {
        code { bdi { (repo.name) } }
        @if let Some(old) = &repo.renamed_from {
            " (approved as " code { bdi { (old) } } ")"
        }
    }
}

/// The repositories: one is the page's headline when `headline`, several are a list.
fn listing(repos: &[Named], headline: bool) -> Html {
    html! {
        @match repos {
            [only] if headline => span.repos.headline { (repository(only)) },
            [only] => span.repos { (repository(only)) },
            many => ul.repos {
                @for repo in many { li { (repository(repo)) } }
            },
        }
    }
}

/// The warning of what `set` can change, beside a line that names the repositories.
pub(super) fn writes_badge(set: &PermissionSet) -> Html {
    let writes: Vec<_> = set
        .iter()
        .filter(|p| p.level() >= Level::Write)
        .map(|p| p.name().to_owned())
        .collect();
    if writes.is_empty() {
        return super::read_only_badge();
    }
    super::can_modify_badge(&writes.join(", "))
}

/// The warning of what the access can change, for the repositories it covers.
fn reach_of(repos: &[Named], set: &PermissionSet) -> Html {
    let writes: Vec<_> = set
        .iter()
        .filter(|p| p.level() >= Level::Write)
        .map(|p| p.name().to_owned())
        .collect();
    if writes.is_empty() {
        return super::read_only_badge();
    }
    if !writes.iter().any(|n| n == "contents") || !writes.iter().any(|n| n == "pull_requests") {
        return super::can_modify_badge(&writes.join(", "));
    }
    html! {
        strong.badge.modify {
            (icon(14, "2.4", &warning_icon()))
            // One child, so the badge's flex layout does not split the name from the words.
            span {
                @if let [only] = repos {
                    "Can push and merge on " bdi { (only.name) }
                } @else {
                    "Can push and merge on these " (repos.len()) " repositories"
                }
            }
        }
    }
}

/// What the owner had left out of `grant`, which approving ends: the new request may ask
/// for it again. Without the permissions in `told`, which the page says stay out.
fn left_out_of_replaced(grant: &ReplacedGrant, told: &[Permission]) -> Html {
    let is_told = |p: &&Permission| told.iter().any(|t| t.name() == p.name());
    let permissions: Vec<&Permission> = grant.left_out.iter().filter(|p| !is_told(p)).collect();
    let repositories = &grant.left_out_repositories;
    html! {
        @if !repositories.is_empty() || !permissions.is_empty() {
            p {
                "You had left out of it: "
                @for (i, repository) in repositories.iter().enumerate() {
                    @if i > 0 { ", " }
                    code { bdi { (repository) } }
                }
                @if !repositories.is_empty() && !permissions.is_empty() { "; " }
                (listed(permissions.into_iter().cloned(), &[]))
            }
        }
    }
}

/// The grants that approving would end, as a warning block of its own: the owner
/// decides on these as much as on the repositories, so they are not fine print.
/// `left_out_before` is what the page says stays out.
fn replaced(agent: &AgentName, replaces: &[ReplacedGrant], left_out_before: &[Permission]) -> Html {
    html! {
        @if !replaces.is_empty() {
            div.replaces {
                strong {
                    (icon(14, "2.4", &warning_icon()))
                    // One child, so the flex layout does not split the name from the words.
                    span {
                        "Approving also ends "
                        @if let [_] = replaces { "1 existing grant" } @else { (replaces.len()) " existing grants" }
                        " of " bdi { (agent) }
                    }
                }
                @for grant in replaces {
                    p {
                        "Approving ends " bdi { (agent) } "\u{2019}s grant for "
                        @match &grant.scope {
                            GrantScope::Legacy => "all repositories of the installation",
                            GrantScope::Repositories(list) => {
                                @for (i, repo) in list.iter().enumerate() {
                                    @if i > 0 { ", " }
                                    code { bdi { (repo.name) } }
                                }
                            }
                        }
                        ". Its permissions: " (permission_list(&grant.permissions, &[]))
                    }
                    (left_out_of_replaced(grant, left_out_before))
                }
            }
        }
    }
}

/// Which tool filed the request, when one did.
fn automatic(request: &GithubTokenAccess) -> Html {
    html! {
        @if let Some(auto) = &request.automatic {
            // Normal text, not muted: the owner must not mistake it for a deliberate push.
            span.automatic {
                "Filed automatically by "
                (match auto.by {
                    AutomaticCaller::GitCredential => "the git credential helper",
                    AutomaticCaller::GhWrapper => "the gh wrapper",
                })
                @if let Some(dir) = &auto.dir {
                    ". Working directory: " code { bdi.said { (dir) } }
                }
            }
        }
    }
}

/// What approving GitHub tokens gives, for the approval page; the pending list has
/// no resolution (`pending` is `None`) and shows the names as asked.
pub(super) fn access(
    policy: &GithubTokenPolicy,
    request: &GithubTokenAccess,
    agent: &AgentName,
    pending: Option<&GithubPending>,
) -> Html {
    let repos = named(request, pending);
    let reachable = !matches!(
        pending,
        Some(GithubPending {
            resolution: Resolution::NotAccessible,
            ..
        })
    );
    let left_out = pending.map_or(0, |pending| pending.left_out.repositories.len());
    let fewer = pending.is_some_and(|pending| !pending.left_out.permissions.is_empty());
    html! {
        @if let Some(pending) = pending { (sensitive_line(&pending.permissions.full)) }
        @if left_out > 0 {
            p.notice-count {
                (repos.len()) " of the " (repos.len() + left_out) " repositories asked for"
                @if fewer { ", with fewer permissions" }
            }
        } @else if fewer {
            p.notice-count { "Fewer permissions than asked for" }
        } @else if repos.len() > 1 {
            p.notice-count { "This request covers " (repos.len()) " repositories" }
        }
        @if repos.is_empty() {
            span { "Mint tokens for " (app(&policy.app_id, policy.installation_id)) }
        } @else {
            (listing(&repos, true))
        }
        @if reachable && !repos.is_empty() {
            @if let Some(pending) = pending {
                (reach_of(&repos, &pending.permissions.full))
            } @else {
                span.detail { "Review the request to see its GitHub permissions." }
            }
        }
        @if let (true, Some(pending)) = (reachable, pending) {
            (replaced(agent, &pending.replaces, &pending.permissions.left_out_before))
            (also_live(agent, &pending.also_live))
        }
        // The pending list has no stored set to show, only the approval page does.
        @if let Some(pending) = pending {
            (permissions_for(&pending.permissions.full, &pending.permissions.beyond_default, "beyond the default", Some(agent)))
            (was(&pending.permissions.full, &pending.replaces))
            (left_out_before(&pending.permissions.left_out_before))
        }
        (automatic(request))
        span.detail { (REVOKING) }
    }
}

/// What an active GitHub token grant gives, for the grants page: its repositories,
/// one per line. A grant from before grants were scoped mints nothing, so it carries
/// no warning.
pub(super) fn grant_access(
    app_id: &str,
    installation_id: u64,
    scope: &GrantScope,
    granted: &GrantedPermissions,
    extras: Option<&GrantedPermissions>,
) -> Html {
    let repos: Vec<Named> = scope
        .list()
        .iter()
        .map(|r| Named {
            name: r.name.as_str().to_owned(),
            renamed_from: None,
        })
        .collect();
    html! {
        @if repos.is_empty() {
            span.legacy { "All repositories of the installation (ended at upgrade)" }
        } @else {
            (listing(&repos, false))
        }
        @if scope.is_legacy() {
            span.detail { "Minted tokens for " (app(app_id, installation_id)) " until it ended" }
        } @else {
            span.detail { "Mints tokens for " (app(app_id, installation_id)) }
        }
        @match (granted.known(), extra_list(extras)) {
            (Ok(set), Some(extras)) => {
                @if !repos.is_empty() { (reach_of(&repos, &set)) }
                (permissions(&set, &extras, "extra"))
            },
            // Not reachable: grants are read from storage strictly, which refuses a set
            // this version cannot act on.
            _ => span.detail { "Permissions this broker cannot read" },
        }
        span.detail { (REVOKING) }
    }
}

/// The extras a grant was asked for, without `metadata`, in name order; `None` when
/// the stored set cannot be read.
fn extra_list(extras: Option<&GrantedPermissions>) -> Option<Vec<Permission>> {
    let Some(extras) = extras else {
        return Some(Vec::new());
    };
    extras.known().ok().map(|set| {
        set.extras_beyond(&PermissionSet::metadata_only())
            .iter()
            .collect()
    })
}

/// The grants page's note where other grants show what they are doing.
pub(super) fn live_note() -> Html {
    html! {
        p.detail {
            "Tokens are minted when the agent asks, each lasting 1 hour, and every mint is in \
             the audit log."
        }
    }
}
